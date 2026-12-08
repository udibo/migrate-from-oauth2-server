/**
 * Module dependencies.
 */

var express = require('express');
var oauthClient = require('@udibo/oauth2/client');
var ExpressResourceServer = require('@udibo/oauth2/express/resource-server').ExpressResourceServer;
var JwksTokenReader = require('@udibo/oauth2/server/resource').JwksTokenReader;
var render = require('co-views')('views', { map: { html: 'ejs' } });
var session = require('express-session');
var MemoryStore = require('memorystore')(session);

var MAX_PENDING_SIGN_INS = 10;
var PENDING_SIGN_IN_SECONDS = 10 * 60;
var DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60;
var STORE_CHECK_PERIOD_SECONDS = 60;

function required(name) {
  var value = process.env[name];
  if (!value) {
    throw new Error('Set ' + name + ' (see .env.example)');
  }
  return value;
}

function seconds(name, fallback) {
  var value = Number(process.env[name]);
  return value > 0 ? value : fallback;
}

// TRUST_PROXY takes what Express's "trust proxy" setting takes: true, a hop
// count, or addresses and names such as "loopback".
function trustProxy(value) {
  if (value === 'true' || value === 'false') {
    return value === 'true';
  }
  return /^\d+$/.test(value) ? Number(value) : value;
}

// Return a path on this site, or nothing for a value that would leave it.
function localPath(value) {
  var placeholder = 'http://local.invalid';
  var url;

  if (typeof value !== 'string' || !value) {
    return;
  }

  try {
    url = new URL(value, placeholder);
  } catch (error) {
    return;
  }

  // Dot segments can normalize to a protocol-relative path such as //host.
  if (url.origin !== placeholder || url.pathname.charAt(1) === '/') {
    return;
  }

  return url.pathname + url.search;
}

// Pending sign-ins live in the browser's own session, so a callback is only
// accepted from the browser that started it.
function sessionAuthRequests(req) {
  function pending() {
    return req.session.authRequests || {};
  }

  function has(state) {
    return Object.prototype.hasOwnProperty.call(pending(), state);
  }

  return {
    get: function(state) {
      return has(state) ? oauthClient.restoreAuthRequestRecord(pending()[state]) : null;
    },
    set: function(state, record) {
      var records = req.session.authRequests = pending();
      var states = Object.keys(records);
      states.slice(0, Math.max(0, states.length - MAX_PENDING_SIGN_INS + 1)).forEach(function(old) {
        delete records[old];
      });
      records[state] = oauthClient.storedAuthRequestRecord(record);
    },
    take: function(state) {
      if (!has(state)) {
        return null;
      }
      var record = pending()[state];
      delete pending()[state];
      return oauthClient.restoreAuthRequestRecord(record);
    },
    delete: function(state) {
      if (has(state)) {
        delete pending()[state];
      }
    },
    clear: function() {
      delete req.session.authRequests;
    }
  };
}

function regenerate(req) {
  return new Promise(function(resolve, reject) {
    req.session.regenerate(function(error) {
      return error ? reject(error) : resolve();
    });
  });
}

function destroy(req) {
  return new Promise(function(resolve, reject) {
    req.session.destroy(function(error) {
      return error ? reject(error) : resolve();
    });
  });
}

var issuer = required('AUTH_ISSUER');
var postLogoutRedirectUri = process.env.AUTH_POST_LOGOUT_REDIRECT_URI;
var sessionTtlSeconds = seconds('SESSION_TTL_SECONDS', DEFAULT_SESSION_TTL_SECONDS);

// The app is served over https wherever its registered callback is.
var cookieOptions = {
  httpOnly: true,
  sameSite: 'lax',
  secure: new URL(required('AUTH_REDIRECT_URI')).protocol === 'https:'
};

// The identity provider signs users in; this app is one of its clients.
var client = new oauthClient.DirectClient({
  issuer: issuer,
  clientId: required('AUTH_CLIENT_ID'),
  clientSecret: required('AUTH_CLIENT_SECRET'),
  redirectUri: required('AUTH_REDIRECT_URI'),
  scope: process.env.AUTH_SCOPE || 'openid profile'
});

// /secret accepts the provider's JWT access tokens issued for this API.
var tokenReader = new JwksTokenReader({
  issuer: issuer,
  audience: required('AUTH_AUDIENCE'),
  getClient: function(claims) {
    return { id: String(claims.client_id) };
  },
  getUser: function(claims) {
    return { id: claims.sub };
  }
});

var resource = new ExpressResourceServer({
  resolve: function() {
    return { services: { tokenService: tokenReader } };
  },
  realm: 'migrate-from-oauth2-server'
});

function userInfo(accessToken) {
  return client.discover().then(function(metadata) {
    if (!metadata.userinfo_endpoint) {
      throw new Error('The identity provider advertises no userinfo_endpoint');
    }
    return fetch(metadata.userinfo_endpoint, { headers: { authorization: 'Bearer ' + accessToken } });
  }).then(function(response) {
    if (!response.ok) {
      throw new Error('userinfo answered ' + response.status);
    }
    return response.json();
  });
}

class NoAuthorizationCode extends Error {}

function signInFailed(res) {
  return res.status(400).send('Sign-in did not complete. Start again from the sign-in page.');
}

// Create an Express application.
var app = express();

if (process.env.TRUST_PROXY) {
  app.set('trust proxy', trustProxy(process.env.TRUST_PROXY));
}

// Sessions expire, and the store drops them once they have.
var sessionStore = new MemoryStore({
  checkPeriod: Math.min(sessionTtlSeconds, STORE_CHECK_PERIOD_SECONDS) * 1000
});
app.locals.sessionStore = sessionStore;

// Remember the signed-in user, and the sign-ins this browser has started.
app.use(session({
  secret: required('SESSION_SECRET'),
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: Object.assign({ maxAge: sessionTtlSeconds * 1000 }, cookieOptions)
}));

// Start a sign-in at the identity provider, with PKCE and state.
app.get('/login', function(req, res, next) {
  // A session that only waits for a sign-in lives as long as the sign-in may.
  if (!req.session.user) {
    req.session.cookie.maxAge = Math.min(PENDING_SIGN_IN_SECONDS, sessionTtlSeconds) * 1000;
  }
  return client.login({
    returnTo: localPath(req.query.redirect) || '/home',
    authRequestStorage: sessionAuthRequests(req)
  }).then(function(redirect) {
    res.redirect(redirect.url);
  }).catch(next);
});

// Finish a sign-in the identity provider sent back.
app.get('/callback', function(req, res, next) {
  var params = new URL(req.originalUrl, 'http://local.invalid').searchParams;
  var code = params.get('code');
  var state = params.get('state');
  var authRequests = sessionAuthRequests(req);

  return client.verifyAuthorizationResponseIssuer(params)
    .then(function() {
      if (!code || !state || params.has('error')) {
        if (state) {
          authRequests.delete(state);
        }
        throw new NoAuthorizationCode();
      }
      return client.exchangeAuthorizationCode(code, state, { authRequestStorage: authRequests });
    })
    .then(function(result) {
      return userInfo(result.tokens.accessToken.expose()).then(function(claims) {
        return { result: result, claims: claims };
      });
    }, function(error) {
      if (error instanceof NoAuthorizationCode || oauthClient.isOAuth2Error(error)) {
        return undefined;
      }
      throw error;
    })
    .then(function(signedIn) {
      if (!signedIn) {
        return signInFailed(res);
      }

      // Start a new session at sign-in so an earlier session id cannot be reused.
      return regenerate(req).then(function() {
        req.session.user = {
          id: signedIn.claims.sub,
          username: signedIn.claims.preferred_username || signedIn.claims.sub
        };
        req.session.idToken = signedIn.result.tokens.idToken ? signedIn.result.tokens.idToken.expose() : undefined;
        res.redirect(localPath(signedIn.result.returnTo) || '/home');
      });
    })
    .catch(next);
});

app.get('/home', function(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login?redirect=' + encodeURIComponent('/home'));
  }
  return render('home', { username: req.session.user.username }).then(function(html) {
    res.send(html);
  }, next);
});

// Sign out of this app, then of the identity provider when it says how.
app.post('/logout', function(req, res, next) {
  var idToken = req.session.idToken;

  return destroy(req)
    .then(function() {
      res.clearCookie('connect.sid', cookieOptions);
      return client.discover();
    })
    .then(function() {
      var endSession = client.endSessionEndpoint;
      if (!endSession) {
        return res.redirect('/public');
      }
      var url = new URL(endSession);
      url.searchParams.set('client_id', client.clientId);
      if (idToken) {
        url.searchParams.set('id_token_hint', idToken);
      }
      if (postLogoutRedirectUri) {
        url.searchParams.set('post_logout_redirect_uri', postLogoutRedirectUri);
      }
      return res.redirect(url.href);
    })
    .catch(next);
});

// Get secret.
app.get('/secret', resource.protect(), function(req, res) {
  // Will require a valid access_token.
  res.send('Secret area');
});

app.get('/public', function(req, res) {
  // Does not require an access_token.
  res.send('Public area');
});

// Answer an unexpected error without its details.
app.use(function(error, req, res, next) {
  console.error(error);
  if (res.headersSent) {
    return next(error);
  }
  return res.status(500).send('Something went wrong.');
});

module.exports = app;

// Start listening for requests.
if (require.main === module) {
  app.listen(process.env.PORT || 3000);
}

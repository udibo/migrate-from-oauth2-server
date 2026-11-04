
/**
 * Module dependencies.
 */

var bodyParser = require('body-parser');
var crypto = require('node:crypto');
var express = require('express');
var ExpressAuthorizationServer = require('@udibo/oauth2/express/authorization-server').ExpressAuthorizationServer;
var ExpressResourceServer = require('@udibo/oauth2/express/resource-server').ExpressResourceServer;
var grants = require('@udibo/oauth2/server/authorization');
var render = require('co-views')('views', { map: { html: 'ejs' } });
var session = require('express-session');
var util = require('util');
var model = require('./model');

// Create an Express application.
var app = express();

// Read a token lifetime in seconds from the environment.
function lifetime(value, fallback) {
  var seconds = Number(value);
  return seconds > 0 ? seconds : fallback;
}

// Return a path on this site, or nothing for a value that would leave it.
function localPath(value) {
  var placeholder = 'http://local.invalid';
  var url;

  try {
    url = new URL(typeof value === 'string' ? value : '', placeholder);
  } catch (error) {
    return;
  }

  // Dot segments can normalize to a protocol-relative path such as //host.
  if (url.origin !== placeholder || url.pathname.charAt(1) === '/') {
    return;
  }

  return url.pathname + url.search;
}

function loginRedirect(returnTo) {
  return new Response(null, {
    status: 302,
    headers: { location: util.format('/login?redirect=%s', encodeURIComponent(returnTo)) }
  });
}

var issuer = process.env.ISSUER || 'http://localhost:3000';
var clientService = new model.PostgresClientService();
var userService = new model.PostgresUserService();
var tokenService = new model.PostgresTokenService({
  accessTokenLifetime: lifetime(process.env.ACCESS_TOKEN_LIFETIME, 60 * 60),
  refreshTokenLifetime: lifetime(process.env.REFRESH_TOKEN_LIFETIME, 60 * 60 * 24 * 14),
  defaultScope: 'account'
});
var authorizationCodeService = new model.PostgresAuthorizationCodeService({
  lifetime: lifetime(process.env.AUTHORIZATION_CODE_LIFETIME, 5 * 60)
});

function grantServices() {
  return { clientService: clientService, tokenService: tokenService, authorizationCodeService: authorizationCodeService };
}

var oauth = new ExpressAuthorizationServer({
  resolve: function() {
    return {
      services: { clientService: clientService, tokenService: tokenService },
      issuer: issuer,
      authorizationEndpoint: issuer + '/oauth/authorize',
      tokenEndpoint: issuer + '/oauth/token',
      revocationEndpoint: issuer + '/oauth/revoke',
      introspectionEndpoint: issuer + '/oauth/introspect'
    };
  },
  canIntrospectToken: function(client, token) {
    return client.confidential === true && client.id === token.client.id;
  },
  grants: {
    authorization_code: new grants.AuthorizationCodeGrant({ resolve: grantServices }),
    refresh_token: new grants.RefreshTokenGrant({ resolve: grantServices }),
    client_credentials: new grants.ClientCredentialsGrant({ resolve: grantServices })
  }
});

var resource = new ExpressResourceServer({
  resolve: function() {
    return { services: { tokenService: tokenService } };
  }
});

// Remember the signed-in user between the login and consent pages.
app.use(session({
  secret: process.env.SESSION_SECRET || 'development-only-secret',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax' }
}));

app.use('/oauth', oauth.routes({
  authenticateUser: function(req) {
    var signedIn = req.session.user;
    return (signedIn ? userService.get(signedIn.id) : Promise.resolve()).then(function(user) {
      return user ? { user: user } : loginRedirect(req.originalUrl);
    });
  },
  handleConsent: function(req, res, client, requestedScope, user) {
    var scope = requestedScope ? requestedScope.toString() : '';
    var pending = req.session.consent;

    if (pending && pending.approved && pending.userId === user.id && pending.clientId === client.id &&
        pending.scope === scope && pending.returnTo === req.originalUrl) {
      delete req.session.consent;
      return Promise.resolve({ approved: true });
    }

    req.session.consent = {
      id: crypto.randomUUID(),
      userId: user.id,
      clientId: client.id,
      scope: scope,
      returnTo: req.originalUrl,
      approved: false
    };

    return render('authorize', {
      clientId: client.id,
      requestedScope: scope,
      consent: req.session.consent.id
    }).then(function(html) {
      return new Response(html, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
    });
  }
}));

app.get('/.well-known/oauth-authorization-server', oauth.metadataHandler());

// Add body parser.
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: false }));

app.post('/oauth/consent', function(req, res) {
  var pending = req.session.consent;

  if (!req.session.user) {
    return res.redirect('/login');
  }

  if (!pending || pending.id !== req.body.consent || pending.userId !== req.session.user.id) {
    return res.status(400).send('This consent request has expired. Start again from the application.');
  }

  pending.approved = true;
  return res.redirect(pending.returnTo);
});

// Get login.
app.get('/login', function(req, res, next) {
  return render('login', {
    redirect: req.query.redirect || '/home'
  }).then(function(html) {
    res.send(html);
  }, next);
});

// Post login.
app.post('/login', function(req, res, next) {
  return userService.getAuthenticated(req.body.username, req.body.password).then(function(user) {
    if (!user) {
      return render('login', {
        redirect: req.body.redirect
      }).then(function(html) {
        res.status(401).send(html);
      });
    }

    // Start a new session at sign-in so an earlier session id cannot be reused.
    return req.session.regenerate(function(error) {
      if (error) {
        return next(error);
      }

      req.session.user = { id: user.id };

      // Successful logins should send the user back to /oauth/authorize.
      return res.redirect(localPath(req.body.redirect) || '/home');
    });
  }).catch(next);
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

module.exports = app;

// Start listening for requests.
if (require.main === module) {
  app.listen(process.env.PORT || 3000);
}

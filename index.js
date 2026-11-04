
/**
 * Module dependencies.
 */

var bodyParser = require('body-parser');
var express = require('express');
var oauthServer = require('express-oauth-server');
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

// Add body parser.
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: false }));

// Remember the signed-in user between the login and consent pages.
app.use(session({
  secret: process.env.SESSION_SECRET || 'development-only-secret',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax' }
}));

// Add OAuth server.
app.oauth = new oauthServer({
  model: model,
  accessTokenLifetime: lifetime(process.env.ACCESS_TOKEN_LIFETIME, 60 * 60),
  refreshTokenLifetime: lifetime(process.env.REFRESH_TOKEN_LIFETIME, 60 * 60 * 24 * 14),
  authorizationCodeLifetime: lifetime(process.env.AUTHORIZATION_CODE_LIFETIME, 5 * 60)
});

// Post token.
app.post('/oauth/token', app.oauth.token());

// Get authorization.
app.get('/oauth/authorize', function(req, res, next) {
  // Redirect anonymous users to login page.
  if (!req.session.user) {
    return res.redirect(util.format('/login?redirect=%s', encodeURIComponent(req.originalUrl)));
  }

  return render('authorize', {
    query: req.query
  }).then(function(html) {
    res.send(html);
  }, next);
});

// Post authorization.
app.post('/oauth/authorize', function(req, res, next) {
  // Redirect anonymous users to login page.
  if (!req.session.user) {
    return res.redirect(util.format('/login?redirect=%s', encodeURIComponent(req.originalUrl)));
  }

  return app.oauth.authorize({
    authenticateHandler: {
      handle: function(req) {
        return req.session.user;
      }
    }
  })(req, res, next);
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
  return model.getUser(req.body.username, req.body.password).then(function(user) {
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
app.get('/secret', app.oauth.authenticate(), function(req, res) {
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

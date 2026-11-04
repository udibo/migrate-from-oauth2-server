/**
 * The example's behaviour, driven over HTTP against a real database. Every
 * later step of the migration keeps these passing; a step changes one only
 * where it changes the protocol on purpose, and says so.
 */

var assert = require('node:assert/strict');
var childProcess = require('node:child_process');
var path = require('node:path');
var test = require('node:test');
var pg = require('pg');

var CLIENT = { id: 'example-client', secret: 'example-secret', redirectUri: 'http://localhost:3001/callback' };
var USER = { username: 'alice', password: 'alice-password' };

var server;
var baseUrl;
var app;
var db;

function clientAuthorization(secret) {
  return 'Basic ' + Buffer.from(CLIENT.id + ':' + (secret || CLIENT.secret)).toString('base64');
}

function requestToken(params, secret) {
  return fetch(baseUrl + '/oauth/token', {
    method: 'POST',
    headers: {
      authorization: clientAuthorization(secret),
      'content-type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams(params)
  });
}

function passwordToken() {
  return requestToken({ grant_type: 'password', username: USER.username, password: USER.password })
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.json();
    });
}

function getSecret(authorization) {
  return fetch(baseUrl + '/secret', { headers: authorization ? { authorization: authorization } : {} });
}

function sessionCookie(response) {
  var cookie = response.headers.get('set-cookie');
  return cookie ? cookie.split(';')[0] : undefined;
}

test.before(function() {
  childProcess.execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'setup-db.js')], { stdio: 'inherit' });
  app = require('../index.js');
  db = new pg.Client({ connectionString: process.env.DATABASE_URL });
  return db.connect().then(function() {
    return new Promise(function(resolve) {
      server = app.listen(0, '127.0.0.1', function() {
        baseUrl = 'http://127.0.0.1:' + server.address().port;
        resolve();
      });
    });
  });
});

test.after(function() {
  return new Promise(function(resolve) {
    server.close(resolve);
  }).then(function() {
    return Promise.all([db.end(), require('../model').close()]);
  });
});

test('issues bearer access and refresh tokens for a user\'s password', function() {
  return passwordToken().then(function(token) {
    assert.equal(token.token_type, 'Bearer');
    assert.equal(typeof token.access_token, 'string');
    assert.equal(typeof token.refresh_token, 'string');
    assert.ok(token.expires_in > 0);
  });
});

test('refuses a wrong password', function() {
  return requestToken({ grant_type: 'password', username: USER.username, password: 'wrong' })
    .then(function(response) {
      assert.equal(response.status, 400);
      return response.json();
    })
    .then(function(body) {
      assert.equal(body.error, 'invalid_grant');
    });
});

test('refuses a wrong client secret sent in the Authorization header with 401', function() {
  return requestToken({ grant_type: 'password', username: USER.username, password: USER.password }, 'wrong')
    .then(function(response) {
      assert.equal(response.status, 401);
      return response.json();
    })
    .then(function(body) {
      assert.equal(body.error, 'invalid_client');
    });
});

test('serves the secret area to a valid access token only', function() {
  return passwordToken().then(function(token) {
    return getSecret('Bearer ' + token.access_token)
      .then(function(response) {
        assert.equal(response.status, 200);
        return response.text();
      })
      .then(function(text) {
        assert.equal(text, 'Secret area');
        return getSecret();
      })
      .then(function(response) {
        assert.equal(response.status, 401);
        return getSecret('Bearer not-a-token');
      })
      .then(function(response) {
        assert.equal(response.status, 401);
        return db.query('UPDATE oauth_tokens SET access_token_expires_on = $2 WHERE access_token = $1', [token.access_token, new Date(Date.now() - 60000)]);
      })
      .then(function() {
        return getSecret('Bearer ' + token.access_token);
      })
      .then(function(response) {
        assert.equal(response.status, 401);
      });
  });
});

test('serves the public area without a token', function() {
  return fetch(baseUrl + '/public')
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.text();
    })
    .then(function(text) {
      assert.equal(text, 'Public area');
    });
});

test('exchanges a refresh token once for new tokens', function() {
  return passwordToken().then(function(first) {
    var refresh = { grant_type: 'refresh_token', refresh_token: first.refresh_token };
    return requestToken(refresh)
      .then(function(response) {
        assert.equal(response.status, 200);
        return response.json();
      })
      .then(function(second) {
        assert.notEqual(second.access_token, first.access_token);
        assert.notEqual(second.refresh_token, first.refresh_token);
        return requestToken(refresh);
      })
      .then(function(response) {
        assert.equal(response.status, 400);
        return response.json();
      })
      .then(function(body) {
        assert.equal(body.error, 'invalid_grant');
      });
  });
});

test('refuses a wrong password at the login page', function() {
  return fetch(baseUrl + '/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username: USER.username, password: 'wrong', redirect: '/oauth/authorize' })
  }).then(function(response) {
    assert.equal(response.status, 401);
    assert.equal(sessionCookie(response), undefined);
  });
});

test('signs a user in, asks for consent and redirects with a code that exchanges once for tokens', function() {
  var authorizeUrl = '/oauth/authorize?' + new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT.id,
    redirect_uri: CLIENT.redirectUri,
    state: 'xyz'
  });
  var cookie;
  var code;

  return fetch(baseUrl + authorizeUrl, { redirect: 'manual' })
    .then(function(response) {
      assert.equal(response.status, 302);
      var login = new URL(response.headers.get('location'), baseUrl);
      assert.equal(login.pathname, '/login');
      assert.equal(login.searchParams.get('redirect'), authorizeUrl);
      return fetch(baseUrl + '/login', {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ username: USER.username, password: USER.password, redirect: authorizeUrl })
      });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), authorizeUrl);
      cookie = sessionCookie(response);
      assert.ok(cookie);
      return fetch(baseUrl + authorizeUrl, { headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.text();
    })
    .then(function(html) {
      assert.match(html, /Allow example-client to access your account\?/);
      return fetch(baseUrl + '/oauth/authorize', {
        method: 'POST',
        redirect: 'manual',
        headers: { cookie: cookie, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          response_type: 'code',
          client_id: CLIENT.id,
          redirect_uri: CLIENT.redirectUri,
          state: 'xyz'
        })
      });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      var callback = new URL(response.headers.get('location'));
      assert.equal(callback.origin + callback.pathname, CLIENT.redirectUri);
      assert.equal(callback.searchParams.get('state'), 'xyz');
      code = callback.searchParams.get('code');
      assert.ok(code);
      return requestToken({ grant_type: 'authorization_code', code: code, redirect_uri: CLIENT.redirectUri });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.json();
    })
    .then(function(token) {
      assert.equal(token.token_type, 'Bearer');
      return getSecret('Bearer ' + token.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return requestToken({ grant_type: 'authorization_code', code: code, redirect_uri: CLIENT.redirectUri });
    })
    .then(function(response) {
      assert.equal(response.status, 400);
      return response.json();
    })
    .then(function(body) {
      assert.equal(body.error, 'invalid_grant');
    });
});

test('only redirects to a path on this site after login', function() {
  var targets = ['//evil.example/', '/\\evil.example/', 'https://evil.example/', '/oauth/authorize?state=1'];
  return Promise.all(targets.map(function(target) {
    return fetch(baseUrl + '/login', {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ username: USER.username, password: USER.password, redirect: target })
    }).then(function(response) {
      assert.equal(response.status, 302);
      return response.headers.get('location');
    });
  })).then(function(locations) {
    assert.deepEqual(locations, ['/home', '/home', '/home', '/oauth/authorize?state=1']);
  });
});

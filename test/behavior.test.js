/**
 * The example's behaviour, driven over HTTP against a real database. Every
 * later step of the migration keeps these passing; a step changes one only
 * where it changes the protocol on purpose, and says so. The tests touch the
 * app only through HTTP and its environment, never its tables, so a later
 * step's storage can differ.
 */

var assert = require('node:assert/strict');
var childProcess = require('node:child_process');
var crypto = require('node:crypto');
var http = require('node:http');
var path = require('node:path');
var test = require('node:test');
var timers = require('node:timers/promises');

var CLIENT = { id: 'example-client', secret: 'example-secret', redirectUri: 'http://localhost:3001/callback' };
var MACHINE = { id: 'example-machine', secret: 'example-machine-secret' };
var USER = { username: 'alice', password: 'alice-password' };
var LIFETIME_SECONDS = 3;
var VERIFIER = crypto.randomBytes(32).toString('base64url');
var CHALLENGE = crypto.createHash('sha256').update(VERIFIER).digest('base64url');

var server;
var baseUrl;

function clientAuthorization(secret, client) {
  client = client || CLIENT;
  return 'Basic ' + Buffer.from(client.id + ':' + (secret || client.secret)).toString('base64');
}

function form(params) {
  return { 'content-type': 'application/x-www-form-urlencoded', body: new URLSearchParams(params) };
}

function post(pathname, params, headers) {
  var body = form(params);
  return fetch(baseUrl + pathname, {
    method: 'POST',
    redirect: 'manual',
    headers: Object.assign({ 'content-type': body['content-type'] }, headers || {}),
    body: body.body
  });
}

function requestToken(params, secret, client) {
  return post('/oauth/token', params, { authorization: clientAuthorization(secret, client) });
}

function json(response) {
  return response.json().then(function(body) {
    return { status: response.status, body: body };
  });
}

function exchangeCode(code, params) {
  return requestToken(Object.assign({
    grant_type: 'authorization_code',
    code: code,
    redirect_uri: CLIENT.redirectUri,
    code_verifier: VERIFIER
  }, params)).then(json);
}

function userToken() {
  return authorize('token')
    .then(function(callback) {
      return exchangeCode(callback.searchParams.get('code'));
    })
    .then(function(result) {
      assert.equal(result.status, 200);
      return result.body;
    });
}

function getSecret(authorization) {
  return fetch(baseUrl + '/secret', { headers: authorization ? { authorization: authorization } : {} });
}

function sessionCookie(response) {
  var cookie = response.headers.get('set-cookie');
  return cookie ? cookie.split(';')[0] : undefined;
}

function hiddenInputs(html) {
  var fields = {};
  html.replace(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g, function(match, name, value) {
    fields[name] = value;
  });
  return fields;
}

function authorizeUrl(state, params) {
  return '/oauth/authorize?' + new URLSearchParams(Object.assign({
    response_type: 'code',
    client_id: CLIENT.id,
    redirect_uri: CLIENT.redirectUri,
    state: state,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256'
  }, params));
}

function formAction(html) {
  return html.match(/<form method="post" action="([^"]*)">/)[1];
}

function signIn(redirect) {
  return post('/login', { username: USER.username, password: USER.password, redirect: redirect });
}

// Signs in, submits the consent form as the page renders it, returns to the
// authorization request, and resolves with the callback URL the server
// redirects to.
function authorize(state) {
  var url = authorizeUrl(state);
  var cookie;

  return signIn(url)
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), url);
      cookie = sessionCookie(response);
      assert.ok(cookie);
      return fetch(baseUrl + url, { headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.text();
    })
    .then(function(html) {
      assert.match(html, /Allow example-client to access your account\?/);
      return post(formAction(html), hiddenInputs(html), { cookie: cookie });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), url);
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      return new URL(response.headers.get('location'));
    });
}

test.before(function() {
  process.env.ACCESS_TOKEN_LIFETIME = String(LIFETIME_SECONDS);
  process.env.REFRESH_TOKEN_LIFETIME = String(LIFETIME_SECONDS);
  process.env.AUTHORIZATION_CODE_LIFETIME = String(LIFETIME_SECONDS);
  childProcess.execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'setup-db.js')], { stdio: 'inherit' });
  server = http.createServer();
  return new Promise(function(resolve) {
    server.listen(0, '127.0.0.1', resolve);
  }).then(function() {
    baseUrl = 'http://127.0.0.1:' + server.address().port;
    process.env.ISSUER = baseUrl;
    server.on('request', require('../index.js'));
  });
});

test.after(function() {
  return new Promise(function(resolve) {
    server.close(resolve);
  }).then(function() {
    return require('../model').close();
  });
});

test('issues bearer access and refresh tokens for a user\'s authorization code', function() {
  return userToken().then(function(token) {
    assert.equal(token.token_type, 'Bearer');
    assert.equal(typeof token.access_token, 'string');
    assert.equal(typeof token.refresh_token, 'string');
    assert.ok(token.expires_in > 0);
  });
});

test('refuses the password grant, whatever the password', function() {
  return Promise.all([USER.password, 'wrong'].map(function(password) {
    return requestToken({ grant_type: 'password', username: USER.username, password: password }).then(json);
  })).then(function(results) {
    results.forEach(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'unsupported_grant_type');
      assert.equal(result.body.access_token, undefined);
    });
  });
});

test('refuses a wrong client secret sent in the Authorization header with 401', function() {
  return requestToken({ grant_type: 'refresh_token', refresh_token: 'not-a-token' }, 'wrong')
    .then(json)
    .then(function(result) {
      assert.equal(result.status, 401);
      assert.equal(result.body.error, 'invalid_client');
    });
});

test('serves the secret area to a valid access token only', function() {
  return userToken().then(function(token) {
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
  return userToken().then(function(first) {
    var refresh = { grant_type: 'refresh_token', refresh_token: first.refresh_token };
    return requestToken(refresh)
      .then(json)
      .then(function(result) {
        assert.equal(result.status, 200);
        assert.notEqual(result.body.access_token, first.access_token);
        assert.notEqual(result.body.refresh_token, first.refresh_token);
        return requestToken(refresh).then(json);
      })
      .then(function(result) {
        assert.equal(result.status, 400);
        assert.equal(result.body.error, 'invalid_grant');
      });
  });
});

test('refuses a wrong password at the login page', function() {
  return post('/login', { username: USER.username, password: 'wrong', redirect: '/oauth/authorize' })
    .then(function(response) {
      assert.equal(response.status, 401);
      assert.equal(sessionCookie(response), undefined);
    });
});

test('sends a signed-out user to the login page and back to the request they started', function() {
  var url = authorizeUrl('xyz');
  return fetch(baseUrl + url, { redirect: 'manual' }).then(function(response) {
    assert.equal(response.status, 302);
    var login = new URL(response.headers.get('location'), baseUrl);
    assert.equal(login.pathname, '/login');
    assert.equal(login.searchParams.get('redirect'), url);
  });
});

test('refuses consent from a signed-out user without issuing a code', function() {
  return post('/oauth/consent', { consent: 'xyz' }).then(function(response) {
    assert.equal(response.status, 302);
    var location = new URL(response.headers.get('location'), baseUrl);
    assert.equal(location.origin, baseUrl);
    assert.equal(location.pathname, '/login');
    assert.equal(location.searchParams.get('code'), null);
  });
});

test('redirects consent with the request\'s state, the issuer and a code that exchanges once for tokens', function() {
  var code;
  return authorize('xyz')
    .then(function(callback) {
      assert.equal(callback.origin + callback.pathname, CLIENT.redirectUri);
      assert.equal(callback.searchParams.get('state'), 'xyz');
      assert.equal(callback.searchParams.get('iss'), baseUrl);
      code = callback.searchParams.get('code');
      assert.ok(code);
      return exchangeCode(code);
    })
    .then(function(result) {
      assert.equal(result.status, 200);
      assert.equal(result.body.token_type, 'Bearer');
      return getSecret('Bearer ' + result.body.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return exchangeCode(code);
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
    });
});

test('refuses a code exchanged with a different redirect URI', function() {
  return authorize('mismatch')
    .then(function(callback) {
      return exchangeCode(callback.searchParams.get('code'), { redirect_uri: 'http://localhost:3001/other' });
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
      assert.equal(result.body.access_token, undefined);
    });
});

test('starts a new SameSite=Lax session at sign-in and stops honouring the old one', function() {
  var url = authorizeUrl('session');
  var first;
  var second;

  return signIn(url)
    .then(function(response) {
      assert.match(response.headers.get('set-cookie'), /;\s*SameSite=Lax/i);
      assert.match(response.headers.get('set-cookie'), /;\s*HttpOnly/i);
      first = sessionCookie(response);
      return post('/login', { username: USER.username, password: USER.password, redirect: url }, { cookie: first });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      second = sessionCookie(response);
      assert.ok(second);
      assert.notEqual(second, first);
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: first } });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(new URL(response.headers.get('location'), baseUrl).pathname, '/login');
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: second } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
    });
});

test('only redirects to a path on this site after login', function() {
  var targets = [
    '//evil.example/',
    '/\\evil.example/',
    'https://evil.example/',
    '/.//evil.example/',
    '/x/..//evil.example/',
    '/%2e//evil.example/',
    '/./\\evil.example/',
    '/oauth/authorize?state=1'
  ];
  return Promise.all(targets.map(function(target) {
    return signIn(target).then(function(response) {
      assert.equal(response.status, 302);
      return response.headers.get('location');
    });
  })).then(function(locations) {
    assert.deepEqual(locations, ['/home', '/home', '/home', '/home', '/home', '/home', '/home', '/oauth/authorize?state=1']);
  });
});

test('expires access tokens, refresh tokens and authorization codes after their lifetimes', function() {
  var token;
  var code;
  return Promise.all([userToken(), authorize('expiry')])
    .then(function(results) {
      token = results[0];
      code = results[1].searchParams.get('code');
      return timers.setTimeout(LIFETIME_SECONDS * 1000 + 500);
    })
    .then(function() {
      return getSecret('Bearer ' + token.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 401);
      return requestToken({ grant_type: 'refresh_token', refresh_token: token.refresh_token }).then(json);
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
      return exchangeCode(code);
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
    });
});

function withoutParam(url, name) {
  var parsed = new URL(url, baseUrl);
  parsed.searchParams.delete(name);
  return parsed.pathname + parsed.search;
}

function signedInAt(url) {
  return signIn(url).then(function(response) {
    assert.equal(response.status, 302);
    return sessionCookie(response);
  });
}

function revoke(token, client) {
  return post('/oauth/revoke', { token: token }, { authorization: clientAuthorization(null, client) });
}

test('refuses an authorization request without a PKCE code_challenge, issuing no code', function() {
  var url = withoutParam(withoutParam(authorizeUrl('pkce'), 'code_challenge'), 'code_challenge_method');
  return signedInAt(url)
    .then(function(cookie) {
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      var callback = new URL(response.headers.get('location'));
      assert.equal(callback.origin + callback.pathname, CLIENT.redirectUri);
      assert.equal(callback.searchParams.get('error'), 'invalid_request');
      assert.equal(callback.searchParams.get('state'), 'pkce');
      assert.equal(callback.searchParams.get('code'), null);
    });
});

test('refuses an authorization request without state, issuing no code', function() {
  var url = withoutParam(authorizeUrl('unused'), 'state');
  return signedInAt(url)
    .then(function(cookie) {
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      var callback = new URL(response.headers.get('location'));
      assert.equal(callback.searchParams.get('error'), 'invalid_request');
      assert.equal(callback.searchParams.get('code'), null);
    });
});

test('refuses a code exchanged without its code_verifier or with another one', function() {
  return Promise.all([authorize('no-verifier'), authorize('wrong-verifier')])
    .then(function(callbacks) {
      return Promise.all([
        requestToken({
          grant_type: 'authorization_code',
          code: callbacks[0].searchParams.get('code'),
          redirect_uri: CLIENT.redirectUri
        }).then(json),
        exchangeCode(callbacks[1].searchParams.get('code'), { code_verifier: crypto.randomBytes(32).toString('base64url') })
      ]);
    })
    .then(function(results) {
      assert.equal(results[0].status, 400);
      assert.equal(results[0].body.error, 'invalid_request');
      assert.equal(results[0].body.access_token, undefined);
      assert.equal(results[1].status, 400);
      assert.equal(results[1].body.error, 'invalid_grant');
      assert.equal(results[1].body.access_token, undefined);
    });
});

test('revokes the whole rotation family when a rotated-out refresh token is replayed', function() {
  var first;
  var second;
  return userToken()
    .then(function(token) {
      first = token;
      return requestToken({ grant_type: 'refresh_token', refresh_token: first.refresh_token }).then(json);
    })
    .then(function(result) {
      assert.equal(result.status, 200);
      second = result.body;
      return getSecret('Bearer ' + first.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 401);
      return getSecret('Bearer ' + second.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return requestToken({ grant_type: 'refresh_token', refresh_token: first.refresh_token }).then(json);
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
      return getSecret('Bearer ' + second.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 401);
      return requestToken({ grant_type: 'refresh_token', refresh_token: second.refresh_token }).then(json);
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
    });
});

test('issues a machine client an access token for its own credentials, without a refresh token', function() {
  return requestToken({ grant_type: 'client_credentials' }, null, MACHINE)
    .then(json)
    .then(function(result) {
      assert.equal(result.status, 200);
      assert.equal(result.body.token_type, 'Bearer');
      assert.ok(result.body.expires_in > 0);
      assert.equal(result.body.refresh_token, undefined);
      return getSecret('Bearer ' + result.body.access_token);
    })
    .then(function(response) {
      assert.equal(response.status, 200);
    });
});

test('refuses client_credentials without the machine client\'s secret, and for a client not granted it', function() {
  return Promise.all([
    requestToken({ grant_type: 'client_credentials' }, 'wrong', MACHINE).then(json),
    post('/oauth/token', { grant_type: 'client_credentials', client_id: MACHINE.id }).then(json),
    requestToken({ grant_type: 'client_credentials' }).then(json)
  ]).then(function(results) {
    assert.deepEqual(results.slice(0, 2).map(function(result) {
      return [result.status, result.body.error, result.body.access_token];
    }), [
      [401, 'invalid_client', undefined],
      [401, 'invalid_client', undefined]
    ]);
    assert.equal(results[2].body.error, 'unauthorized_client');
    assert.equal(results[2].body.access_token, undefined);
  });
});

test('stops honouring a grant whose access or refresh token its client revokes', function() {
  return Promise.all([userToken(), userToken()])
    .then(function(tokens) {
      return Promise.all([revoke(tokens[0].access_token), revoke(tokens[1].refresh_token)])
        .then(function(responses) {
          assert.deepEqual(responses.map(function(response) {
            return response.status;
          }), [200, 200]);
          return Promise.all(tokens.map(function(token) {
            return Promise.all([
              getSecret('Bearer ' + token.access_token).then(function(response) {
                return response.status;
              }),
              requestToken({ grant_type: 'refresh_token', refresh_token: token.refresh_token }).then(json).then(function(result) {
                return result.body.error;
              })
            ]);
          }));
        });
    })
    .then(function(outcomes) {
      assert.deepEqual(outcomes, [[401, 'invalid_grant'], [401, 'invalid_grant']]);
    });
});

test('ends the successor when its client revokes a refresh token that rotation replaced', function() {
  var first;
  var second;
  return userToken()
    .then(function(token) {
      first = token;
      return requestToken({ grant_type: 'refresh_token', refresh_token: first.refresh_token }).then(json);
    })
    .then(function(result) {
      assert.equal(result.status, 200);
      second = result.body;
      return revoke(first.refresh_token);
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return Promise.all([
        getSecret('Bearer ' + second.access_token),
        requestToken({ grant_type: 'refresh_token', refresh_token: second.refresh_token }).then(json)
      ]);
    })
    .then(function(results) {
      assert.equal(results[0].status, 401);
      assert.equal(results[1].body.error, 'invalid_grant');
    });
});

test('ignores a revocation request from a client the token was not issued to', function() {
  return userToken().then(function(token) {
    return revoke(token.access_token, MACHINE)
      .then(function(response) {
        assert.equal(response.status, 200);
        return getSecret('Bearer ' + token.access_token);
      })
      .then(function(response) {
        assert.equal(response.status, 200);
      });
  });
});

test('takes consent only from this site\'s form, for the request it was shown for', function() {
  var first = authorizeUrl('first');
  var second = authorizeUrl('second');
  var cookie;
  var consent;

  return signedInAt(first)
    .then(function(signedIn) {
      cookie = signedIn;
      return fetch(baseUrl + first + '&consent=allow&approved=true', { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return fetch(baseUrl + first, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.text();
    })
    .then(function(html) {
      consent = hiddenInputs(html).consent;
      return post('/oauth/consent', { consent: 'forged' }, { cookie: cookie });
    })
    .then(function(response) {
      assert.equal(response.status, 400);
      return post('/oauth/consent', { consent: consent }, { cookie: cookie });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), first);
      return fetch(baseUrl + second, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
    });
});

test('uses a recorded consent once', function() {
  var url = authorizeUrl('once');
  var cookie;

  return signedInAt(url)
    .then(function(signedIn) {
      cookie = signedIn;
      return fetch(baseUrl + url, { headers: { cookie: cookie } });
    })
    .then(function(response) {
      return response.text();
    })
    .then(function(html) {
      return post(formAction(html), hiddenInputs(html), { cookie: cookie });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.ok(new URL(response.headers.get('location')).searchParams.get('code'));
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
    });
});

test('shows the consent page again, issuing no code, when the authorization request is reopened without consent', function() {
  var url = authorizeUrl('reopened');
  var cookie;

  return signedInAt(url)
    .then(function(signedIn) {
      cookie = signedIn;
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('location'), null);
      return response.text();
    })
    .then(function(html) {
      assert.match(html, /Allow example-client to access your account\?/);
    });
});

function introspect(token, client) {
  return post('/oauth/introspect', { token: token }, { authorization: clientAuthorization(null, client) }).then(json);
}

test('answers introspection only for the confidential client a token was issued to', function() {
  return userToken().then(function(token) {
    return Promise.all([introspect(token.access_token), introspect(token.access_token, MACHINE)])
      .then(function(results) {
        assert.equal(results[0].status, 200);
        assert.equal(results[0].body.active, true);
        assert.equal(results[0].body.client_id, CLIENT.id);
        assert.equal(results[1].status, 200);
        assert.deepEqual(results[1].body, { active: false });
      });
  });
});

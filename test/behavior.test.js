/**
 * The example's behaviour, driven over HTTP. Every later step of the migration
 * keeps these passing; a step changes one only where it changes the protocol
 * on purpose, and says so. From step 2 on, users sign in at an identity
 * provider: the local one from idp.json, or the one AUTH_ISSUER names (see
 * test/identity-provider.js). The tests reach the app and the provider only
 * over HTTP, filling in the provider's sign-in form the way a browser would.
 */

var assert = require('node:assert/strict');
var crypto = require('node:crypto');
var http = require('node:http');
var test = require('node:test');
var timers = require('node:timers/promises');
var identityProvider = require('./identity-provider');

var LONGEST_EXPIRY_WAIT_SECONDS = 60;

var provider;
var metadata;
var server;
var baseUrl;

function sessionCookie(response) {
  var cookie = response.headers.get('set-cookie');
  return cookie ? cookie.split(';')[0] : undefined;
}

function get(pathname, cookie) {
  return fetch(baseUrl + pathname, { redirect: 'manual', headers: cookie ? { cookie: cookie } : {} });
}

function basic(client) {
  return 'Basic ' + Buffer.from(encodeURIComponent(client.id) + ':' + encodeURIComponent(client.secret)).toString('base64');
}

function getSecret(authorization) {
  return fetch(baseUrl + '/secret', { headers: authorization ? { authorization: authorization } : {} });
}

// Cookies per origin, as a browser keeps them across the provider's pages.
function cookieJar() {
  var cookies = {};
  return {
    header: function(url) {
      var jar = cookies[new URL(url).origin] || {};
      return Object.keys(jar).map(function(name) {
        return name + '=' + jar[name];
      }).join('; ');
    },
    store: function(url, response) {
      var origin = new URL(url).origin;
      var jar = cookies[origin] = cookies[origin] || {};
      response.headers.getSetCookie().forEach(function(header) {
        var pair = header.split(';')[0];
        var separator = pair.indexOf('=');
        var name = pair.slice(0, separator).trim();
        var value = pair.slice(separator + 1).trim();
        if (!value || /;\s*max-age=0/i.test(header)) {
          delete jar[name];
        } else {
          jar[name] = value;
        }
      });
    }
  };
}

function attribute(tag, name) {
  var match = tag.match(new RegExp('\\s' + name + '\\s*=\\s*"([^"]*)"', 'i'));
  return match ? match[1].replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, '\'').replace(/&lt;/g, '<').replace(/&gt;/g, '>') : undefined;
}

function forms(html) {
  return (html.match(/<form\b[\s\S]*?<\/form>/gi) || []).map(function(markup) {
    return {
      action: attribute(markup.match(/<form\b[^>]*>/i)[0], 'action'),
      inputs: (markup.match(/<input\b[^>]*>/gi) || []).map(function(tag) {
        return { name: attribute(tag, 'name'), value: attribute(tag, 'value') || '', type: (attribute(tag, 'type') || 'text').toLowerCase(), autocomplete: attribute(tag, 'autocomplete') };
      }),
      buttons: (markup.match(/<button\b[^>]*>/gi) || []).map(function(tag) {
        return { name: attribute(tag, 'name'), value: attribute(tag, 'value') };
      })
    };
  });
}

// What a person does on the provider's page: sign in, or approve the request.
function fillIn(html, user) {
  var all = forms(html);
  var signIn = all.find(function(form) {
    return form.inputs.some(function(input) {
      return input.type === 'password';
    });
  });

  if (signIn) {
    var body = new URLSearchParams();
    signIn.inputs.forEach(function(input) {
      if (!input.name) {
        return;
      }
      if (input.type === 'password') {
        body.append(input.name, user.password);
      } else if (input.autocomplete === 'username' || input.name === 'username' || input.name === 'email') {
        body.append(input.name, user.username);
      } else if (input.type === 'hidden') {
        body.append(input.name, input.value);
      }
    });
    return { action: signIn.action, body: body, signIn: true };
  }

  var consent = all.find(function(form) {
    return form.buttons.some(function(button) {
      return /^(approve|allow|accept)$/i.test(button.value || '');
    });
  });

  if (consent) {
    var approval = new URLSearchParams();
    consent.inputs.forEach(function(input) {
      if (input.name && input.type === 'hidden') {
        approval.append(input.name, input.value);
      }
    });
    var approve = consent.buttons.find(function(button) {
      return /^(approve|allow|accept)$/i.test(button.value || '');
    });
    approval.append(approve.name, approve.value);
    return { action: consent.action, body: approval, signIn: false };
  }
}

/**
 * Follows the provider from an authorization URL until it redirects to the
 * app's registered callback, filling in its pages as `user`. Resolves with
 * that callback URL, or with `{ refused }` holding the page it stopped on.
 */
function atProvider(authorizationUrl, user, jar) {
  var callback = new URL(process.env.AUTH_REDIRECT_URI);
  var steps = 0;
  jar = jar || cookieJar();

  function request(url, init) {
    steps += 1;
    if (steps > 20) {
      throw new Error('The provider did not reach the callback within 20 requests');
    }
    return fetch(url, Object.assign({ redirect: 'manual' }, init, {
      headers: Object.assign({ cookie: jar.header(url) }, init && init.headers)
    })).then(function(response) {
      jar.store(url, response);
      var location = response.headers.get('location');
      if (response.status >= 300 && response.status < 400 && location) {
        var next = new URL(location, url);
        if (next.origin + next.pathname === callback.origin + callback.pathname) {
          return next;
        }
        return request(next.href);
      }
      return response.text().then(function(html) {
        var submission = response.status === 200 && fillIn(html, user);
        if (!submission || (submission.signIn && init && init.method === 'POST')) {
          return { refused: { status: response.status, html: html } };
        }
        return request(new URL(submission.action || url, url).href, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: submission.body
        });
      });
    });
  }

  return request(authorizationUrl);
}

/**
 * Signs in through the app as a browser would: /login, the provider's pages,
 * then the callback. Resolves with the callback's response, the session
 * cookie it set, and the cookie the browser held before it.
 */
function signIn(redirect, user) {
  var started;
  var before;
  return get('/login' + (redirect === undefined ? '' : '?redirect=' + encodeURIComponent(redirect)))
    .then(function(response) {
      assert.equal(response.status, 302);
      before = sessionCookie(response);
      started = new URL(response.headers.get('location'));
      return atProvider(started.href, user || provider.user);
    })
    .then(function(callback) {
      assert.ok(callback instanceof URL, 'the provider did not redirect to the callback');
      return get('/callback' + callback.search, before);
    })
    .then(function(response) {
      return { response: response, cookie: sessionCookie(response), before: before, authorization: started };
    });
}

function tokenRequest(client, params) {
  return fetch(metadata.token_endpoint, {
    method: 'POST',
    headers: { authorization: basic(client), 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params)
  }).then(function(response) {
    return response.json().then(function(body) {
      assert.equal(response.status, 200, JSON.stringify(body));
      return body;
    });
  });
}

function machineToken(client) {
  return tokenRequest(client, { grant_type: 'client_credentials' });
}

// A user's tokens for this app's client, from the provider's authorization
// code flow, as any client of the API would obtain them.
function userTokens() {
  var verifier = crypto.randomBytes(32).toString('base64url');
  var url = new URL(metadata.authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: process.env.AUTH_CLIENT_ID,
    redirect_uri: process.env.AUTH_REDIRECT_URI,
    scope: 'openid profile',
    state: crypto.randomBytes(16).toString('base64url'),
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256'
  });
  return atProvider(url.href, provider.user).then(function(callback) {
    assert.ok(callback instanceof URL, 'the provider did not redirect to the callback');
    return tokenRequest({ id: process.env.AUTH_CLIENT_ID, secret: process.env.AUTH_CLIENT_SECRET }, {
      grant_type: 'authorization_code',
      code: callback.searchParams.get('code'),
      redirect_uri: process.env.AUTH_REDIRECT_URI,
      code_verifier: verifier
    });
  });
}

test.before(function() {
  return identityProvider.start().then(function(started) {
    provider = started;
    return fetch(new URL('.well-known/openid-configuration', process.env.AUTH_ISSUER.replace(/\/?$/, '/')));
  }).then(function(response) {
    assert.equal(response.status, 200);
    return response.json();
  }).then(function(document) {
    metadata = document;
    server = http.createServer(require('../index.js'));
    return new Promise(function(resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
  }).then(function() {
    baseUrl = 'http://127.0.0.1:' + server.address().port;
  });
});

test.after(function() {
  return new Promise(function(resolve) {
    if (!server) {
      return resolve();
    }
    server.closeAllConnections();
    server.close(resolve);
  }).then(function() {
    return provider && provider.close();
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

test('sends a signed-out user to the identity provider with PKCE and state, and back to the page they asked for', function() {
  var signedIn;
  return get('/home')
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), '/login?redirect=%2Fhome');
      return signIn('/home');
    })
    .then(function(result) {
      signedIn = result;
      var authorization = result.authorization;
      assert.equal(authorization.origin + authorization.pathname, metadata.authorization_endpoint);
      assert.equal(authorization.searchParams.get('response_type'), 'code');
      assert.equal(authorization.searchParams.get('client_id'), process.env.AUTH_CLIENT_ID);
      assert.equal(authorization.searchParams.get('redirect_uri'), process.env.AUTH_REDIRECT_URI);
      assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256');
      assert.match(authorization.searchParams.get('code_challenge'), /^[A-Za-z0-9_-]{43}$/);
      assert.ok(authorization.searchParams.get('state').length >= 16);
      assert.ok(authorization.searchParams.get('scope').split(' ').includes('openid'));
      assert.equal(result.response.status, 302);
      assert.equal(result.response.headers.get('location'), '/home');
      return get('/home', signedIn.cookie);
    })
    .then(function(response) {
      assert.equal(response.status, 200);
      return response.text();
    })
    .then(function(html) {
      assert.match(html, new RegExp('Signed in as ' + provider.user.username));
    });
});

test('starts a new HttpOnly SameSite=Lax session at sign-in and stops honouring the one that started it', function() {
  return signIn('/home').then(function(result) {
    var header = result.response.headers.get('set-cookie');
    assert.match(header, /;\s*SameSite=Lax/i);
    assert.match(header, /;\s*HttpOnly/i);
    assert.ok(result.before);
    assert.ok(result.cookie);
    assert.notEqual(result.cookie, result.before);
    return Promise.all([get('/home', result.before), get('/home', result.cookie)]).then(function(responses) {
      assert.equal(responses[0].status, 302);
      assert.equal(responses[0].headers.get('location'), '/login?redirect=%2Fhome');
      assert.equal(responses[1].status, 200);
    });
  });
});

test('only returns to a path on this site after sign-in', function() {
  var targets = [
    '//evil.example/',
    '/\\evil.example/',
    'https://evil.example/',
    '/.//evil.example/',
    '/x/..//evil.example/',
    '/%2e//evil.example/',
    '/./\\evil.example/',
    '/public?from=login'
  ];
  return Promise.all(targets.map(function(target) {
    return signIn(target).then(function(result) {
      assert.equal(result.response.status, 302);
      return result.response.headers.get('location');
    });
  })).then(function(locations) {
    assert.deepEqual(locations, ['/home', '/home', '/home', '/home', '/home', '/home', '/home', '/public?from=login']);
  });
});

test('refuses a wrong password at the identity provider, which then sends no code to the app', function() {
  return get('/login').then(function(response) {
    assert.equal(response.status, 302);
    return atProvider(response.headers.get('location'), { username: provider.user.username, password: 'wrong-password' });
  }).then(function(outcome) {
    assert.ok(!(outcome instanceof URL), 'the provider redirected to the callback');
    assert.ok(outcome.refused.status >= 200 && outcome.refused.status < 500);
  });
});

test('refuses a callback for a sign-in this browser did not start, leaving the code unspent', function() {
  var attacker;
  var callback;
  return get('/login')
    .then(function(response) {
      attacker = sessionCookie(response);
      return atProvider(response.headers.get('location'), provider.user);
    })
    .then(function(url) {
      callback = url;
      return get('/login');
    })
    .then(function(response) {
      var victim = sessionCookie(response);
      return Promise.all([get('/callback' + callback.search, victim), get('/callback' + callback.search)])
        .then(function(responses) {
          assert.deepEqual(responses.map(function(r) {
            return [r.status, sessionCookie(r)];
          }), [[400, undefined], [400, undefined]]);
          return get('/home', victim);
        });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      return get('/callback' + callback.search, attacker);
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), '/home');
    });
});

test('refuses a callback with an unknown state, an error or no code', function() {
  return get('/login').then(function(response) {
    var cookie = sessionCookie(response);
    var state = new URL(response.headers.get('location')).searchParams.get('state');
    var iss = encodeURIComponent(metadata.issuer);
    return Promise.all([
      get('/callback?code=forged&state=forged&iss=' + iss, cookie),
      get('/callback?code=forged&state=__proto__&iss=' + iss, cookie),
      get('/callback?error=access_denied&state=' + state + '&iss=' + iss, cookie),
      get('/callback?state=' + state + '&iss=' + iss, cookie)
    ]);
  }).then(function(responses) {
    assert.deepEqual(responses.map(function(response) {
      return [response.status, sessionCookie(response)];
    }), [[400, undefined], [400, undefined], [400, undefined], [400, undefined]]);
  });
});

test('refuses a callback that names another issuer, then still completes the genuine one', function() {
  var cookie;
  var callback;
  return get('/login')
    .then(function(response) {
      cookie = sessionCookie(response);
      return atProvider(response.headers.get('location'), provider.user);
    })
    .then(function(url) {
      callback = url;
      assert.equal(callback.searchParams.get('iss'), metadata.issuer);
      var forged = new URL(callback.href);
      forged.searchParams.set('iss', 'https://attacker.example');
      return get('/callback' + forged.search, cookie);
    })
    .then(function(response) {
      assert.equal(response.status, 400);
      return get('/callback' + callback.search, cookie);
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), '/home');
    });
});

test('serves the secret area to the provider\'s access tokens for this API, a user\'s and a machine client\'s', function() {
  return Promise.all([userTokens(), machineToken(provider.machine)]).then(function(tokens) {
    return Promise.all(tokens.map(function(token) {
      assert.equal(token.token_type, 'Bearer');
      return getSecret('Bearer ' + token.access_token).then(function(response) {
        return response.text().then(function(text) {
          return [response.status, text];
        });
      });
    }));
  }).then(function(results) {
    assert.deepEqual(results, [[200, 'Secret area'], [200, 'Secret area']]);
  });
});

test('refuses the secret area without a token', function() {
  return getSecret().then(function(response) {
    assert.equal(response.status, 401);
    assert.match(response.headers.get('www-authenticate'), /^Bearer\b/);
  });
});

function jwtParts(token) {
  var parts = token.split('.');
  assert.equal(parts.length, 3, 'not a JWT');
  return {
    header: JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')),
    claims: JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  };
}

test('refuses a token the provider issued for another audience', function() {
  return machineToken(provider.otherAudience).then(function(token) {
    var jwt = jwtParts(token.access_token);
    assert.equal(jwt.header.typ.toLowerCase(), 'at+jwt');
    assert.equal(jwt.claims.iss, metadata.issuer);
    assert.ok([].concat(jwt.claims.aud).length > 0);
    assert.ok(!([].concat(jwt.claims.aud).includes(process.env.AUTH_AUDIENCE)));
    return getSecret('Bearer ' + token.access_token);
  }).then(function(response) {
    assert.equal(response.status, 401);
    assert.match(response.headers.get('www-authenticate'), /error="invalid_token"/);
  });
});

test('refuses an ID token, and a token that is not one, as an access token', function() {
  return userTokens().then(function(tokens) {
    assert.ok(tokens.id_token);
    return Promise.all([getSecret('Bearer ' + tokens.id_token), getSecret('Bearer not-a-token')]);
  }).then(function(responses) {
    assert.deepEqual(responses.map(function(response) {
      return response.status;
    }), [401, 401]);
  });
});

test('refuses an access token once it expires', function(t) {
  return userTokens().then(function(tokens) {
    if (tokens.expires_in > LONGEST_EXPIRY_WAIT_SECONDS) {
      t.skip('access tokens live ' + tokens.expires_in + ' s here; the test waits at most ' + LONGEST_EXPIRY_WAIT_SECONDS + ' s');
      return;
    }
    return getSecret('Bearer ' + tokens.access_token)
      .then(function(response) {
        assert.equal(response.status, 200);
        return timers.setTimeout(tokens.expires_in * 1000 + 1500);
      })
      .then(function() {
        return getSecret('Bearer ' + tokens.access_token);
      })
      .then(function(response) {
        assert.equal(response.status, 401);
        assert.match(response.headers.get('www-authenticate'), /error="invalid_token"/);
      });
  });
});

test('signs out: ends the app session, then sends the browser to the provider\'s end-session endpoint when it advertises one', function() {
  var cookie;
  return signIn('/home')
    .then(function(result) {
      cookie = result.cookie;
      return fetch(baseUrl + '/logout', { method: 'POST', redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.match(response.headers.get('set-cookie'), /^connect\.sid=;.*Expires=Thu, 01 Jan 1970/);
      var location = new URL(response.headers.get('location'), baseUrl);
      if (metadata.end_session_endpoint) {
        assert.equal(location.origin + location.pathname, metadata.end_session_endpoint);
        assert.equal(location.searchParams.get('client_id'), process.env.AUTH_CLIENT_ID);
        assert.ok(location.searchParams.get('id_token_hint'));
      } else {
        assert.equal(location.href, baseUrl + '/public');
      }
      return get('/home', cookie);
    })
    .then(function(response) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), '/login?redirect=%2Fhome');
    });
});

test('does not sign out on a GET, so a link or an image cannot sign a user out', function() {
  return signIn('/home').then(function(result) {
    return get('/logout', result.cookie).then(function(response) {
      assert.equal(response.status, 404);
      return get('/home', result.cookie);
    });
  }).then(function(response) {
    assert.equal(response.status, 200);
  });
});

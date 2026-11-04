/**
 * The cutover from step 0's storage, against a real database. Unlike the
 * behaviour tests, these read the tables: they build a database as step 0
 * left it, with rows written the way oauth2-server wrote them, apply the
 * migration, and check what the app then honours and what it keeps at rest.
 */

var assert = require('node:assert/strict');
var crypto = require('node:crypto');
var fs = require('node:fs');
var http = require('node:http');
var path = require('node:path');
var test = require('node:test');
var pg = require('pg');
var migrate = require('../scripts/migrate-db').migrate;

var root = path.join(__dirname, '..');
var CLIENT = { id: 'example-client', secret: 'example-secret', redirectUri: 'http://localhost:3001/callback' };
var ALICE = '2f0e5a8c-6a8e-4c5e-9a4e-5a6f1c2b3d01';
var LEGACY = {
  accessToken: crypto.randomBytes(20).toString('hex'),
  refreshToken: crypto.randomBytes(20).toString('hex'),
  code: crypto.randomBytes(20).toString('hex')
};
var VERIFIER = crypto.randomBytes(32).toString('base64url');
var CHALLENGE = crypto.createHash('sha256').update(VERIFIER).digest('base64url');

var db;
var server;
var baseUrl;

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function form(pathname, params, headers) {
  return fetch(baseUrl + pathname, {
    method: 'POST',
    redirect: 'manual',
    headers: Object.assign({ 'content-type': 'application/x-www-form-urlencoded' }, headers || {}),
    body: new URLSearchParams(params)
  });
}

function requestToken(params, secret) {
  var credentials = Buffer.from(CLIENT.id + ':' + (secret || CLIENT.secret)).toString('base64');
  return form('/oauth/token', params, { authorization: 'Basic ' + credentials }).then(function(response) {
    return response.json().then(function(body) {
      return { status: response.status, body: body };
    });
  });
}

function getSecret(accessToken) {
  return fetch(baseUrl + '/secret', { headers: { authorization: 'Bearer ' + accessToken } });
}

function stepZeroDatabase() {
  var hour = 60 * 60 * 1000;
  return db.query('DROP TABLE IF EXISTS oauth_tokens, oauth_authorization_codes, oauth_clients, users')
    .then(function() {
      return db.query(fs.readFileSync(path.join(root, 'schema.sql'), 'utf8'));
    })
    .then(function() {
      return db.query('INSERT INTO oauth_clients (client_id, client_secret, redirect_uri) VALUES ($1, $2, $3)', [CLIENT.id, CLIENT.secret, CLIENT.redirectUri]);
    })
    .then(function() {
      return db.query('INSERT INTO users (id, username, password) VALUES ($1, $2, $3)', [ALICE, 'alice', 'alice-password']);
    })
    .then(function() {
      return db.query('INSERT INTO oauth_tokens(id, access_token, access_token_expires_on, client_id, refresh_token, refresh_token_expires_on, user_id) VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6)', [
        LEGACY.accessToken,
        new Date(Date.now() + hour),
        CLIENT.id,
        LEGACY.refreshToken,
        new Date(Date.now() + 24 * hour),
        ALICE
      ]);
    })
    .then(function() {
      return db.query('INSERT INTO oauth_authorization_codes(authorization_code, expires_at, redirect_uri, client_id, user_id) VALUES ($1, $2, $3, $4, $5)', [
        LEGACY.code,
        new Date(Date.now() + hour),
        CLIENT.redirectUri,
        CLIENT.id,
        ALICE
      ]);
    });
}

function issueCode(state) {
  var url = '/oauth/authorize?' + new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT.id,
    redirect_uri: CLIENT.redirectUri,
    state: state,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256'
  });
  var cookie;

  return form('/login', { username: 'alice', password: 'alice-password', redirect: url })
    .then(function(response) {
      cookie = response.headers.get('set-cookie').split(';')[0];
      return fetch(baseUrl + url, { headers: { cookie: cookie } });
    })
    .then(function(response) {
      return response.text();
    })
    .then(function(html) {
      return form('/oauth/consent', { consent: html.match(/name="consent" value="([^"]*)"/)[1] }, { cookie: cookie });
    })
    .then(function() {
      return fetch(baseUrl + url, { redirect: 'manual', headers: { cookie: cookie } });
    })
    .then(function(response) {
      return new URL(response.headers.get('location')).searchParams.get('code');
    });
}

function rowsContaining(value) {
  return db.query("SELECT 'oauth_tokens' AS source FROM oauth_tokens t WHERE strpos(t::text, $1) > 0 UNION ALL SELECT 'oauth_authorization_codes' FROM oauth_authorization_codes c WHERE strpos(c::text, $1) > 0 UNION ALL SELECT 'oauth_clients' FROM oauth_clients c WHERE strpos(c::text, $1) > 0", [value])
    .then(function(result) {
      return result.rows.map(function(row) {
        return row.source;
      });
    });
}

test.before(function() {
  db = new pg.Client({ connectionString: process.env.DATABASE_URL });
  return db.connect()
    .then(stepZeroDatabase)
    .then(function() {
      return migrate(db);
    })
    .then(function() {
      server = http.createServer();
      return new Promise(function(resolve) {
        server.listen(0, '127.0.0.1', resolve);
      });
    })
    .then(function() {
      baseUrl = 'http://127.0.0.1:' + server.address().port;
      process.env.ISSUER = baseUrl;
      server.on('request', require('../index.js'));
    });
});

test.after(function() {
  return new Promise(function(resolve) {
    server.close(resolve);
  }).then(function() {
    return Promise.all([require('../model').close(), db.end()]);
  });
});

test('hashes the client secret, access token and refresh token in place, keeping no plain copy', function() {
  return Promise.all([
    db.query('SELECT client_secret, grants FROM oauth_clients WHERE client_id = $1', [CLIENT.id]),
    db.query('SELECT access_token, refresh_token, family_id IS NOT NULL AS has_family FROM oauth_tokens'),
    rowsContaining(CLIENT.secret),
    rowsContaining(LEGACY.accessToken),
    rowsContaining(LEGACY.refreshToken)
  ]).then(function(results) {
    assert.deepEqual(results[0].rows, [{ client_secret: sha256(CLIENT.secret), grants: ['authorization_code', 'refresh_token'] }]);
    assert.deepEqual(results[1].rows, [{ access_token: sha256(LEGACY.accessToken), refresh_token: sha256(LEGACY.refreshToken), has_family: true }]);
    assert.deepEqual(results.slice(2), [[], [], []]);
  });
});

test('keys oauth_clients by client_id alone', function() {
  return db.query("SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) WHERE i.indrelid = 'oauth_clients'::regclass AND i.indisprimary")
    .then(function(result) {
      assert.deepEqual(result.rows, [{ attname: 'client_id' }]);
    });
});

test('drops the authorization codes outstanding at the cutover', function() {
  return db.query('SELECT count(*)::int AS count FROM oauth_authorization_codes')
    .then(function(result) {
      assert.equal(result.rows[0].count, 0);
      return requestToken({ grant_type: 'authorization_code', code: LEGACY.code, redirect_uri: CLIENT.redirectUri, code_verifier: VERIFIER });
    })
    .then(function(result) {
      assert.equal(result.status, 400);
      assert.equal(result.body.error, 'invalid_grant');
    });
});

test('refuses to apply the migration a second time, leaving the digests as they were', function() {
  return migrate(db)
    .then(function() {
      assert.fail('the migration ran twice');
    }, function(error) {
      assert.match(error.message, /already been applied/);
      return db.query('SELECT client_secret FROM oauth_clients WHERE client_id = $1', [CLIENT.id]);
    })
    .then(function(result) {
      assert.equal(result.rows[0].client_secret, sha256(CLIENT.secret));
    });
});

test('authenticates the migrated client with the secret it had before the cutover', function() {
  return Promise.all([
    requestToken({ grant_type: 'refresh_token', refresh_token: 'not-a-token' }, 'wrong'),
    requestToken({ grant_type: 'refresh_token', refresh_token: 'not-a-token' })
  ]).then(function(results) {
    assert.equal(results[0].body.error, 'invalid_client');
    assert.equal(results[1].body.error, 'invalid_grant');
  });
});

test('honours an access token issued before the cutover, then refreshes its refresh token into new tokens once', function() {
  var rotated;
  return getSecret(LEGACY.accessToken)
    .then(function(response) {
      assert.equal(response.status, 200);
      return requestToken({ grant_type: 'refresh_token', refresh_token: LEGACY.refreshToken });
    })
    .then(function(result) {
      assert.equal(result.status, 200);
      rotated = result.body;
      return Promise.all([getSecret(rotated.access_token), getSecret(LEGACY.accessToken)]);
    })
    .then(function(responses) {
      assert.deepEqual(responses.map(function(response) {
        return response.status;
      }), [200, 401]);
      return requestToken({ grant_type: 'refresh_token', refresh_token: LEGACY.refreshToken });
    })
    .then(function(result) {
      assert.equal(result.body.error, 'invalid_grant');
      return Promise.all([
        getSecret(rotated.access_token),
        requestToken({ grant_type: 'refresh_token', refresh_token: rotated.refresh_token })
      ]);
    })
    .then(function(results) {
      assert.equal(results[0].status, 401);
      assert.equal(results[1].body.error, 'invalid_grant');
    });
});

test('keeps authorization codes and the tokens issued for them only as SHA-256 digests', function() {
  var code;
  return issueCode('at-rest')
    .then(function(issued) {
      code = issued;
      return Promise.all([
        db.query('SELECT authorization_code, code_challenge FROM oauth_authorization_codes'),
        rowsContaining(code)
      ]);
    })
    .then(function(results) {
      assert.deepEqual(results[0].rows, [{ authorization_code: sha256(code), code_challenge: CHALLENGE }]);
      assert.deepEqual(results[1], []);
      return requestToken({ grant_type: 'authorization_code', code: code, redirect_uri: CLIENT.redirectUri, code_verifier: VERIFIER });
    })
    .then(function(result) {
      assert.equal(result.status, 200);
      return Promise.all([
        db.query('SELECT authorization_code, code_verifier_hash FROM oauth_tokens WHERE access_token = $1 AND refresh_token = $2', [
          sha256(result.body.access_token),
          sha256(result.body.refresh_token)
        ]),
        rowsContaining(result.body.access_token),
        rowsContaining(result.body.refresh_token),
        rowsContaining(code)
      ]);
    })
    .then(function(results) {
      assert.deepEqual(results[0].rows, [{ authorization_code: sha256(code), code_verifier_hash: sha256(VERIFIER) }]);
      assert.deepEqual(results.slice(1), [[], [], []]);
    });
});

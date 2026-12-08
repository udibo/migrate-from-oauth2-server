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
var timers = require('node:timers/promises');
var pg = require('pg');
var migrate = require('../scripts/migrate-db').migrate;

var root = path.join(__dirname, '..');
var CLIENT = { id: 'example-client', secret: 'example-secret', redirectUri: 'http://localhost:3001/callback' };
var ALICE = '2f0e5a8c-6a8e-4c5e-9a4e-5a6f1c2b3d01';
var EMPTY_SECRET_CLIENT = 'legacy-empty-secret';
var LEGACY_CLIENTS = [
  { id: 'legacy-plus', secret: 'plus+secret' },
  { id: 'legacy-percent', secret: 'percent%41secret' },
  { id: 'legacy-accent', secret: 's\u00e9cret-\u00fcn\u00efcode' },
  { id: 'legacy-space', secret: 'space secret' }
];
var PUBLIC_CLIENT = 'storage-public';
var LEGACY = {
  accessToken: crypto.randomBytes(20).toString('hex'),
  refreshToken: crypto.randomBytes(20).toString('hex'),
  code: crypto.randomBytes(20).toString('hex')
};
var VERIFIER = crypto.randomBytes(32).toString('base64url');
var CHALLENGE = crypto.createHash('sha256').update(VERIFIER).digest('base64url');

var db;
var server;
var checkpoints = {};
var HELD_SNAPSHOT_MS = 1000;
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

function json(response) {
  return response.json().then(function(body) {
    return { status: response.status, body: body };
  });
}

function basic(id, secret) {
  return 'Basic ' + Buffer.from(id + ':' + secret, 'utf8').toString('base64');
}

function formEncoded(value) {
  return new URLSearchParams({ v: value }).toString().slice(2);
}

function requestToken(params, secret) {
  return form('/oauth/token', params, { authorization: basic(CLIENT.id, secret || CLIENT.secret) }).then(json);
}

function getSecret(accessToken) {
  return fetch(baseUrl + '/secret', { headers: { authorization: 'Bearer ' + accessToken } });
}

function stepZeroDatabase(db) {
  var hour = 60 * 60 * 1000;
  var clients = [{ id: CLIENT.id, secret: CLIENT.secret }, { id: EMPTY_SECRET_CLIENT, secret: '' }].concat(LEGACY_CLIENTS);
  return db.query('DROP TABLE IF EXISTS oauth_revoked_families, oauth_tokens, oauth_authorization_codes, oauth_clients, users')
    .then(function() {
      return db.query(fs.readFileSync(path.join(root, 'schema.sql'), 'utf8'));
    })
    .then(function() {
      return db.query('INSERT INTO oauth_clients (client_id, client_secret, redirect_uri) SELECT unnest($1::text[]), unnest($2::text[]), $3', [
        clients.map(function(client) {
          return client.id;
        }),
        clients.map(function(client) {
          return client.secret;
        }),
        CLIENT.redirectUri
      ]);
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

function issueCode(state, clientId) {
  var url = '/oauth/authorize?' + new URLSearchParams({
    response_type: 'code',
    client_id: clientId || CLIENT.id,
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

function filesContaining(values) {
  var tables = ['oauth_clients', 'oauth_tokens', 'oauth_authorization_codes'];
  return db.query('SELECT c.relname, pg_read_binary_file(pg_relation_filepath(c.oid)) AS bytes FROM pg_class c WHERE c.oid = ANY($1::text[]::regclass[]) OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = ANY($1::text[]::regclass[]))', [tables])
    .then(function(result) {
      return result.rows.filter(function(row) {
        return values.some(function(value) {
          return row.bytes.includes(Buffer.from(value, 'utf8'));
        });
      }).map(function(row) {
        return row.relname;
      }).sort();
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

function requestedCheckpoints() {
  return db.query("SELECT to_regclass('pg_catalog.pg_stat_checkpointer') IS NOT NULL AS checkpointer")
    .then(function(result) {
      return db.query(result.rows[0].checkpointer
        ? 'SELECT num_requested::bigint AS count FROM pg_stat_checkpointer'
        : 'SELECT checkpoints_req::bigint AS count FROM pg_stat_bgwriter');
    })
    .then(function(result) {
      return Number(result.rows[0].count);
    });
}

function takeSnapshot() {
  return db.connect().then(function(holder) {
    return holder.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
      .then(function() {
        return holder.query('SELECT 1');
      })
      .then(function() {
        return function release() {
          return holder.query('COMMIT').finally(function() {
            holder.release();
          });
        };
      });
  });
}

function migrateOnOwnConnection(prepare, whileMigrating) {
  return db.connect().then(function(client) {
    return (prepare ? prepare(client) : Promise.resolve())
      .then(function() {
        return Promise.all([
          migrate(client),
          whileMigrating ? whileMigrating() : Promise.resolve()
        ]);
      })
      .then(function() {
        client.release();
      }, function(error) {
        client.release();
        throw error;
      });
  });
}

test.before(function() {
  db = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  return requestedCheckpoints()
    .then(function(count) {
      checkpoints.before = count;
      var release;
      return migrateOnOwnConnection(function(client) {
        return stepZeroDatabase(client)
          .then(takeSnapshot)
          .then(function(releaseSnapshot) {
            release = releaseSnapshot;
          });
      }, function() {
        return timers.setTimeout(HELD_SNAPSHOT_MS).then(function() {
          return release();
        });
      });
    })
    .then(requestedCheckpoints)
    .then(function(count) {
      checkpoints.after = count;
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

test('leaves no plain-text secret, token or code in the table or index files once the migration has run, even past a transaction that still saw them', function() {
  var plainText = [CLIENT.secret, LEGACY.accessToken, LEGACY.refreshToken, LEGACY.code].concat(LEGACY_CLIENTS.map(function(client) {
    return client.secret;
  }));
  return filesContaining(plainText).then(function(relations) {
    assert.deepEqual(relations, []);
  });
});

test('runs a CHECKPOINT once the migration has committed', function() {
  assert.ok(checkpoints.after > checkpoints.before, JSON.stringify(checkpoints));
});

test('hashes the client secret, access token and refresh token in place, keeping no plain copy in any live row', function() {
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
  return migrateOnOwnConnection()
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

test('leaves a client that had an empty secret with no grant, so it cannot obtain tokens as a public client', function() {
  return db.query('SELECT client_secret, grants FROM oauth_clients WHERE client_id = $1', [EMPTY_SECRET_CLIENT])
    .then(function(result) {
      assert.deepEqual(result.rows, [{ client_secret: null, grants: [] }]);
      return Promise.all([
        form('/oauth/token', { grant_type: 'refresh_token', refresh_token: LEGACY.refreshToken, client_id: EMPTY_SECRET_CLIENT }).then(json),
        form('/oauth/token', { grant_type: 'client_credentials' }, { authorization: basic(EMPTY_SECRET_CLIENT, '') }).then(json)
      ]);
    })
    .then(function(results) {
      assert.deepEqual(results.map(function(result) {
        return [result.body.error, result.body.access_token];
      }), [['unauthorized_client', undefined], ['invalid_client', undefined]]);
    });
});

test('authenticates a secret with +, % or non-ASCII characters over Basic only when it is form-encoded first', function() {
  return Promise.all(LEGACY_CLIENTS.map(function(client) {
    var params = { grant_type: 'refresh_token', refresh_token: 'not-a-token' };
    return Promise.all([
      form('/oauth/token', params, { authorization: basic(client.id, client.secret) }).then(json),
      form('/oauth/token', params, { authorization: basic(client.id, formEncoded(client.secret)) }).then(json),
      form('/oauth/token', Object.assign({ client_id: client.id, client_secret: client.secret }, params)).then(json)
    ]).then(function(results) {
      return [client.id].concat(results.map(function(result) {
        return result.body.error;
      }));
    });
  })).then(function(outcomes) {
    assert.deepEqual(outcomes, [
      ['legacy-plus', 'invalid_client', 'invalid_grant', 'invalid_grant'],
      ['legacy-percent', 'invalid_client', 'invalid_grant', 'invalid_grant'],
      ['legacy-accent', 'invalid_client', 'invalid_grant', 'invalid_grant'],
      ['legacy-space', 'invalid_grant', 'invalid_grant', 'invalid_grant']
    ]);
  });
});

test('answers introspection only for the confidential client a token was issued to, and refuses a public client', function() {
  return db.query("INSERT INTO oauth_clients (client_id, client_secret, redirect_uri, grants) VALUES ($1, NULL, $2, '{authorization_code,refresh_token}')", [PUBLIC_CLIENT, CLIENT.redirectUri])
    .then(function() {
      return issueCode('public', PUBLIC_CLIENT);
    })
    .then(function(code) {
      return form('/oauth/token', { grant_type: 'authorization_code', code: code, redirect_uri: CLIENT.redirectUri, code_verifier: VERIFIER, client_id: PUBLIC_CLIENT }).then(json);
    })
    .then(function(issued) {
      assert.equal(issued.status, 200);
      return Promise.all([
        form('/oauth/introspect', { token: LEGACY.accessToken }, { authorization: basic(CLIENT.id, CLIENT.secret) }).then(json),
        form('/oauth/introspect', { token: LEGACY.accessToken, client_id: PUBLIC_CLIENT }).then(json),
        form('/oauth/introspect', { token: issued.body.access_token, client_id: PUBLIC_CLIENT }).then(json)
      ]);
    })
    .then(function(results) {
      assert.equal(results[0].status, 200);
      assert.equal(results[0].body.active, true);
      assert.equal(results[0].body.sub, ALICE);
      assert.deepEqual(results.slice(1).map(function(result) {
        return [result.status, result.body.error];
      }), [[401, 'invalid_client'], [401, 'invalid_client']]);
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

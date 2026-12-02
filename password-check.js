/**
 * Step 4's password check: the endpoint Udibo calls when a user imported with
 * `remotePassword` signs in for the first time. It answers for the step-1
 * users table, which keeps every password until the migration's end date.
 *
 *   npm run password-check
 *
 * Reads DATABASE_URL and PASSWORD_MIGRATION_SECRET (the `pmsec_` signing
 * secret Udibo shows once when the source is created). Serves HTTPS when
 * PASSWORD_CHECK_TLS_CERT and PASSWORD_CHECK_TLS_KEY name PEM files, plain
 * HTTP otherwise, for a TLS-terminating proxy in front of it. Listens on
 * PASSWORD_CHECK_HOST (127.0.0.1) and PASSWORD_CHECK_PORT (3001), and answers
 * POST /password-check only. It never logs a request body.
 */

var crypto = require('node:crypto');
var fs = require('node:fs');
var http = require('node:http');
var https = require('node:https');
var pg = require('pg');

var PATH = '/password-check';
var SECRET_PREFIX = 'pmsec_';
var TIMESTAMP_TOLERANCE_SECONDS = 5 * 60;
var MAX_BODY_BYTES = 64 * 1024;
var MAX_FAILURES = 10;
var FAILURE_WINDOW_MS = 15 * 60 * 1000;
var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function base64urlToBytes(value) {
  return Buffer.from(value, 'base64url');
}

function signingKey(secret) {
  if (typeof secret !== 'string' || !secret.startsWith(SECRET_PREFIX)) {
    return null;
  }
  var key = base64urlToBytes(secret.slice(SECRET_PREFIX.length));
  return key.byteLength === 32 ? key : null;
}

/**
 * Checks a request's `udibo-migration-*` headers against `secret` and returns
 * the parsed body, or null when the signature, timestamp or id does not hold.
 * `now` is Unix milliseconds.
 */
function verifyMigrationRequest(body, headers, secret, now) {
  var id = headers.get('udibo-migration-id');
  var timestamp = Number(headers.get('udibo-migration-timestamp'));
  var header = headers.get('udibo-migration-signature');
  if (!id || !header || !Number.isInteger(timestamp)) {
    return null;
  }
  if (Math.abs(now / 1000 - timestamp) > TIMESTAMP_TOLERANCE_SECONDS) {
    return null;
  }

  var key = signingKey(secret);
  if (key === null) {
    return null;
  }
  var mac = crypto.createHmac('sha256', key).update(id + '.' + timestamp + '.' + body).digest('base64url');
  var expected = Buffer.from('v1,' + mac);
  var signed = header.split(' ').some(function(entry) {
    var candidate = Buffer.from(entry);
    return candidate.byteLength === expected.byteLength && crypto.timingSafeEqual(candidate, expected);
  });
  if (!signed) {
    return null;
  }

  var message;
  try {
    message = JSON.parse(body);
  } catch (error) {
    return null;
  }
  return message !== null && typeof message === 'object' && message.id === id ? message : null;
}

/**
 * Answers one request from Udibo, following the endpoint contract in Udibo's
 * password migration guide: 401 for anything unsigned, the id for a test
 * call, and `match` with the subject only when `checkPassword(subject,
 * password)` resolves true.
 */
async function handleMigrationRequest(request, secret, checkPassword, now) {
  var body = await request.text();
  var message = verifyMigrationRequest(body, request.headers, secret, now === undefined ? Date.now() : now);
  if (message === null) {
    return new Response(null, { status: 401 });
  }
  if (message.type === 'ping') {
    return Response.json({ id: message.id });
  }
  if (message.type !== 'password.verify' || typeof message.password !== 'string') {
    return new Response(null, { status: 400 });
  }
  if (typeof message.subject !== 'string') {
    return Response.json({ id: message.id, result: 'no_match' });
  }

  var matched = await checkPassword(message.subject, message.password);
  return Response.json(matched
    ? { id: message.id, result: 'match', subject: message.subject }
    : { id: message.id, result: 'no_match' });
}

function digest(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Counts failed checks per subject in this process. After `maxFailures`
 * within `windowMs` the subject is refused until the window passes; a match
 * clears its count. `now` returns Unix milliseconds.
 */
function createFailureLimit(options) {
  var maxFailures = (options && options.maxFailures) || MAX_FAILURES;
  var windowMs = (options && options.windowMs) || FAILURE_WINDOW_MS;
  var now = (options && options.now) || Date.now;
  var failures = new Map();

  function current(subject) {
    var entry = failures.get(subject);
    if (entry && now() - entry.since >= windowMs) {
      failures.delete(subject);
      return undefined;
    }
    return entry;
  }

  return {
    isLocked: function(subject) {
      var entry = current(subject);
      return entry !== undefined && entry.count >= maxFailures;
    },
    fail: function(subject) {
      var entry = current(subject);
      if (entry) {
        entry.count += 1;
      } else {
        failures.set(subject, { count: 1, since: now() });
      }
    },
    clear: function(subject) {
      failures.delete(subject);
    }
  };
}

/**
 * Returns the `checkPassword(subject, password)` the handler calls: it reads
 * the users row whose `id` is `subject` (in the lowercase form the export
 * writes) through `db` and compares the password, refusing a subject that
 * `limit` has locked. Only failures for a subject that names a row count.
 */
function createPasswordCheck(db, limit) {
  var unknownPassword = digest(crypto.randomBytes(32).toString('hex'));

  return async function checkPassword(subject, password) {
    if (!UUID.test(subject) || limit.isLocked(subject)) {
      return false;
    }
    var result = await db.query('SELECT password FROM users WHERE id = $1', [subject]);
    var stored = result.rows.length === 1 ? digest(result.rows[0].password) : unknownPassword;
    var matched = crypto.timingSafeEqual(stored, digest(password)) && result.rows.length === 1;
    if (matched) {
      limit.clear(subject);
    } else if (result.rows.length === 1) {
      limit.fail(subject);
    }
    return matched;
  };
}

function readBody(req) {
  return new Promise(function(resolve, reject) {
    var chunks = [];
    var size = 0;
    req.on('data', function(chunk) {
      size += chunk.byteLength;
      if (size > MAX_BODY_BYTES) {
        var error = new Error('Request body too large');
        error.status = 413;
        req.destroy();
        reject(error);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', function() {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

/**
 * Returns the Node request listener that serves `handleMigrationRequest` at
 * POST /password-check with `secret` and `checkPassword`.
 */
function createListener(secret, checkPassword) {
  return async function(req, res) {
    if (req.url.split('?')[0] !== PATH) {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { allow: 'POST' }).end();
      return;
    }

    try {
      var body = await readBody(req);
      var headers = new Headers();
      Object.keys(req.headers).forEach(function(name) {
        var value = req.headers[name];
        headers.set(name, Array.isArray(value) ? value.join(', ') : value);
      });
      var request = new Request('http://local.invalid' + PATH, { method: 'POST', headers: headers, body: body });
      var response = await handleMigrationRequest(request, secret, checkPassword);
      var text = await response.text();
      res.writeHead(response.status, text ? { 'content-type': 'application/json', 'cache-control': 'no-store' } : {});
      res.end(text);
    } catch (error) {
      if (error.status === 413) {
        res.writeHead(413, { connection: 'close' }).end();
        return;
      }
      console.error('Password check failed: ' + (error && error.message));
      res.writeHead(500).end();
    }
  };
}

/**
 * Builds the server from the environment. Resolves with `{ server, close }`
 * once it listens; `close` stops it and ends the database pool, once however
 * often it is called.
 */
async function start(env) {
  var secret = env.PASSWORD_MIGRATION_SECRET;
  if (signingKey(secret) === null) {
    throw new Error('Set PASSWORD_MIGRATION_SECRET to the pmsec_ signing secret Udibo showed for the source.');
  }
  if (!env.DATABASE_URL) {
    throw new Error('Set DATABASE_URL to the database that holds the users table.');
  }
  if (Boolean(env.PASSWORD_CHECK_TLS_CERT) !== Boolean(env.PASSWORD_CHECK_TLS_KEY)) {
    throw new Error('Set both PASSWORD_CHECK_TLS_CERT and PASSWORD_CHECK_TLS_KEY, or neither.');
  }

  var pool = new pg.Pool({ connectionString: env.DATABASE_URL });
  var listener = createListener(secret, createPasswordCheck(pool, createFailureLimit()));
  var server = env.PASSWORD_CHECK_TLS_CERT
    ? https.createServer({ cert: fs.readFileSync(env.PASSWORD_CHECK_TLS_CERT), key: fs.readFileSync(env.PASSWORD_CHECK_TLS_KEY) }, listener)
    : http.createServer(listener);
  var port = env.PASSWORD_CHECK_PORT === undefined ? 3001 : Number(env.PASSWORD_CHECK_PORT);
  var host = env.PASSWORD_CHECK_HOST || '127.0.0.1';

  await new Promise(function(resolve, reject) {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });

  var closing;
  return {
    server: server,
    close: function() {
      closing = closing || new Promise(function(resolve) {
        server.close(resolve);
        server.closeAllConnections();
      }).then(function() {
        return pool.end();
      });
      return closing;
    }
  };
}

module.exports = {
  createFailureLimit: createFailureLimit,
  createListener: createListener,
  createPasswordCheck: createPasswordCheck,
  handleMigrationRequest: handleMigrationRequest,
  start: start,
  verifyMigrationRequest: verifyMigrationRequest,
  MAX_FAILURES: MAX_FAILURES,
  FAILURE_WINDOW_MS: FAILURE_WINDOW_MS
};

if (require.main === module) {
  start(process.env).then(function(running) {
    var address = running.server.address();
    var scheme = running.server instanceof https.Server ? 'https' : 'http';
    console.error('Password check listening on ' + scheme + '://' + address.address + ':' + address.port + PATH);
    ['SIGINT', 'SIGTERM'].forEach(function(signal) {
      process.once(signal, function() {
        running.close();
      });
    });
  }, function(error) {
    console.error(error.message);
    process.exitCode = 1;
  });
}

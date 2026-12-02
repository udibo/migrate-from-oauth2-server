/**
 * Step 4's password check, signed the way Udibo signs a migration request.
 * Needs DATABASE_URL pointing at a database `npm run db:setup` has built.
 */

var assert = require('node:assert/strict');
var crypto = require('node:crypto');
var fs = require('node:fs');
var path = require('node:path');
var test = require('node:test');
var pg = require('pg');
var passwordCheck = require('../password-check');

var ROOT = path.join(__dirname, '..');
var SECRET = 'pmsec_' + crypto.randomBytes(32).toString('base64url');
var OTHER_SECRET = 'pmsec_' + crypto.randomBytes(32).toString('base64url');

function seededUsers() {
  var seed = fs.readFileSync(path.join(ROOT, 'seed.sql'), 'utf8');
  var block = seed.slice(seed.indexOf('INSERT INTO users'));
  return Array.from(block.matchAll(/\('([^']*)', '([^']*)', '([^']*)'\)/g)).map(function(row) {
    return { id: row[1], username: row[2], password: row[3] };
  });
}

function signature(secret, id, timestamp, body) {
  var key = Buffer.from(secret.slice('pmsec_'.length), 'base64url');
  return 'v1,' + crypto.createHmac('sha256', key).update(id + '.' + timestamp + '.' + body).digest('base64url');
}

function signedHeaders(message, options) {
  var body = JSON.stringify(message);
  var timestamp = (options && options.timestamp) || Math.floor(Date.now() / 1000);
  var secrets = (options && options.secrets) || [SECRET];
  return {
    body: body,
    headers: {
      'content-type': 'application/json',
      'udibo-migration-id': (options && options.headerId) || message.id,
      'udibo-migration-timestamp': String(timestamp),
      'udibo-migration-signature': secrets.map(function(secret) {
        return signature(secret, (options && options.headerId) || message.id, timestamp, body);
      }).join(' ')
    }
  };
}

function verifyRequest(subject, password, login) {
  return { type: 'password.verify', id: crypto.randomUUID(), password: password, subject: subject, login: login };
}

var pool;
var server;
var url;
var output = [];
var alice;
var bob;

async function post(message, options) {
  var signed = signedHeaders(message, options);
  return fetch(url, { method: 'POST', headers: signed.headers, body: signed.body });
}

test.before(async function() {
  if (!process.env.DATABASE_URL) {
    throw new Error('Set DATABASE_URL to a database built by npm run db:setup');
  }
  pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  var users = seededUsers();
  alice = users.find(function(user) {
    return user.username === 'alice';
  });
  bob = users.find(function(user) {
    return user.username === 'bob';
  });
  var listener = passwordCheck.createListener(SECRET, passwordCheck.createPasswordCheck(pool, passwordCheck.createFailureLimit()));
  server = require('node:http').createServer(listener);
  await new Promise(function(resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  url = 'http://127.0.0.1:' + server.address().port + '/password-check';
});

test.beforeEach(function(t) {
  ['log', 'info', 'warn', 'error'].forEach(function(level) {
    t.mock.method(console, level, function() {
      output.push(Array.from(arguments).join(' '));
    });
  });
});

test.after(async function() {
  await new Promise(function(resolve) {
    server.close(resolve);
    server.closeAllConnections();
  });
  await pool.end();
  seededUsers().forEach(function(user) {
    assert.equal(output.join('\n').includes(user.password), false, user.username + "'s password was logged");
  });
});

test('answers match with the subject for the right password of the account the subject names', async function() {
  var message = verifyRequest(alice.id, alice.password, alice.username);
  var response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id, result: 'match', subject: alice.id });
});

test('answers no_match, without a subject, for a wrong password', async function() {
  var message = verifyRequest(bob.id, bob.password + 'x', bob.username);
  var response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id, result: 'no_match' });
});

test('checks the account the subject names, not the one the login names', async function() {
  var message = verifyRequest(alice.id, bob.password, bob.username);
  var response = await post(message);

  assert.deepEqual(await response.json(), { id: message.id, result: 'no_match' });
});

test('answers no_match for a subject no users row has, or one that is not a users id', async function() {
  for (var subject of [crypto.randomUUID(), 'alice', '']) {
    var message = verifyRequest(subject, alice.password, alice.username);
    var response = await post(message);

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { id: message.id, result: 'no_match' });
  }
});

test('answers the test call with its id', async function() {
  var message = { type: 'ping', id: crypto.randomUUID() };
  var response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id });
});

test('accepts a request signed with the old and new secrets while a rotation overlaps', async function() {
  var message = verifyRequest(alice.id, alice.password, alice.username);
  var response = await post(message, { secrets: [OTHER_SECRET, SECRET] });

  assert.equal((await response.json()).result, 'match');
});

test('refuses with 401, and checks no password, when the signature does not hold', async function() {
  var cases = [
    { name: 'another secret', options: { secrets: [OTHER_SECRET] } },
    { name: 'a timestamp over five minutes old', options: { timestamp: Math.floor(Date.now() / 1000) - 301 } },
    { name: 'a timestamp over five minutes ahead', options: { timestamp: Math.floor(Date.now() / 1000) + 301 } },
    { name: 'an id header that differs from the body', options: { headerId: crypto.randomUUID() } }
  ];
  for (var entry of cases) {
    var response = await post(verifyRequest(alice.id, alice.password, alice.username), entry.options);
    assert.equal(response.status, 401, entry.name);
    assert.equal(await response.text(), '', entry.name);
  }

  var unsigned = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(verifyRequest(alice.id, alice.password, alice.username)) });
  assert.equal(unsigned.status, 401);

  var signed = signedHeaders(verifyRequest(alice.id, alice.password, alice.username));
  var altered = await fetch(url, { method: 'POST', headers: signed.headers, body: signed.body.replace(alice.password, bob.password) });
  assert.equal(altered.status, 401);
});

test('serves POST /password-check only, and refuses a body over 64 KiB', async function() {
  assert.equal((await fetch(url)).status, 405);
  assert.equal((await fetch(url.replace('/password-check', '/'), { method: 'POST' })).status, 404);

  var large = verifyRequest(alice.id, 'x'.repeat(70 * 1024), alice.username);
  var response = await post(large).catch(function(error) {
    return error;
  });
  assert.ok(response instanceof Error || response.status === 413, 'a body over 64 KiB was read');
});

test('refuses a subject after ten failures in fifteen minutes, then lets it through once the window passes', async function() {
  var now = 0;
  var limit = passwordCheck.createFailureLimit({ now: function() {
    return now;
  } });
  var check = passwordCheck.createPasswordCheck(pool, limit);

  assert.equal(passwordCheck.MAX_FAILURES, 10);
  assert.equal(passwordCheck.FAILURE_WINDOW_MS, 15 * 60 * 1000);
  for (var attempt = 0; attempt < 9; attempt++) {
    assert.equal(await check(bob.id, 'wrong'), false);
  }
  assert.equal(await check(bob.id, bob.password), true, 'nine failures locked the subject');

  for (attempt = 0; attempt < 10; attempt++) {
    assert.equal(await check(bob.id, 'wrong'), false);
  }
  assert.equal(await check(bob.id, bob.password), false, 'ten failures did not lock the subject');
  assert.equal(await check(alice.id, alice.password), true, 'one subject\'s lock refused another');

  now = passwordCheck.FAILURE_WINDOW_MS;
  assert.equal(await check(bob.id, bob.password), true, 'the lock outlived its window');
});

test('start refuses a signing secret that is not a pmsec_ secret of 32 bytes', async function() {
  for (var secret of [undefined, 'whsec_' + crypto.randomBytes(32).toString('base64url'), 'pmsec_' + crypto.randomBytes(16).toString('base64url')]) {
    await assert.rejects(passwordCheck.start({ DATABASE_URL: process.env.DATABASE_URL, PASSWORD_MIGRATION_SECRET: secret }), /PASSWORD_MIGRATION_SECRET/);
  }
});

test('start listens on the port it is given and stops with close', async function() {
  var running = await passwordCheck.start({ DATABASE_URL: process.env.DATABASE_URL, PASSWORD_MIGRATION_SECRET: SECRET, PASSWORD_CHECK_PORT: '0' });
  try {
    var address = running.server.address();
    var message = { type: 'ping', id: crypto.randomUUID() };
    var signed = signedHeaders(message);
    var response = await fetch('http://127.0.0.1:' + address.port + '/password-check', { method: 'POST', headers: signed.headers, body: signed.body });
    assert.deepEqual(await response.json(), { id: message.id });
  } finally {
    await running.close();
  }
});

test('survives a request target the URL parser refuses, and keeps answering', async () => {
  const net = require('node:net');
  const { port } = server.address();
  const answer = await new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => {
      socket.end('POST //[ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    });
    let text = '';
    socket.on('data', (chunk) => {
      text += chunk;
    });
    socket.on('end', () => resolve(text));
    socket.on('error', reject);
  });
  assert.match(answer, /^HTTP\/1\.1 404 /);

  const message = { type: 'ping', id: crypto.randomUUID() };
  const response = await post(message);
  assert.deepEqual(await response.json(), { id: message.id });
});

test('answers no_match to a check for someone who was not imported, which names no subject', async () => {
  const message = { type: 'password.verify', id: crypto.randomUUID(), password: alice.password, identifier: alice.username };
  const response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id, result: 'no_match' });
});

test('counts failures only for a subject that names a user', async () => {
  const counted = [];
  const limit = passwordCheck.createFailureLimit();
  const check = passwordCheck.createPasswordCheck(pool, {
    isLocked: limit.isLocked,
    clear: limit.clear,
    fail: (subject) => {
      counted.push(subject);
      limit.fail(subject);
    },
  });

  assert.equal(await check(crypto.randomUUID(), 'wrong'), false);
  assert.equal(await check(bob.id, 'wrong'), false);
  assert.deepEqual(counted, [bob.id]);
});

test('refuses the upper-case spelling of a locked subject too', async function() {
  var check = passwordCheck.createPasswordCheck(pool, passwordCheck.createFailureLimit());
  for (var attempt = 0; attempt < 10; attempt++) {
    assert.equal(await check(bob.id, 'wrong'), false);
  }

  assert.equal(await check(bob.id, bob.password), false);
  assert.equal(await check(bob.id.toUpperCase(), bob.password), false, 'another spelling got past the lock');
});

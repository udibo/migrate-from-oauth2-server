/**
 * The step-3 export of the users table for Udibo's user import. Needs
 * DATABASE_URL pointing at a database `npm run db:setup` has built.
 */

var assert = require('node:assert/strict');
var childProcess = require('node:child_process');
var crypto = require('node:crypto');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var test = require('node:test');
var timers = require('node:timers/promises');
var bcrypt = require('bcryptjs');
var pg = require('pg');
var exporter = require('../scripts/export-users');

var ROOT = path.join(__dirname, '..');
var SCRIPT = path.join(ROOT, 'scripts', 'export-users.js');

function seededUsers() {
  var seed = fs.readFileSync(path.join(ROOT, 'seed.sql'), 'utf8');
  var block = seed.slice(seed.indexOf('INSERT INTO users'));
  var rows = Array.from(block.matchAll(/\('[^']*', '([^']*)', '([^']*)'\)/g));
  assert.ok(rows.length > 0, 'seed.sql inserts no users');
  return rows.map(function(row) {
    return { username: row[1], password: row[2] };
  });
}

function readRecords(file) {
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(function(line) {
    return JSON.parse(line);
  });
}

var directory;
var client;
var schemas = [];

async function schemaWithUsers(count) {
  var schema = 'export_users_' + crypto.randomBytes(6).toString('hex');
  schemas.push(schema);
  await client.query('CREATE SCHEMA ' + schema);
  await client.query('CREATE TABLE ' + schema + '.users (id uuid PRIMARY KEY, username text NOT NULL, password text NOT NULL)');
  await client.query('INSERT INTO ' + schema + ".users SELECT gen_random_uuid(), 'user-' || n, md5(random()::text) FROM generate_series(1, $1) AS n", [count]);
  return schema;
}

function hasRecord(file) {
  try {
    return fs.readFileSync(file, 'utf8').includes('\n');
  } catch (error) {
    if (error.code === 'ENOENT') {
      return false;
    }
    throw error;
  }
}

test.before(async function() {
  if (!process.env.DATABASE_URL) {
    throw new Error('Set DATABASE_URL to a database built by npm run db:setup');
  }
  directory = fs.mkdtempSync(path.join(os.tmpdir(), 'export-users-'));
  client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();
});

test.after(async function() {
  for (var schema of schemas) {
    await client.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
  }
  await client.end();
  fs.rmSync(directory, { recursive: true, force: true });
});

test('exports every seeded user, each with a bcrypt hash that verifies against their password', async function() {
  var file = path.join(directory, 'every-user.ndjson');
  var run = childProcess.spawnSync(process.execPath, [SCRIPT, file], { env: process.env, encoding: 'utf8' });

  assert.equal(run.status, 0, run.stderr);
  var records = readRecords(file);
  var seeded = seededUsers();
  var stored = await client.query('SELECT count(*)::int AS count FROM users');

  assert.equal(records.length, stored.rows[0].count);
  assert.deepEqual(records.map(function(record) {
    return record.username;
  }).sort(), seeded.map(function(user) {
    return user.username;
  }).sort());

  for (var user of seeded) {
    var record = records.find(function(candidate) {
      return candidate.username === user.username;
    });
    assert.deepEqual(Object.keys(record).sort(), ['legacyCredential', 'username']);
    assert.match(record.legacyCredential, /^\$2b\$12\$[./A-Za-z0-9]{53}$/);
    assert.equal(await bcrypt.compare(user.password, record.legacyCredential), true, user.username + "'s hash does not verify");
    assert.equal(await bcrypt.compare(user.password + 'x', record.legacyCredential), false);
  }
});

test('writes no plain-text password to the file or to stdout', function() {
  var file = path.join(directory, 'no-plain-text.ndjson');
  var run = childProcess.spawnSync(process.execPath, [SCRIPT, file, '--cost=10'], { env: process.env, encoding: 'utf8' });

  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout, '');
  var contents = fs.readFileSync(file, 'utf8');
  seededUsers().forEach(function(user) {
    assert.equal(contents.includes(user.password), false, user.username + "'s password is in the file");
    assert.equal(run.stderr.includes(user.password), false, user.username + "'s password is on stderr");
  });
});

test('creates the file readable and writable by its owner only (0600)', async function() {
  var file = path.join(directory, 'mode.ndjson');
  await exporter.exportUsers(client, file, { cost: 10 });

  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test('refuses to overwrite an existing file and leaves it as it was', async function() {
  var file = path.join(directory, 'existing.ndjson');
  fs.writeFileSync(file, 'keep me\n', { mode: 0o644 });

  await assert.rejects(exporter.exportUsers(client, file, { cost: 10 }), { code: 'EEXIST' });
  assert.equal(fs.readFileSync(file, 'utf8'), 'keep me\n');
});

test('refuses a partial file already in place, or a link there, and leaves its target as it was', async function() {
  var leftover = path.join(directory, 'leftover.ndjson');
  fs.writeFileSync(leftover + '.partial', 'an earlier run\'s records\n', { mode: 0o644 });
  await assert.rejects(exporter.exportUsers(client, leftover, { cost: 10 }), { code: 'EEXIST' });
  assert.equal(fs.readFileSync(leftover + '.partial', 'utf8'), 'an earlier run\'s records\n');
  assert.equal(fs.existsSync(leftover), false);

  var linked = path.join(directory, 'linked.ndjson');
  var target = path.join(directory, 'link-target.txt');
  fs.writeFileSync(target, 'someone else\'s file\n', { mode: 0o644 });
  fs.symlinkSync(target, linked + '.partial');
  await assert.rejects(exporter.exportUsers(client, linked, { cost: 10 }), { code: 'EEXIST' });
  assert.equal(fs.readFileSync(target, 'utf8'), 'someone else\'s file\n');
  assert.equal(fs.statSync(target).mode & 0o777, 0o644);
  assert.equal(fs.existsSync(linked), false);
});

test('refuses an existing file before reading the users table', async function() {
  var file = path.join(directory, 'existing-early.ndjson');
  fs.writeFileSync(file, 'keep me\n');
  var queried = false;
  var watching = {
    query: function() {
      queried = true;
      return client.query.apply(client, arguments);
    }
  };

  await assert.rejects(exporter.exportUsers(watching, file, { cost: 10 }), { code: 'EEXIST' });
  assert.equal(queried, false);
  assert.equal(fs.existsSync(file + '.partial'), false);
});

test('leaves a file that appears while the export runs as it was, and removes its own', async function() {
  var file = path.join(directory, 'appeared.ndjson');
  function* rows() {
    yield { username: 'first', password: 'first-password' };
    fs.writeFileSync(file, 'written meanwhile\n');
  }
  var appearing = {
    query: function() {
      return Promise.resolve({ rows: rows() });
    }
  };

  await assert.rejects(exporter.exportUsers(appearing, file, { cost: 10 }), { code: 'EEXIST' });
  assert.equal(fs.readFileSync(file, 'utf8'), 'written meanwhile\n');
  assert.equal(fs.existsSync(file + '.partial'), false);
});

test('removes the file when the export fails part way', async function() {
  var file = path.join(directory, 'partial.ndjson');
  var failing = {
    query: function() {
      return Promise.resolve({ rows: [{ username: 'first', password: 'first-password' }, { username: 'second', password: null }] });
    }
  };

  await assert.rejects(exporter.exportUsers(failing, file, { cost: 10 }));
  assert.equal(fs.existsSync(file), false);
  assert.equal(fs.existsSync(file + '.partial'), false);
});

test('accepts only bcrypt costs from 10 to 12, the most Udibo imports', async function() {
  assert.equal(exporter.DEFAULT_COST, 12);
  for (var cost of [9, 13, 10.5]) {
    var file = path.join(directory, 'cost-' + cost + '.ndjson');
    await assert.rejects(exporter.exportUsers(client, file, { cost: cost }), RangeError);
    assert.equal(fs.existsSync(file), false);
  }

  var run = childProcess.spawnSync(process.execPath, [SCRIPT, path.join(directory, 'cost-cli.ndjson'), '--cost=13'], { env: process.env, encoding: 'utf8' });
  assert.equal(run.status, 2);
  assert.equal(fs.existsSync(path.join(directory, 'cost-cli.ndjson')), false);
});

test('needs an output file and never falls back to stdout', function() {
  var run = childProcess.spawnSync(process.execPath, [SCRIPT], { env: process.env, encoding: 'utf8' });

  assert.equal(run.status, 2);
  assert.equal(run.stdout, '');
  assert.match(run.stderr, /Usage: npm run export:users -- <file>/);
});

[{ signal: 'SIGINT', code: 130 }, { signal: 'SIGTERM', code: 143 }, { signal: 'SIGHUP', code: 129 }].forEach(function(interruption) {
  test('stops promptly and leaves no file behind when interrupted with ' + interruption.signal + ' part way', async function() {
    var schema = await schemaWithUsers(200);
    var file = path.join(directory, 'interrupted-' + interruption.signal + '.ndjson');
    var env = Object.assign({}, process.env, { PGOPTIONS: '-c search_path=' + schema });
    var child = childProcess.spawn(process.execPath, [SCRIPT, file], { env: env, stdio: 'ignore' });
    var exited = new Promise(function(resolve) {
      child.once('exit', function(code, signal) {
        resolve({ code: code, signal: signal });
      });
    });

    try {
      var deadline = Date.now() + 20000;
      while (!hasRecord(file) && !hasRecord(file + '.partial')) {
        assert.ok(Date.now() < deadline, 'the export wrote no record within 20 seconds');
        assert.equal(child.exitCode, null, 'the export finished before it could be interrupted');
        await timers.setTimeout(50);
      }
      child.kill(interruption.signal);
      var interrupted = Date.now();
      var result = await exited;

      assert.ok(Date.now() - interrupted < 5000, 'the export kept hashing after ' + interruption.signal);
      assert.equal(result.code, interruption.code);
      assert.equal(fs.existsSync(file), false, 'the interrupted export left ' + file);
      assert.equal(fs.existsSync(file + '.partial'), false, 'the interrupted export left ' + file + '.partial');
    } finally {
      child.kill();
    }
  });
});

test('with --remote-password, names each users row by its id and writes no password or hash', async function() {
  var file = path.join(directory, 'remote-password.ndjson');
  var run = childProcess.spawnSync(process.execPath, [SCRIPT, file, '--remote-password'], { env: process.env, encoding: 'utf8' });

  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout, '');
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  var stored = await client.query('SELECT id::text AS id, username FROM users ORDER BY username');
  assert.deepEqual(readRecords(file), stored.rows.map(function(row) {
    return { username: row.username, remotePassword: { subject: row.id, login: row.username } };
  }));

  var contents = fs.readFileSync(file, 'utf8');
  assert.equal(contents.includes('legacyCredential'), false);
  seededUsers().forEach(function(user) {
    assert.equal(contents.includes(user.password), false, user.username + "'s password is in the file");
    assert.equal(run.stderr.includes(user.password), false, user.username + "'s password is on stderr");
  });
});

test('refuses --remote-password together with a bcrypt cost', function() {
  var file = path.join(directory, 'remote-password-cost.ndjson');
  var run = childProcess.spawnSync(process.execPath, [SCRIPT, file, '--remote-password', '--cost=10'], { env: process.env, encoding: 'utf8' });

  assert.equal(run.status, 2);
  assert.match(run.stderr, /--remote-password/);
  assert.equal(fs.existsSync(file), false);
});

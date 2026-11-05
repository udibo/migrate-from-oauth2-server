/**
 * The step-3 export of the users table for Udibo's user import. Needs
 * DATABASE_URL pointing at a database `npm run db:setup` has built.
 */

var assert = require('node:assert/strict');
var childProcess = require('node:child_process');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var test = require('node:test');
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

test.before(async function() {
  if (!process.env.DATABASE_URL) {
    throw new Error('Set DATABASE_URL to a database built by npm run db:setup');
  }
  directory = fs.mkdtempSync(path.join(os.tmpdir(), 'export-users-'));
  client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();
});

test.after(async function() {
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

test('removes the file when the export fails part way', async function() {
  var file = path.join(directory, 'partial.ndjson');
  var failing = {
    query: function() {
      return Promise.resolve({ rows: [{ username: 'first', password: 'first-password' }, { username: 'second', password: null }] });
    }
  };

  await assert.rejects(exporter.exportUsers(failing, file, { cost: 10 }));
  assert.equal(fs.existsSync(file), false);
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

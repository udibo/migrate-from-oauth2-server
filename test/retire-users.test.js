/**
 * Retiring the users table once the import is verified. Each test works in a
 * schema of its own, so the seeded users table the export tests read stays.
 */

var assert = require('node:assert/strict');
var childProcess = require('node:child_process');
var crypto = require('node:crypto');
var path = require('node:path');
var test = require('node:test');
var pg = require('pg');
var retire = require('../scripts/retire-users');

var SCRIPT = path.join(__dirname, '..', 'scripts', 'retire-users.js');

var admin;
var schemas = [];

async function scratchSchema() {
  var schema = 'retire_users_' + crypto.randomBytes(6).toString('hex');
  schemas.push(schema);
  await admin.query('CREATE SCHEMA ' + schema);
  await admin.query('CREATE TABLE ' + schema + '.users (id uuid PRIMARY KEY, username text NOT NULL, password text NOT NULL)');
  await admin.query('INSERT INTO ' + schema + ".users VALUES ('2f0e5a8c-6a8e-4c5e-9a4e-5a6f1c2b3d01', 'alice', 'alice-password')");
  return schema;
}

async function hasUsers(schema) {
  var result = await admin.query("SELECT to_regclass($1) IS NOT NULL AS present", [schema + '.users']);
  return result.rows[0].present;
}

function inSchema(schema) {
  return Object.assign({}, process.env, { PGOPTIONS: '-c search_path=' + schema });
}

test.before(async function() {
  if (!process.env.DATABASE_URL) {
    throw new Error('Set DATABASE_URL to a database built by npm run db:setup');
  }
  admin = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await admin.connect();
});

test.after(async function() {
  for (var schema of schemas) {
    await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
  }
  await admin.end();
});

test('drops the users table, and refuses a second run because there is nothing left to drop', async function() {
  var schema = await scratchSchema();
  var client = new pg.Client({ connectionString: process.env.DATABASE_URL, options: '-c search_path=' + schema });
  await client.connect();
  try {
    await retire.retireUsers(client);
    assert.equal(await hasUsers(schema), false);
    await assert.rejects(retire.retireUsers(client), /no users table/);
  } finally {
    await client.end();
  }
});

test('drops nothing without --confirm', async function() {
  var schema = await scratchSchema();
  var run = childProcess.spawnSync(process.execPath, [SCRIPT], { env: inSchema(schema), encoding: 'utf8' });

  assert.equal(run.status, 2);
  assert.match(run.stderr, /--confirm/);
  assert.equal(await hasUsers(schema), true);
});

test('drops the users table from the command line with --confirm', async function() {
  var schema = await scratchSchema();
  var run = childProcess.spawnSync(process.execPath, [SCRIPT, '--confirm'], { env: inSchema(schema), encoding: 'utf8' });

  assert.equal(run.status, 0, run.stderr);
  assert.equal(await hasUsers(schema), false);
  var seeded = await admin.query("SELECT to_regclass('users') IS NOT NULL AS present");
  assert.equal(seeded.rows[0].present, true, 'the seeded users table outside the scratch schema was dropped');
});

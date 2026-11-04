/**
 * Applies every file in migrations/, in name order, to the database
 * DATABASE_URL names, each in its own transaction. Each migration refuses to
 * run twice, so run this once per database, at the cutover.
 *
 * After the migrations commit, it rewrites the OAuth tables with VACUUM FULL
 * and runs CHECKPOINT, so the row versions that held plain-text secrets,
 * tokens and codes before the migration leave the table and index files.
 * CHECKPOINT needs a superuser or the pg_checkpoint role; without one it
 * warns and leaves that step to be run by hand.
 */

var fs = require('fs');
var path = require('path');
var pg = require('pg');

var directory = path.join(__dirname, '..', 'migrations');
var SCRUBBED_TABLES = ['oauth_clients', 'oauth_tokens', 'oauth_authorization_codes'];
var INSUFFICIENT_PRIVILEGE = '42501';

function applyMigrations(client) {
  return fs.readdirSync(directory)
    .filter(function(name) {
      return name.endsWith('.sql');
    })
    .sort()
    .reduce(function(previous, name) {
      return previous.then(function() {
        return client.query('BEGIN')
          .then(function() {
            return client.query(fs.readFileSync(path.join(directory, name), 'utf8'));
          })
          .then(function() {
            return client.query('COMMIT');
          })
          .catch(function(error) {
            return client.query('ROLLBACK').then(function() {
              throw error;
            });
          });
      });
    }, Promise.resolve());
}

function scrub(client) {
  return client.query('VACUUM FULL ' + SCRUBBED_TABLES.join(', '))
    .then(function() {
      return client.query('CHECKPOINT');
    })
    .catch(function(error) {
      if (error.code === INSUFFICIENT_PRIVILEGE && error.message.indexOf('CHECKPOINT') !== -1) {
        console.warn('The migrations are applied, but this role may not run CHECKPOINT. Run CHECKPOINT as a superuser.');
        return;
      }

      error.message = 'The migrations are applied, but scrubbing the old row versions failed: ' + error.message +
        '. Run VACUUM FULL ' + SCRUBBED_TABLES.join(', ') + '; then CHECKPOINT; by hand.';
      throw error;
    });
}

function migrate(client) {
  return applyMigrations(client).then(function() {
    return scrub(client);
  });
}

module.exports.migrate = migrate;

if (require.main === module) {
  var client = new pg.Client({ connectionString: process.env.DATABASE_URL });

  client.connect()
    .then(function() {
      return migrate(client);
    })
    .then(function() {
      return client.end();
    })
    .catch(function(error) {
      console.error(error);
      process.exitCode = 1;
      return client.end();
    });
}

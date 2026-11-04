/**
 * Applies every file in migrations/, in name order, to the database
 * DATABASE_URL names, each in its own transaction. Each migration refuses to
 * run twice, so run this once per database, at the cutover.
 *
 * After the migrations commit, it rewrites the OAuth tables with VACUUM FULL
 * and runs CHECKPOINT, so the row versions that held plain-text secrets,
 * tokens and codes before the migration leave the table and index files.
 * VACUUM cannot drop a row version another transaction may still see, so
 * it repeats VACUUM FULL until its report shows none left, for up to
 * SCRUB_ATTEMPTS tries, and fails if some remain. CHECKPOINT needs a
 * superuser or the pg_checkpoint role; without one it warns and leaves that
 * step to be run by hand.
 */

var fs = require('fs');
var path = require('path');
var timers = require('node:timers/promises');
var pg = require('pg');

var directory = path.join(__dirname, '..', 'migrations');
var SCRUBBED_TABLES = ['oauth_clients', 'oauth_tokens', 'oauth_authorization_codes'];
var INSUFFICIENT_PRIVILEGE = '42501';
var SCRUB_ATTEMPTS = 60;
var SCRUB_INTERVAL_MS = 500;
var KEPT_ROW_VERSIONS = /^(\d+) dead row versions cannot be removed yet/;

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

function vacuumFull(client) {
  var reports = [];
  function collect(notice) {
    var match = KEPT_ROW_VERSIONS.exec(notice.detail || '');
    if (match) {
      reports.push(Number(match[1]));
    }
  }

  client.on('notice', collect);
  return client.query('VACUUM (FULL, VERBOSE) ' + SCRUBBED_TABLES.join(', '))
    .finally(function() {
      client.removeListener('notice', collect);
    })
    .then(function() {
      return {
        read: reports.length === SCRUBBED_TABLES.length,
        kept: reports.reduce(function(sum, count) {
          return sum + count;
        }, 0)
      };
    });
}

function vacuumUntilScrubbed(client, attempt) {
  return vacuumFull(client).then(function(report) {
    if (!report.read) {
      console.warn('The migrations are applied and VACUUM FULL ran, but its report could not be read. Run VACUUM (FULL, VERBOSE) ' +
        SCRUBBED_TABLES.join(', ') + '; and check that no dead row versions remain.');
      return;
    }

    if (!report.kept) {
      return;
    }

    if (attempt >= SCRUB_ATTEMPTS) {
      throw new Error(report.kept + ' old row versions are still visible to another transaction');
    }

    return timers.setTimeout(SCRUB_INTERVAL_MS).then(function() {
      return vacuumUntilScrubbed(client, attempt + 1);
    });
  });
}

function scrub(client) {
  return vacuumUntilScrubbed(client, 1)
    .then(function() {
      return client.query('CHECKPOINT');
    })
    .catch(function(error) {
      if (error.code === INSUFFICIENT_PRIVILEGE && error.message.indexOf('CHECKPOINT') !== -1) {
        console.warn('The migrations are applied, but this role may not run CHECKPOINT. Run CHECKPOINT as a superuser.');
        return;
      }

      error.message = 'The migrations are applied, but scrubbing the old row versions failed: ' + error.message +
        '. End the transactions that are still open, then run VACUUM FULL ' + SCRUBBED_TABLES.join(', ') + '; and CHECKPOINT; by hand.';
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

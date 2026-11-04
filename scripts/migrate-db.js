/**
 * Applies every file in migrations/, in name order, to the database
 * DATABASE_URL names, each in its own transaction. Each migration refuses to
 * run twice, so run this once per database, at the cutover.
 */

var fs = require('fs');
var path = require('path');
var pg = require('pg');

var directory = path.join(__dirname, '..', 'migrations');

function migrate(client) {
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

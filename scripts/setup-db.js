/**
 * Recreates the example's tables from schema.sql, brings them to the current
 * step with the files in migrations/, and loads seed.sql into the database
 * DATABASE_URL names. It drops those tables first, so never point it at a
 * database you want to keep.
 */

var fs = require('fs');
var path = require('path');
var pg = require('pg');
var migrate = require('./migrate-db').migrate;

var root = path.join(__dirname, '..');
var client = new pg.Client({ connectionString: process.env.DATABASE_URL });

client.connect()
  .then(function() {
    return client.query('DROP TABLE IF EXISTS oauth_revoked_families, oauth_tokens, oauth_authorization_codes, oauth_clients, users');
  })
  .then(function() {
    return client.query(fs.readFileSync(path.join(root, 'schema.sql'), 'utf8'));
  })
  .then(function() {
    return migrate(client);
  })
  .then(function() {
    return client.query(fs.readFileSync(path.join(root, 'seed.sql'), 'utf8'));
  })
  .then(function() {
    return client.end();
  })
  .catch(function(error) {
    console.error(error);
    process.exitCode = 1;
    return client.end();
  });

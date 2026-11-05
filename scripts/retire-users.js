/**
 * Drops the users table, and with it every plain-text password, from the
 * database DATABASE_URL names. Run it only after the users are imported into
 * Udibo, the import is verified, and nothing signs users in from this table
 * any more (see the README's step 3). It cannot be undone.
 *
 *   npm run db:retire-users -- --confirm
 *
 * After the drop commits it runs CHECKPOINT, so PostgreSQL removes the
 * table's files promptly; that needs a superuser or the pg_checkpoint role,
 * and without one it warns and leaves that step to be run by hand.
 */

var pg = require('pg');

var INSUFFICIENT_PRIVILEGE = '42501';
var USAGE = 'Usage: npm run db:retire-users -- --confirm (drops the users table and every password in it)';

/**
 * Drops `users` through `client`. Rejects when there is no users table, so a
 * second run says so instead of reporting success.
 */
async function retireUsers(client) {
  var found = await client.query("SELECT to_regclass('users') IS NOT NULL AS present");
  if (!found.rows[0].present) {
    throw new Error('There is no users table here to retire; it may already be dropped.');
  }

  await client.query('DROP TABLE users');

  try {
    await client.query('CHECKPOINT');
  } catch (error) {
    if (error.code !== INSUFFICIENT_PRIVILEGE) {
      throw error;
    }
    console.warn('The users table is dropped, but this role may not run CHECKPOINT. Run CHECKPOINT as a superuser.');
  }
}

/**
 * Runs the command with `args` (the arguments after the script name).
 * Resolves with the exit code.
 */
async function main(args) {
  if (args.length !== 1 || args[0] !== '--confirm') {
    console.error(USAGE);
    return 2;
  }
  if (!process.env.DATABASE_URL) {
    console.error('Set DATABASE_URL to the database that holds the users table.');
    return 2;
  }

  var client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  try {
    await client.connect();
    await retireUsers(client);
    console.error('Dropped the users table.');
    return 0;
  } catch (error) {
    console.error(error.message);
    return 1;
  } finally {
    await client.end();
  }
}

module.exports = { retireUsers: retireUsers, main: main };

if (require.main === module) {
  main(process.argv.slice(2)).then(function(code) {
    process.exitCode = code;
  });
}

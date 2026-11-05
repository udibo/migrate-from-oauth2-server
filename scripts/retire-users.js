/**
 * Drops the users table, and with it every plain-text password, from the
 * database DATABASE_URL names. Run it only after the users are imported into
 * Udibo, the import is verified, and nothing signs users in from this table
 * any more (see the README's step 3). It cannot be undone.
 *
 *   npm run db:retire-users -- --confirm
 *
 * ANALYZE copies sample values, passwords among them, into pg_statistic, and
 * dropping the table leaves those rows dead but still on disk; a plain VACUUM
 * frees their space without overwriting it. So after the drop it rewrites
 * pg_statistic with VACUUM FULL until no dead row is kept, then runs
 * CHECKPOINT. VACUUM FULL of pg_statistic needs a superuser (or, from PostgreSQL
 * 17, the MAINTAIN privilege or pg_maintain role), and CHECKPOINT a superuser
 * or pg_checkpoint; without them it warns and leaves that step to be run by
 * hand.
 */

var timers = require('node:timers/promises');

var pg = require('pg');

var INSUFFICIENT_PRIVILEGE = '42501';
var VACUUM_ATTEMPTS = 60;
var VACUUM_INTERVAL_MS = 500;
var KEPT_ROW_VERSIONS = /^(\d+) dead row versions cannot be removed yet/;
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
  await vacuumStatistics(client, 1);

  try {
    await client.query('CHECKPOINT');
  } catch (error) {
    if (error.code !== INSUFFICIENT_PRIVILEGE) {
      throw error;
    }
    console.warn('The users table is dropped, but this role may not run CHECKPOINT. Run CHECKPOINT as a superuser.');
  }
}

async function vacuumStatisticsOnce(client) {
  var reports = [];
  function collect(notice) {
    var match = KEPT_ROW_VERSIONS.exec(notice.detail || '');
    if (match) {
      reports.push(Number(match[1]));
    }
  }

  client.on('notice', collect);
  try {
    await client.query('VACUUM (FULL, VERBOSE) pg_catalog.pg_statistic');
  } finally {
    client.removeListener('notice', collect);
  }
  return {
    ran: reports.length > 0,
    kept: reports.reduce(function(sum, count) {
      return sum + count;
    }, 0)
  };
}

async function vacuumStatistics(client, attempt) {
  var report;
  try {
    report = await vacuumStatisticsOnce(client);
  } catch (error) {
    if (error.code !== INSUFFICIENT_PRIVILEGE) {
      throw error;
    }
    report = { ran: false };
  }

  if (!report.ran) {
    console.warn('The users table is dropped, but VACUUM FULL pg_statistic did not run for this role, so password samples ANALYZE took may stay on disk. ' +
      'Run VACUUM FULL pg_statistic; and CHECKPOINT; as a superuser.');
    return;
  }
  if (!report.kept) {
    return;
  }
  if (attempt >= VACUUM_ATTEMPTS) {
    throw new Error('The users table is dropped, but ' + report.kept + ' dead pg_statistic rows are still visible to another transaction. ' +
      'End it, then run VACUUM FULL pg_statistic; and CHECKPOINT; by hand.');
  }
  await timers.setTimeout(VACUUM_INTERVAL_MS);
  return vacuumStatistics(client, attempt + 1);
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

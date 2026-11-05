/**
 * Writes the users table of the database DATABASE_URL names to an NDJSON file
 * for Udibo's user import, one `{ "username", "legacyCredential" }` record per
 * line. Each plain-text password is hashed with bcrypt on the way out, so the
 * file never holds a password, but it does hold a hash of every password:
 * treat it as a credential, and delete it once the import is verified.
 *
 *   npm run export:users -- <file> [--cost=10|11|12]
 *
 * The file is created with mode 0600 and never overwritten; the command
 * refuses a path that already exists. It never writes the records to stdout.
 */

var fs = require('fs');
var bcrypt = require('bcryptjs');
var pg = require('pg');

var MIN_COST = 10;
var MAX_COST = 12;
var DEFAULT_COST = MAX_COST;
var FILE_MODE = 0o600;
var USAGE = 'Usage: npm run export:users -- <file> [--cost=' + MIN_COST + '..' + MAX_COST + ']';

function checkCost(cost) {
  if (!Number.isInteger(cost) || cost < MIN_COST || cost > MAX_COST) {
    throw new RangeError('The bcrypt cost must be a whole number from ' + MIN_COST + ' to ' + MAX_COST + ', not ' + cost);
  }
  return cost;
}

/**
 * Exports every row of `users` through `client` to a new file at `file`.
 * Resolves with the number of users written. Removes the file again if the
 * export fails part way.
 */
async function exportUsers(client, file, options) {
  var cost = checkCost(options && options.cost !== undefined ? options.cost : DEFAULT_COST);
  var result = await client.query('SELECT username, password FROM users ORDER BY username, id');
  var fd = fs.openSync(file, 'wx', FILE_MODE);

  try {
    fs.fchmodSync(fd, FILE_MODE);
    for (var row of result.rows) {
      var record = { username: row.username, legacyCredential: await bcrypt.hash(row.password, cost) };
      fs.writeSync(fd, JSON.stringify(record) + '\n');
    }
    fs.fsyncSync(fd);
  } catch (error) {
    fs.closeSync(fd);
    fs.rmSync(file, { force: true });
    throw error;
  }

  fs.closeSync(fd);
  return result.rows.length;
}

function parseArguments(args) {
  var file;
  var cost;

  args.forEach(function(arg) {
    var match = /^--cost=(.*)$/.exec(arg);
    if (match) {
      cost = Number(match[1]);
    } else if (arg.startsWith('-') || file !== undefined) {
      throw new TypeError(USAGE);
    } else {
      file = arg;
    }
  });

  if (!file) {
    throw new TypeError(USAGE);
  }
  return { file: file, cost: cost === undefined ? DEFAULT_COST : checkCost(cost) };
}

/**
 * Runs the command with `args` (the arguments after the script name). Resolves
 * with the exit code; reports to stderr, never the records.
 */
async function main(args) {
  var options;
  try {
    options = parseArguments(args);
  } catch (error) {
    console.error(error.message);
    return 2;
  }

  if (!process.env.DATABASE_URL) {
    console.error('Set DATABASE_URL to the database that holds the users table.');
    return 2;
  }

  var client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  try {
    await client.connect();
    var count = await exportUsers(client, options.file, { cost: options.cost });
    console.error('Exported ' + count + ' users to ' + options.file + ' (bcrypt cost ' + options.cost + ', mode 0600).');
    console.error('The file holds a hash of every password. Delete it once the import is verified.');
    return 0;
  } catch (error) {
    console.error(error.code === 'EEXIST' ? options.file + ' already exists; choose a new path.' : error);
    return 1;
  } finally {
    await client.end();
  }
}

module.exports = {
  exportUsers: exportUsers,
  main: main,
  MIN_COST: MIN_COST,
  MAX_COST: MAX_COST,
  DEFAULT_COST: DEFAULT_COST
};

if (require.main === module) {
  main(process.argv.slice(2)).then(function(code) {
    process.exitCode = code;
  });
}

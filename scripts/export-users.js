/**
 * Writes the users table of the database DATABASE_URL names to an NDJSON file
 * for Udibo's user import, one `{ "username", "legacyCredential" }` record per
 * line. Each plain-text password is hashed with bcrypt on the way out, so the
 * file never holds a password, but it does hold a hash of every password:
 * treat it as a credential, and delete it once the import is verified.
 *
 *   npm run export:users -- <file> [--cost=10|11|12]
 *   npm run export:users -- <file> --remote-password
 *
 * With `--remote-password` (step 4) each record carries
 * `{ "username", "remotePassword": { "subject", "login" } }` instead, naming
 * the users row by its `id`, and no hash: Udibo checks the password against
 * `npm run password-check` at the user's first sign-in.
 *
 * The records go to <file>.partial, created with mode 0600, which becomes
 * <file> only once every user is written; the command refuses a path that
 * already exists, and removes the partial file when it fails or is
 * interrupted (SIGHUP, SIGINT, SIGTERM). It never writes the records to stdout.
 */

var fs = require('fs');
var bcrypt = require('bcryptjs');
var pg = require('pg');

var MIN_COST = 10;
var MAX_COST = 12;
var DEFAULT_COST = MAX_COST;
var FILE_MODE = 0o600;
var SIGNAL_EXIT_CODES = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };
var USAGE = 'Usage: npm run export:users -- <file> [--cost=' + MIN_COST + '..' + MAX_COST + ' | --remote-password]';

function checkCost(cost) {
  if (!Number.isInteger(cost) || cost < MIN_COST || cost > MAX_COST) {
    throw new RangeError('The bcrypt cost must be a whole number from ' + MIN_COST + ' to ' + MAX_COST + ', not ' + cost);
  }
  return cost;
}

function refuseExisting(file) {
  if (fs.existsSync(file)) {
    var error = new Error(file + ' already exists');
    error.code = 'EEXIST';
    throw error;
  }
}

async function hashedRecord(row, cost) {
  return { username: row.username, legacyCredential: await bcrypt.hash(row.password, cost) };
}

async function remotePasswordRecord(row) {
  return { username: row.username, remotePassword: { subject: row.id, login: row.username } };
}

/**
 * Exports every row of `users` through `client` to a new file at `file`,
 * writing `<file>.partial` and moving it into place once complete. Resolves
 * with the number of users written. Rejects, leaving neither file, when the
 * export fails or `options.signal` aborts. `options.remotePassword` writes
 * step 4's `remotePassword` records instead of bcrypt hashes.
 */
async function exportUsers(client, file, options) {
  var remotePassword = Boolean(options && options.remotePassword);
  var cost = remotePassword ? undefined : checkCost(options && options.cost !== undefined ? options.cost : DEFAULT_COST);
  var signal = options && options.signal;
  var partial = file + '.partial';

  refuseExisting(file);
  var result = await client.query(remotePassword
    ? 'SELECT id::text AS id, username FROM users ORDER BY username, id'
    : 'SELECT username, password FROM users ORDER BY username, id');
  var fd = fs.openSync(partial, 'wx', FILE_MODE);

  try {
    fs.fchmodSync(fd, FILE_MODE);
    for (var row of result.rows) {
      signal?.throwIfAborted();
      var record = remotePassword ? await remotePasswordRecord(row) : await hashedRecord(row, cost);
      fs.writeSync(fd, JSON.stringify(record) + '\n');
    }
    signal?.throwIfAborted();
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.linkSync(partial, file);
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
    fs.rmSync(partial, { force: true });
  }

  return result.rows.length;
}

function parseArguments(args) {
  var file;
  var cost;
  var remotePassword = false;

  args.forEach(function(arg) {
    var match = /^--cost=(.*)$/.exec(arg);
    if (match) {
      cost = Number(match[1]);
    } else if (arg === '--remote-password') {
      remotePassword = true;
    } else if (arg.startsWith('-') || file !== undefined) {
      throw new TypeError(USAGE);
    } else {
      file = arg;
    }
  });

  if (!file || (remotePassword && cost !== undefined)) {
    throw new TypeError(USAGE);
  }
  if (remotePassword) {
    return { file: file, remotePassword: true };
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

  var controller = new AbortController();
  function interrupt(signal) {
    controller.abort(signal);
  }
  Object.keys(SIGNAL_EXIT_CODES).forEach(function(signal) {
    process.on(signal, interrupt);
  });

  var client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  try {
    await client.connect();
    var count = await exportUsers(client, options.file, { cost: options.cost, remotePassword: options.remotePassword, signal: controller.signal });
    if (options.remotePassword) {
      console.error('Exported ' + count + ' users to ' + options.file + ' (each with a remotePassword, mode 0600).');
      console.error('The file holds no password or hash. Delete it once the import is verified.');
    } else {
      console.error('Exported ' + count + ' users to ' + options.file + ' (bcrypt cost ' + options.cost + ', mode 0600).');
      console.error('The file holds a hash of every password. Delete it once the import is verified.');
    }
    return 0;
  } catch (error) {
    if (controller.signal.aborted) {
      console.error('Interrupted; no file was written.');
      return SIGNAL_EXIT_CODES[controller.signal.reason];
    }
    console.error(error.code === 'EEXIST' ? options.file + ' (or ' + options.file + '.partial) already exists; choose a new path.' : error);
    return 1;
  } finally {
    Object.keys(SIGNAL_EXIT_CODES).forEach(function(signal) {
      process.off(signal, interrupt);
    });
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

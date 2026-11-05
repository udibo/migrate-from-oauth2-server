/**
 * The identity provider the behaviour tests sign in through.
 *
 * With AUTH_ISSUER set, the tests run against that provider, such as a Udibo
 * test tenant, and every value below comes from the environment. Without it,
 * this starts the package's local identity provider from idp.json on a free
 * port, with short-lived access tokens, and stops it when the tests finish.
 */

var childProcess = require('node:child_process');
var crypto = require('node:crypto');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');

var TEST_ACCESS_TOKEN_LIFETIME = 5;
var STARTUP_TIMEOUT_MS = 20000;

function required(name) {
  var value = process.env[name];
  if (!value) {
    throw new Error('Set ' + name + ' to run the tests against ' + process.env.AUTH_ISSUER);
  }
  return value;
}

function fromEnvironment() {
  return Promise.resolve({
    local: false,
    user: { username: required('TEST_USERNAME'), password: required('TEST_PASSWORD') },
    machine: { id: required('TEST_MACHINE_CLIENT_ID'), secret: required('TEST_MACHINE_CLIENT_SECRET') },
    otherAudience: {
      id: required('TEST_OTHER_AUDIENCE_CLIENT_ID'),
      secret: required('TEST_OTHER_AUDIENCE_CLIENT_SECRET')
    },
    close: function() {
      return Promise.resolve();
    }
  });
}

function cliPath() {
  var manifestPath = require.resolve('@udibo/oauth2/package.json');
  var manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  return path.join(path.dirname(manifestPath), manifest.bin['udibo-oauth2']);
}

function waitForListening(child) {
  return new Promise(function(resolve, reject) {
    var output = '';
    var timer = setTimeout(function() {
      reject(new Error('The identity provider did not start:\n' + output));
    }, STARTUP_TIMEOUT_MS);

    function onData(chunk) {
      output += chunk;
      var match = output.match(/^Listening on (\S+)$/m);
      if (match) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        child.stdout.resume();
        resolve(match[1]);
      }
    }

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', onData);
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', function(chunk) {
      output += chunk;
    });
    child.once('exit', function(code) {
      clearTimeout(timer);
      reject(new Error('The identity provider exited with ' + code + ':\n' + output));
    });
  });
}

function startLocal() {
  var config = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'idp.json'), 'utf8'));
  var directory = fs.mkdtempSync(path.join(os.tmpdir(), 'migrate-idp-'));
  var configPath = path.join(directory, 'idp.json');
  var app = config.clients[0];

  fs.writeFileSync(configPath, JSON.stringify(Object.assign({}, config, {
    port: 0,
    accessTokenLifetime: TEST_ACCESS_TOKEN_LIFETIME
  })));

  var child = childProcess.spawn(process.execPath, [
    cliPath(), 'idp', 'dev', '--config', configPath, '--admin-token', crypto.randomBytes(16).toString('hex')
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  var exited = new Promise(function(resolve) {
    child.once('exit', resolve);
  });

  function stop() {
    child.kill();
  }
  process.once('exit', stop);

  function close() {
    process.off('exit', stop);
    if (child.exitCode === null && child.signalCode === null) {
      child.kill();
    }
    return exited.then(function() {
      fs.rmSync(directory, { recursive: true, force: true });
    });
  }

  return waitForListening(child).then(function(url) {
    process.env.AUTH_ISSUER = url;
    process.env.AUTH_CLIENT_ID = app.id;
    process.env.AUTH_CLIENT_SECRET = app.secret;
    process.env.AUTH_REDIRECT_URI = app.redirectUris[0];
    process.env.AUTH_AUDIENCE = app.audience;
    return {
      local: true,
      user: { username: config.users[0].username, password: config.users[0].password },
      machine: { id: config.clients[1].id, secret: config.clients[1].secret },
      otherAudience: { id: config.clients[2].id, secret: config.clients[2].secret },
      close: close
    };
  }, function(error) {
    return close().then(function() {
      throw error;
    });
  });
}

/**
 * Resolves with the provider's test users and clients and a `close()` that
 * stops whatever was started. Sets the app's AUTH_* variables first when it
 * starts the local provider, so require the app after this resolves.
 */
exports.start = function() {
  return process.env.AUTH_ISSUER ? fromEnvironment() : startLocal();
};

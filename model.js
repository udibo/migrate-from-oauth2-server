
/**
 * Module dependencies.
 */

var crypto = require('node:crypto');
var oauth2 = require('@udibo/oauth2/server');
var authorization = require('@udibo/oauth2/server/authorization');
var pg = new (require('pg').Pool)({ connectionString: process.env.DATABASE_URL });

var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function digest(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function matchesDigest(value, expected) {
  var actual = Buffer.from(digest(value), 'hex');
  var stored = Buffer.from(expected, 'hex');
  return actual.length === stored.length && crypto.timingSafeEqual(actual, stored);
}

function optional(value) {
  return value === null ? undefined : value;
}

function toScope(value) {
  return value ? new oauth2.BasicScope(value) : undefined;
}

function fromScope(scope) {
  return scope ? scope.toString() || null : null;
}

function transaction(pool, work) {
  return pool.connect().then(function(client) {
    return client.query('BEGIN')
      .then(function() {
        return work(client);
      })
      .then(function(result) {
        return client.query('COMMIT').then(function() {
          client.release();
          return result;
        });
      }, function(error) {
        return client.query('ROLLBACK').then(function() {
          client.release();
          throw error;
        }, function() {
          client.release(true);
          throw error;
        });
      });
  });
}

function lockFamilies(client, familyIds) {
  return familyIds.slice().sort().reduce(function(previous, familyId) {
    return previous.then(function() {
      return client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [familyId]);
    });
  }, Promise.resolve());
}

class PostgresClientService {
  constructor(options) {
    this.pool = (options && options.pool) || pg;
  }

  get(id) {
    return this.pool.query('SELECT client_id, client_secret, redirect_uri, grants, user_id FROM oauth_clients WHERE client_id = $1', [id])
      .then(function(result) {
        return result.rows[0] ? toClient(result.rows[0]) : undefined;
      });
  }

  getAuthenticated(id, secret) {
    return this.pool.query('SELECT client_id, client_secret, redirect_uri, grants, user_id FROM oauth_clients WHERE client_id = $1', [id])
      .then(function(result) {
        var row = result.rows[0];

        if (!row) {
          return;
        }

        if (row.client_secret === null) {
          return secret ? undefined : toClient(row);
        }

        return secret && matchesDigest(secret, row.client_secret) ? toClient(row) : undefined;
      });
  }

  getUser(client) {
    var id = typeof client === 'string' ? client : client.id;
    return this.pool.query('SELECT users.id, users.username FROM oauth_clients JOIN users ON users.id = oauth_clients.user_id WHERE oauth_clients.client_id = $1', [id])
      .then(function(result) {
        return result.rows[0];
      });
  }
}

function toClient(row) {
  return {
    id: row.client_id,
    confidential: row.client_secret !== null,
    grants: row.grants,
    redirectUris: row.redirect_uri ? [row.redirect_uri] : [],
  };
}

class PostgresUserService {
  constructor(options) {
    this.pool = (options && options.pool) || pg;
  }

  get(id) {
    if (!UUID.test(id)) {
      return Promise.resolve();
    }

    return this.pool.query('SELECT id, username FROM users WHERE id = $1', [id])
      .then(function(result) {
        return result.rows[0];
      });
  }

  getAuthenticated(username, password) {
    return this.pool.query('SELECT id, username FROM users WHERE username = $1 AND password = $2', [username, password])
      .then(function(result) {
        return result.rows[0];
      });
  }
}

var TOKEN_COLUMNS = 'id, access_token_expires_on, client_id, refresh_token_expires_on, user_id, scope, family_id, family_created_at, rotated_at, authentication_context';

class PostgresTokenService extends authorization.AbstractTokenService {
  constructor(options) {
    super(options);
    this.pool = (options && options.pool) || pg;
    this.defaultScope = options && options.defaultScope;
  }

  acceptedScope(client, user, scope) {
    return Promise.resolve(scope || (user ? toScope(this.defaultScope) : scope));
  }

  getToken(accessToken) {
    return this.pool.query('SELECT ' + TOKEN_COLUMNS + ' FROM oauth_tokens WHERE access_token = $1 AND revoked_at IS NULL', [digest(accessToken)])
      .then(function(result) {
        return result.rows[0] ? toToken(result.rows[0], accessToken) : undefined;
      });
  }

  getRefreshToken(refreshToken) {
    return this.pool.query('SELECT ' + TOKEN_COLUMNS + ' FROM oauth_tokens WHERE refresh_token = $1 AND revoked_at IS NULL', [digest(refreshToken)])
      .then(function(result) {
        return result.rows[0] ? toRefreshToken(result.rows[0], refreshToken) : undefined;
      });
  }

  getRevokedRefreshToken(refreshToken) {
    return this.pool.query('SELECT ' + TOKEN_COLUMNS + ' FROM oauth_tokens WHERE refresh_token = $1 AND revoked_at IS NOT NULL', [digest(refreshToken)])
      .then(function(result) {
        return result.rows[0] ? toRefreshToken(result.rows[0], refreshToken) : undefined;
      });
  }

  save(token) {
    return insertToken(this.pool, token).then(function() {
      return token;
    });
  }

  revoke(token, hint) {
    var pool = this.pool;

    if (typeof token !== 'string') {
      return token.refreshToken
        ? revokeBy(pool, 'refresh_token', token.refreshToken)
        : revokeBy(pool, 'access_token', token.accessToken);
    }

    var columns = hint === 'refresh_token' ? ['refresh_token', 'access_token'] : ['access_token', 'refresh_token'];
    return revokeBy(pool, columns[0], token).then(function(revoked) {
      return revoked || revokeBy(pool, columns[1], token);
    });
  }

  rotate(current, next) {
    var self = this;
    return transaction(this.pool, function(client) {
      return lockFamilies(client, [current.familyId || next.familyId])
        .then(function() {
          return client.query('UPDATE oauth_tokens SET revoked_at = now(), rotated_at = now() WHERE refresh_token = $1 AND revoked_at IS NULL', [digest(current.refreshToken)]);
        })
        .then(function(claim) {
          if (!claim.rowCount) {
            return;
          }

          return self.afterRotationClaim()
            .then(function() {
              return insertToken(client, next);
            })
            .then(function() {
              return next;
            });
        });
    });
  }

  exchangeCode(authorizationCode, token) {
    var self = this;
    return transaction(this.pool, function(client) {
      return client.query('DELETE FROM oauth_authorization_codes WHERE authorization_code = $1', [digest(authorizationCode.code)])
        .then(function(claim) {
          if (!claim.rowCount) {
            return;
          }

          return self.afterExchangeClaim()
            .then(function() {
              return insertToken(client, token);
            })
            .then(function() {
              return token;
            });
        });
    });
  }

  revokeCode(code, client, codeVerifierHash) {
    return transaction(this.pool, function(db) {
      var issued;
      return db.query('SELECT id, family_id FROM oauth_tokens WHERE authorization_code = $1 AND ($2::text IS NULL OR client_id = $2) AND ($3::text IS NULL OR code_verifier_hash = $3)', [
        digest(code),
        client ? client.id : null,
        codeVerifierHash || null
      ])
        .then(function(result) {
          issued = result.rows;
          return lockFamilies(db, Array.from(new Set(issued.map(function(row) {
            return row.family_id;
          }).filter(Boolean))));
        })
        .then(function() {
          if (!issued.length) {
            return { rowCount: 0 };
          }

          return db.query('UPDATE oauth_tokens SET revoked_at = now() WHERE revoked_at IS NULL AND (id = ANY($1::uuid[]) OR family_id = ANY($2::text[]))', [
            issued.map(function(row) {
              return row.id;
            }),
            issued.map(function(row) {
              return row.family_id;
            }).filter(Boolean)
          ]);
        })
        .then(function(result) {
          return result.rowCount > 0;
        });
    });
  }

  revokeFamily(familyId) {
    return transaction(this.pool, function(client) {
      return lockFamilies(client, [familyId])
        .then(function() {
          return client.query('UPDATE oauth_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL', [familyId]);
        })
        .then(function(result) {
          return result.rowCount > 0;
        });
    });
  }

  afterRotationClaim() {
    return Promise.resolve();
  }

  afterExchangeClaim() {
    return Promise.resolve();
  }
}

function insertToken(db, token) {
  return db.query('INSERT INTO oauth_tokens(id, access_token, access_token_expires_on, client_id, refresh_token, refresh_token_expires_on, user_id, scope, authorization_code, code_verifier_hash, family_id, family_created_at, authentication_context) VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)', [
    digest(token.accessToken),
    token.accessTokenExpiresAt || null,
    token.client.id,
    token.refreshToken ? digest(token.refreshToken) : null,
    token.refreshTokenExpiresAt || null,
    token.user ? token.user.id : null,
    fromScope(token.scope),
    token.code ? digest(token.code) : null,
    token.codeVerifierHash || null,
    token.familyId || null,
    token.familyCreatedAt || null,
    token.authenticationContext ? JSON.stringify(token.authenticationContext) : null
  ]);
}

function revokeBy(pool, column, value) {
  return pool.query('UPDATE oauth_tokens SET revoked_at = now() WHERE ' + column + ' = $1 AND revoked_at IS NULL', [digest(value)])
    .then(function(result) {
      return result.rowCount > 0;
    });
}

function toToken(row, accessToken) {
  return {
    accessToken: accessToken,
    accessTokenExpiresAt: optional(row.access_token_expires_on),
    client: { id: row.client_id },
    user: row.user_id ? { id: row.user_id } : undefined,
    scope: toScope(row.scope),
    authenticationContext: optional(row.authentication_context),
  };
}

function toRefreshToken(row, refreshToken) {
  return Object.assign(toToken(row, ''), {
    refreshToken: refreshToken,
    refreshTokenExpiresAt: optional(row.refresh_token_expires_on),
    familyId: optional(row.family_id),
    familyCreatedAt: optional(row.family_created_at),
    rotatedAt: optional(row.rotated_at),
  });
}

class PostgresAuthorizationCodeService extends authorization.AbstractAuthorizationCodeService {
  constructor(options) {
    super(options);
    this.pool = (options && options.pool) || pg;
  }

  get(code) {
    return this.pool.query('SELECT expires_at, redirect_uri, client_id, user_id, scope, code_challenge, code_challenge_method, nonce, authentication_context FROM oauth_authorization_codes WHERE authorization_code = $1', [digest(code)])
      .then(function(result) {
        var row = result.rows[0];

        if (!row) {
          return;
        }

        return {
          code: code,
          expiresAt: row.expires_at,
          redirectUri: optional(row.redirect_uri),
          client: { id: row.client_id },
          user: { id: row.user_id },
          scope: toScope(row.scope),
          challenge: optional(row.code_challenge),
          challengeMethod: optional(row.code_challenge_method),
          nonce: optional(row.nonce),
          authenticationContext: optional(row.authentication_context),
        };
      });
  }

  save(code) {
    return this.pool.query('INSERT INTO oauth_authorization_codes(authorization_code, expires_at, redirect_uri, client_id, user_id, scope, code_challenge, code_challenge_method, nonce, authentication_context) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)', [
      digest(code.code),
      code.expiresAt,
      code.redirectUri || null,
      code.client.id,
      code.user.id,
      fromScope(code.scope),
      code.challenge || null,
      code.challengeMethod || null,
      code.nonce || null,
      code.authenticationContext ? JSON.stringify(code.authenticationContext) : null
    ]).then(function() {
      return code;
    });
  }

  revoke(code) {
    return this.pool.query('DELETE FROM oauth_authorization_codes WHERE authorization_code = $1', [digest(typeof code === 'string' ? code : code.code)])
      .then(function(result) {
        return result.rowCount > 0;
      });
  }
}

module.exports.PostgresClientService = PostgresClientService;
module.exports.PostgresUserService = PostgresUserService;
module.exports.PostgresTokenService = PostgresTokenService;
module.exports.PostgresAuthorizationCodeService = PostgresAuthorizationCodeService;
module.exports.digest = digest;

/**
 * Close the database pool (used by the tests).
 */

module.exports.close = function() {
  return pg.end();
};

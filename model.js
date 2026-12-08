
/**
 * Module dependencies.
 */

var crypto = require('node:crypto');
var oauth2 = require('@udibo/oauth2/server');
var authorization = require('@udibo/oauth2/server/authorization');
var pg = new (require('pg').Pool)({ connectionString: process.env.DATABASE_URL });

var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Tokens and codes arrive as Secret values, which print as [REDACTED], so
// hash their exposed text.
function digest(value) {
  var text = value instanceof oauth2.Secret ? value.expose() : value;
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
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
  return value ? new oauth2.Scope(value) : undefined;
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

/**
 * Which scope a token gets and when it expires. A request without a scope
 * gets the default scope, as the old model's validateScope gave it.
 */
function tokenPolicy(options) {
  var defaultScope = options && options.defaultScope;
  return Object.assign(authorization.defaultTokenPolicy(options), {
    acceptedScope: function(client, user, scope) {
      if (!scope && user && defaultScope) {
        return Promise.resolve({ kind: 'grant', scope: toScope(defaultScope) });
      }
      return Promise.resolve({ kind: 'accept' });
    }
  });
}

function tokenGenerator() {
  return authorization.opaqueTokenGenerator();
}

class PostgresTokenStore {
  constructor(options) {
    this.pool = (options && options.pool) || pg;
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
    if (token.refreshToken !== undefined) {
      return Promise.reject(new TypeError('save takes no refresh token; use saveRefreshToken'));
    }
    return insertToken(this.pool, token).then(function() {
      return token;
    });
  }

  saveRefreshToken(token) {
    return transaction(this.pool, function(client) {
      return lockFamilies(client, token.familyId ? [token.familyId] : [])
        .then(function() {
          return insertToken(client, token);
        });
    }).then(function() {
      return token;
    });
  }

  revoke(value, tokenType) {
    return revokeBy(this.pool, tokenType === 'refresh_token' ? 'refresh_token' : 'access_token', value);
  }

  rotate(current, next) {
    var self = this;
    return transaction(this.pool, function(client) {
      return lockFamilies(client, [current.familyId || next.familyId])
        .then(function() {
          return client.query('UPDATE oauth_tokens SET revoked_at = now(), rotated_at = now() WHERE refresh_token = $1 AND revoked_at IS NULL AND (family_id IS NULL OR family_id NOT IN (SELECT family_id FROM oauth_revoked_families))', [digest(current.refreshToken)]);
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

  hasLiveRefreshToken(familyId) {
    return this.pool.query('SELECT 1 FROM oauth_tokens WHERE family_id = $1 AND refresh_token IS NOT NULL AND revoked_at IS NULL AND (refresh_token_expires_on IS NULL OR refresh_token_expires_on > now()) LIMIT 1', [familyId])
      .then(function(result) {
        return result.rowCount > 0;
      });
  }

  isWithinReplayGrace(tombstone, graceSeconds) {
    return this.pool.query('SELECT 1 FROM oauth_tokens WHERE refresh_token = $1 AND rotated_at IS NOT NULL AND rotated_at >= now() - make_interval(secs => $2)', [digest(tombstone.refreshToken), graceSeconds])
      .then(function(result) {
        return result.rowCount > 0;
      });
  }

  exchangeCode(code, authorizationCode, token) {
    var self = this;
    return transaction(this.pool, function(client) {
      return client.query('DELETE FROM oauth_authorization_codes WHERE authorization_code = $1', [digest(code)])
        .then(function(claim) {
          if (!claim.rowCount) {
            return { kind: 'claimed' };
          }

          return self.afterExchangeClaim()
            .then(function() {
              return insertToken(client, Object.assign({}, token, { code: code }));
            })
            .then(function() {
              return { kind: 'exchanged', token: token };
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
        codeVerifierHash === undefined ? null : codeVerifierHash
      ])
        .then(function(result) {
          issued = result.rows;
          return revokeFamiliesIn(db, issued.map(function(row) {
            return row.family_id;
          }).filter(Boolean));
        })
        .then(function() {
          if (!issued.length) {
            return false;
          }

          return db.query('UPDATE oauth_tokens SET revoked_at = now() WHERE revoked_at IS NULL AND id = ANY($1::uuid[])', [
            issued.map(function(row) {
              return row.id;
            })
          ]).then(function() {
            return true;
          });
        });
    });
  }

  revokeFamily(familyId) {
    return transaction(this.pool, function(client) {
      return revokeFamiliesIn(client, [familyId]);
    });
  }

  revokeByUser(userId) {
    if (!UUID.test(userId)) {
      return Promise.resolve(false);
    }

    return transaction(this.pool, function(client) {
      return client.query('SELECT DISTINCT family_id FROM oauth_tokens WHERE user_id = $1 AND family_id IS NOT NULL', [userId])
        .then(function(result) {
          return revokeFamiliesIn(client, result.rows.map(function(row) {
            return row.family_id;
          }));
        })
        .then(function(familiesRevoked) {
          return client.query('UPDATE oauth_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId])
            .then(function(result) {
              return familiesRevoked || result.rowCount > 0;
            });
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

// Lock each family, record it as revoked so a successor saved later is stored
// revoked, and revoke its live tokens. Resolves whether any token was revoked.
function revokeFamiliesIn(client, familyIds) {
  var unique = Array.from(new Set(familyIds));
  if (!unique.length) {
    return Promise.resolve(false);
  }

  return lockFamilies(client, unique)
    .then(function() {
      return client.query('INSERT INTO oauth_revoked_families(family_id) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING', [unique]);
    })
    .then(function() {
      return client.query('UPDATE oauth_tokens SET revoked_at = now() WHERE family_id = ANY($1::text[]) AND revoked_at IS NULL', [unique]);
    })
    .then(function(result) {
      return result.rowCount > 0;
    });
}

function insertToken(db, token) {
  return db.query('INSERT INTO oauth_tokens(id, access_token, access_token_expires_on, client_id, refresh_token, refresh_token_expires_on, user_id, scope, authorization_code, code_verifier_hash, family_id, family_created_at, authentication_context, revoked_at) SELECT gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text, $11, $12, CASE WHEN EXISTS (SELECT 1 FROM oauth_revoked_families WHERE family_id = $10::text) THEN now() END', [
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
    accessToken: new oauth2.Secret(accessToken),
    accessTokenExpiresAt: optional(row.access_token_expires_on),
    client: { id: row.client_id },
    user: row.user_id ? { id: row.user_id } : undefined,
    scope: toScope(row.scope),
    authenticationContext: optional(row.authentication_context),
  };
}

function toRefreshToken(row, refreshToken) {
  return Object.assign(toToken(row, ''), {
    refreshToken: new oauth2.Secret(refreshToken),
    refreshTokenExpiresAt: optional(row.refresh_token_expires_on),
    familyId: optional(row.family_id),
    familyCreatedAt: optional(row.family_created_at),
    rotatedAt: optional(row.rotated_at),
  });
}

class PostgresAuthorizationCodeService {
  constructor(options) {
    this.pool = (options && options.pool) || pg;
    Object.assign(this, authorization.authorizationCodeServiceDefaults(options));
  }

  get(code) {
    return this.pool.query('SELECT expires_at, redirect_uri, client_id, user_id, scope, code_challenge, code_challenge_method, nonce, authentication_context FROM oauth_authorization_codes WHERE authorization_code = $1', [digest(code)])
      .then(function(result) {
        var row = result.rows[0];

        if (!row) {
          return;
        }

        return {
          code: new oauth2.Secret(code),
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
    return this.pool.query('DELETE FROM oauth_authorization_codes WHERE authorization_code = $1', [digest(code)])
      .then(function(result) {
        return result.rowCount > 0;
      });
  }
}

module.exports.PostgresClientService = PostgresClientService;
module.exports.PostgresUserService = PostgresUserService;
module.exports.PostgresTokenStore = PostgresTokenStore;
module.exports.tokenPolicy = tokenPolicy;
module.exports.tokenGenerator = tokenGenerator;
module.exports.PostgresAuthorizationCodeService = PostgresAuthorizationCodeService;
module.exports.digest = digest;

/**
 * Close the database pool (used by the tests).
 */

module.exports.close = function() {
  return pg.end();
};

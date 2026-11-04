
/**
 * Module dependencies.
 */

var pg = new (require('pg').Pool)({ connectionString: process.env.DATABASE_URL });

/*
 * Get access token.
 */

module.exports.getAccessToken = function(bearerToken) {
  return pg.query('SELECT access_token, access_token_expires_on, client_id, refresh_token, refresh_token_expires_on, user_id FROM oauth_tokens WHERE access_token = $1', [bearerToken])
    .then(function(result) {
      var token = result.rows[0];

      if (!token) {
        return;
      }

      return {
        accessToken: token.access_token,
        accessTokenExpiresAt: token.access_token_expires_on,
        client: {id: token.client_id},
        user: {id: token.user_id}, // could be any object
      };
    });
};

/**
 * Get client.
 */

module.exports.getClient = function(clientId, clientSecret) {
  return pg.query('SELECT client_id, client_secret, redirect_uri FROM oauth_clients WHERE client_id = $1 AND ($2::text IS NULL OR client_secret = $2)', [clientId, clientSecret])
    .then(function(result) {
      var oAuthClient = result.rows[0];

      if (!oAuthClient) {
        return;
      }

      return {
        id: oAuthClient.client_id,
        clientId: oAuthClient.client_id,
        clientSecret: oAuthClient.client_secret,
        redirectUris: [oAuthClient.redirect_uri],
        grants: ['password', 'refresh_token', 'authorization_code'], // the list of OAuth2 grant types that should be allowed
      };
    });
};

/**
 * Get refresh token.
 */

module.exports.getRefreshToken = function(bearerToken) {
  return pg.query('SELECT access_token, access_token_expires_on, client_id, refresh_token, refresh_token_expires_on, user_id FROM oauth_tokens WHERE refresh_token = $1', [bearerToken])
    .then(function(result) {
      var token = result.rows[0];

      if (!token) {
        return false;
      }

      return {
        refreshToken: token.refresh_token,
        refreshTokenExpiresAt: token.refresh_token_expires_on,
        client: {id: token.client_id},
        user: {id: token.user_id},
      };
    });
};

/*
 * Get user.
 */

module.exports.getUser = function(username, password) {
  return pg.query('SELECT id FROM users WHERE username = $1 AND password = $2', [username, password])
    .then(function(result) {
      return result.rowCount ? result.rows[0] : false;
    });
};

/**
 * Save token.
 */

module.exports.saveToken = function(token, client, user) {
  return pg.query('INSERT INTO oauth_tokens(id, access_token, access_token_expires_on, client_id, refresh_token, refresh_token_expires_on, user_id) VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6)', [
    token.accessToken,
    token.accessTokenExpiresAt,
    client.id,
    token.refreshToken,
    token.refreshTokenExpiresAt,
    user.id
  ]).then(function() {
    return {
      accessToken: token.accessToken,
      accessTokenExpiresAt: token.accessTokenExpiresAt,
      refreshToken: token.refreshToken,
      refreshTokenExpiresAt: token.refreshTokenExpiresAt,
      client: {id: client.id},
      user: {id: user.id},
    };
  });
};

/**
 * Revoke token.
 */

module.exports.revokeToken = function(token) {
  return pg.query('DELETE FROM oauth_tokens WHERE refresh_token = $1', [token.refreshToken])
    .then(function(result) {
      return result.rowCount > 0;
    });
};

/**
 * Save authorization code.
 */

module.exports.saveAuthorizationCode = function(code, client, user) {
  return pg.query('INSERT INTO oauth_authorization_codes(authorization_code, expires_at, redirect_uri, client_id, user_id) VALUES ($1, $2, $3, $4, $5)', [
    code.authorizationCode,
    code.expiresAt,
    code.redirectUri,
    client.id,
    user.id
  ]).then(function() {
    return {
      authorizationCode: code.authorizationCode,
      expiresAt: code.expiresAt,
      redirectUri: code.redirectUri,
      client: {id: client.id},
      user: {id: user.id},
    };
  });
};

/**
 * Get authorization code.
 */

module.exports.getAuthorizationCode = function(authorizationCode) {
  return pg.query('SELECT authorization_code, expires_at, redirect_uri, client_id, user_id FROM oauth_authorization_codes WHERE authorization_code = $1', [authorizationCode])
    .then(function(result) {
      var code = result.rows[0];

      if (!code) {
        return;
      }

      return {
        code: code.authorization_code,
        authorizationCode: code.authorization_code,
        expiresAt: code.expires_at,
        redirectUri: code.redirect_uri,
        client: {id: code.client_id},
        user: {id: code.user_id},
      };
    });
};

/**
 * Revoke authorization code.
 */

module.exports.revokeAuthorizationCode = function(code) {
  return pg.query('DELETE FROM oauth_authorization_codes WHERE authorization_code = $1', [code.authorizationCode])
    .then(function(result) {
      return result.rowCount > 0;
    });
};

/**
 * Close the database pool (used by the tests).
 */

module.exports.close = function() {
  return pg.end();
};

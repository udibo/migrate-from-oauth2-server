/**
 * The Postgres stores in model.js, run through @udibo/oauth2's contract
 * suites against the database DATABASE_URL names. Every case starts from
 * empty tables, and the seed is restored afterwards.
 */

import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll } from 'vitest';
import { BasicScope } from '@udibo/oauth2/server';
import {
  runAuthorizationCodeServiceContractTests,
  runClientServiceContractTests,
  runCodeExchangeContractTests,
  runTokenReaderContractTests,
  runTokenRotationContractTests,
  runTokenStoreContractTests,
  runUserServiceContractTests
} from '@udibo/oauth2/testing/contract';
import model from '../model.js';

const setup = fileURLToPath(new URL('../scripts/setup-db.js', import.meta.url));
const pool = new model.PostgresTokenStore().pool;

function resetDatabase() {
  execFileSync(process.execPath, [setup], { stdio: 'inherit' });
}

function makeUser(seq) {
  return { id: '00000000-0000-4000-8000-' + String(seq).padStart(12, '0'), username: 'user' + seq };
}

async function emptyTables() {
  await pool.query('TRUNCATE oauth_revoked_families, oauth_tokens, oauth_authorization_codes, oauth_clients, users');
}

async function addUser(service, user, password) {
  await pool.query('INSERT INTO users (id, username, password) VALUES ($1, $2, $3)', [user.id, user.username, password]);
}

async function addClient(service, client, secret, ownerUserId) {
  await pool.query('INSERT INTO oauth_clients (client_id, client_secret, redirect_uri, grants, user_id) VALUES ($1, $2, $3, $4, $5)', [
    client.id,
    secret === undefined ? null : model.digest(secret),
    client.redirectUris && client.redirectUris[0] ? client.redirectUris[0] : null,
    client.grants || [],
    ownerUserId || null
  ]);
}

class HeldTokenStore extends model.PostgresTokenStore {
  constructor(barriers) {
    super();
    this.barriers = barriers;
  }

  afterRotationClaim() {
    return this.barriers.afterClaim();
  }

  afterExchangeClaim() {
    return this.barriers.afterClaim();
  }
}

async function makeServices(barriers) {
  await emptyTables();
  return {
    userService: new model.PostgresUserService(),
    clientService: new model.PostgresClientService(),
    tokenService: barriers ? new HeldTokenStore(barriers) : new model.PostgresTokenStore(),
    authorizationCodeService: new model.PostgresAuthorizationCodeService()
  };
}

beforeAll(resetDatabase);

afterAll(async () => {
  resetDatabase();
  await model.close();
});

runUserServiceContractTests({
  makeService: async () => (await makeServices()).userService,
  addUser,
  makeUser
});

runClientServiceContractTests({ makeServices: () => makeServices(), addUser, addClient, makeUser });

runAuthorizationCodeServiceContractTests({ makeServices: () => makeServices(), addUser, addClient, makeUser });

runTokenStoreContractTests({ makeServices: () => makeServices(), addUser, addClient, makeUser });

runTokenRotationContractTests({ makeServices, addUser, addClient, makeUser });

runCodeExchangeContractTests({ makeServices, addUser, addClient, makeUser });

runTokenReaderContractTests({
  setup: async () => {
    const services = await makeServices();
    const user = makeUser(1);
    const client = { id: 'reader-client', grants: ['authorization_code'] };
    await addUser(services.userService, user, 'pw');
    await addClient(services.clientService, client);
    const token = (scope) => ({
      accessToken: crypto.randomUUID(),
      accessTokenExpiresAt: new Date(Date.now() + 60_000),
      client,
      user,
      scope: new BasicScope(scope)
    });
    const valid = await services.tokenService.save(token('read write'));
    const revoked = await services.tokenService.save(token('read'));
    await services.tokenService.revoke(revoked.accessToken, 'access_token');
    return {
      reader: services.tokenService,
      validAccessToken: valid.accessToken,
      expected: { clientId: client.id, userId: user.id, scope: 'read write' },
      invalidAccessTokens: ['never-issued', revoked.accessToken, model.digest(valid.accessToken)]
    };
  }
});

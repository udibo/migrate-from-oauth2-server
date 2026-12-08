# Migrate from oauth2-server to @udibo/oauth2

This repository takes the PostgreSQL example of
[`express-oauth-server`](https://github.com/oauthjs/express-oauth-server),
which runs [`oauth2-server`](https://github.com/oauthjs/node-oauth2-server)
3.x, and moves it to [`@udibo/oauth2`](https://github.com/udibo/oauth2) and
then to Udibo's hosted identity service, one tagged step at a time. Each step
is a commit range you can read on its own; compare two tags to see exactly what
that step changes.

| Tag | What the app runs on |
| --- | --- |
| `step-0-upstream` | The upstream example, fixed only as far as it needs to run |
| `step-1-udibo-package` | `@udibo/oauth2` as its own authorization and resource server _(not yet tagged)_ |
| `step-2-udibo-idp` | Udibo's hosted identity service _(not yet published)_ |
| `step-3-user-import` | Users imported into Udibo, clients re-registered _(not yet published)_ |

## Step 0: the upstream example

The first commit copies the example verbatim; [UPSTREAM.md](UPSTREAM.md)
records its source and license. As published, it does not start, and its
authorization-code routes could not work: the commits after it fix only what
was needed, and each commit message lists its changes.

- **Dependencies:** the example had no `package.json`. `express-oauth-server`
  2.0.0 pins `oauth2-server` 3.0.0.
- **Model:** `pg` instead of `pg-promise` (the queries were written for
  `pg`), the method names and return shapes `oauth2-server` 3.0 checks,
  `revokeToken` for refresh tokens, and storage for authorization codes. The
  client is also granted `refresh_token` and `authorization_code`; upstream
  granted only `password`, so its refresh tokens could never be used.
- **Server:** construct `ExpressOAuthServer` with `new`, send the rendered
  pages, add the login and consent views (rendered with `ejs` 5), keep the
  signed-in user in a session that starts fresh at sign-in and whose cookie is
  `SameSite=Lax`, call the authorize middleware, carry the authorize parameters
  through login, and redirect only to paths on this site after login. Token
  and code lifetimes can be shortened from the environment, which the tests
  use.
- **Seed and tests:** synthetic data and behaviour tests for every flow, which
  every later step keeps passing.

What step 0 deliberately keeps from the upstream example, because the
migration changes it:

- **Passwords are stored and compared as plain text.**
- **The password grant is enabled.** OAuth 2.1 removes it.
- **The upstream packages carry known advisories.** `npm audit` reports three
  at step 0, all through the pinned `oauth2-server` 3.0.0: a critical one in
  its `lodash`, and `oauth2-server`'s own open-redirect and code-injection
  advisories (versions through 3.1.1), which `express-oauth-server` inherits.

Step 0 also adds weaknesses of its own that a deployment would have to fix: the
login and consent forms carry no CSRF token (the `SameSite=Lax` session cookie
defends the consent form only; nothing defends the login form), and sessions live in `express-session`'s in-memory store.

Do not deploy step 0.

## Step 1: `@udibo/oauth2` as the authorization and resource server

Step 1 keeps Express, the upstream file layout, the users, the clients and the
login page, and replaces `express-oauth-server` and `oauth2-server` with
[`@udibo/oauth2`](https://github.com/udibo/oauth2):

- `index.js` mounts `ExpressAuthorizationServer`'s `routes()` at `/oauth`,
  before the body parsers, because the endpoints read the raw form themselves.
  `/secret` sits behind `ExpressResourceServer`'s `protect()`.
- `model.js` holds Postgres implementations of the package's service
  interfaces, over the same four tables.
- `migrations/001-udibo-oauth2.sql` takes a step-0 database to step 1.
  `npm run db:setup` applies it after `schema.sql`, which is still upstream's,
  so a fresh database is step 0 plus the migration.

The app stays CommonJS. It loads the package, which is ESM only, with
`require()`, and that is why it needs Node.js 22.12 or later.

Step 1 pins `@udibo/oauth2` 0.114.2.

### Grants

The password grant is gone. [RFC 9700 §2.4](https://www.rfc-editor.org/rfc/rfc9700#section-2.4)
says it MUST NOT be used: it hands the user's password to the client, it
cannot carry a second factor or a consent step, and it trains users to type
their password into apps other than the site that owns it. Step 1 offers:

- **Users:** the authorization code grant, with PKCE (S256) required of every
  client, confidential ones included, and `state` required on every request.
  The seeded `example-client` is confidential, so it still authenticates with
  its secret when it exchanges a code.
- **Machine clients:** client credentials, for a confidential client only. The
  seed adds `example-machine` / `example-machine-secret`, which may use
  nothing else. Its tokens carry no user and get no refresh token.
- **Refresh:** every refresh rotates the refresh token. Presenting a token that
  rotation already replaced revokes the whole rotation family, so a stolen
  refresh token and the legitimate client cannot both keep refreshing.

### Introspection

`POST /oauth/introspect` answers only a confidential client asking about a
token issued to it. Another confidential client gets `{"active":false}`. The
server's `canIntrospectToken` option sets that policy; without one, any
confidential client could read any token's subject, scope and expiry. A public
client, which authenticates with its `client_id` alone, is refused with 401
`invalid_client` before the policy runs.

### Consent

Step 0's consent page stays. The authorize endpoint calls `handleConsent`.
When the session holds no approval for this request, that renders the page,
and the page posts to `/oauth/consent`. That route records a one-time approval
in the session, bound to the signed-in user, the client, the scope and the
exact authorize URL, and sends the browser back to that URL. On the second
visit `handleConsent` consumes the approval. The decision is never read from
the authorize URL's query, because the client builds that URL.

An authorization request that names no scope is given the default scope
`account` ([RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)).
The package calls the consent handler only when a scope is being granted, so
without a default, a request that leaves out `scope` would get a code without
the consent page. Machine tokens get no default scope.

### What is stored

- **Client secrets, access tokens, refresh tokens and authorization codes are
  stored as SHA-256 hex digests**, and every lookup hashes what was presented.
  They are random values, not passwords, so an unsalted fast hash is enough:
  reading the live tables after the cutover yields digests, not working
  credentials. Copies made before the cutover are another matter; see
  [what the tables no longer hold](#what-the-tables-no-longer-hold). The PKCE
  `code_verifier` is kept as the SHA-256 digest the package passes in.
- **User passwords are still stored and compared as plain text.** Step 1 does
  not change them. Step 3 replaces them when it imports the users.
- One `oauth_tokens` row holds a grant's access token and its refresh token, as
  in step 0. Revoking either one ends the row. A revoked row is kept, marked
  `revoked_at`, so a replayed refresh token can be recognised. `family_id`
  groups a chain of rotations, and `rotated_at` marks a row that a refresh
  replaced. A new table, `oauth_revoked_families`, records each revoked
  family, so a token a concurrent refresh saves into it afterwards is stored
  revoked.
- `oauth_clients` is keyed by `client_id` alone. It gains `grants`, and
  `user_id` for a client whose client-credentials tokens act for a user of
  their own (a service account); leave that `NULL`. A client with no secret is
  public. Its `redirect_uri` stays a single URI.

### The cutover

The migration rewrites secrets and tokens in place, so step 0 cannot read the
database afterwards. Switch over with a short stop, not a rolling deploy:

1. Clients that use the password grant need the authorization code flow, or
   client credentials, before the cutover. Every client must now send `state`
   and a PKCE challenge on `/oauth/authorize`.
2. Find the clients whose credentials change meaning. Run this before the
   migration, while the secrets are still readable; afterwards only their
   digests are left:

   ```sql
   SELECT client_id, client_secret = '' AS empty_secret
   FROM oauth_clients
   WHERE client_secret = '' OR client_id || client_secret ~ '[+%]|[^[:ascii:]]';
   ```

   A client with an empty secret could not get tokens from step 0. The
   migration keeps it unable to: it becomes a client with no secret and no
   grants. Give it a secret, or its grants, if it should work.

   Over HTTP Basic, step 1 form-decodes the client id and secret, as RFC 6749
   §2.3.1 specifies, and step 0 did not. A client whose id or secret contains
   `+`, `%` or a character outside ASCII must form-encode them before
   base64-encoding them (`+` as `%2B`, `%` as `%25`, `é` as `%C3%A9`), or send
   them as `client_id` and `client_secret` in the form body. Spaces still work
   as they are.
3. Check that no two `oauth_clients` rows share a `client_id`. Step 0's key
   allowed that, and the migration stops if it finds them.
4. Stop step 0, then back up the database.
5. Run `npm run db:migrate` with `DATABASE_URL` set, as the tables' owner. It
   applies the migration in one transaction, and refuses to run on a database
   it has already migrated. It then rewrites the three OAuth tables with
   `VACUUM FULL` and runs `CHECKPOINT`, which needs a superuser or the
   `pg_checkpoint` role. When the role may not, it says so; run `CHECKPOINT`
   yourself as one. `VACUUM` cannot drop a row version that a transaction
   still open anywhere in the database may see, so `db:migrate` repeats it
   until its report shows none left. It gives up after about 30 seconds, with
   an error, if a transaction stays open that long; end it, then run
   `VACUUM FULL oauth_clients, oauth_tokens, oauth_authorization_codes;` and
   `CHECKPOINT;` yourself.
6. Start step 1, with `ISSUER` set to the site's origin.

To roll back, stop step 1 and restore the backup. That loses every token
issued after the cutover, and brings back every secret and token in plain
text.

#### What the tables no longer hold

The migration's `UPDATE` and `DELETE` leave the old row versions, which hold
the plain-text client secrets, tokens and codes, in the table and index files
until they are rewritten. That is why `db:migrate` runs `VACUUM FULL` and
`CHECKPOINT` after it commits. Plain text can still survive outside the live
files:

- **The backup taken at the cutover, WAL archives and base backups** hold
  every client secret, access token, refresh token and outstanding code in
  plain text. Treat them as live credentials while they exist: their refresh
  tokens work for as long as they would have before the cutover, two weeks by
  default. Destroy them when the rollback window closes.
- **WAL segments** written before the checkpoint keep the plain text until
  PostgreSQL recycles and overwrites them. The files `VACUUM FULL` replaced
  are deleted, but the storage under them is not wiped.
- Where that exposure matters, rotate the client secrets after the cutover,
  and revoke the refresh tokens issued before it.

What the cutover does to what is already outstanding:

| Outstanding at the cutover | What happens |
| --- | --- |
| Access tokens | Keep working until they expire. The migration hashes them in place. |
| Refresh tokens | Keep working until they expire. The first refresh issues new tokens in a rotation family of their own, and ends the old access token. |
| Authorization codes | Deleted. They expire after five minutes and were issued without PKCE. A sign-in in progress fails at the code exchange with `invalid_grant`, and the user starts it again. |
| Client secrets | The same secrets keep working. The migration stores their digests. Over HTTP Basic, one with `+`, `%` or non-ASCII characters must now be form-encoded first (step 2 above). |
| Clients with an empty secret | Still cannot get tokens. They become clients with no secret and no grants. |
| Login sessions | Lost when step 0 stops, since `express-session` keeps them in memory. Users sign in again the next time they are asked to approve a client. Tokens are unaffected. |

`access_token_expires_on`, `refresh_token_expires_on` and `expires_at` stay
`timestamp without time zone`, holding local time as `oauth2-server` wrote
them, so run step 1 in the same time zone as step 0. The columns the migration
adds use `timestamp with time zone`.

### From the `oauth2-server` model to `@udibo/oauth2`

Each `oauth2-server` model method, and what does its job in step 1. The package
splits the old model by job, and `index.js` hands each piece to the server's
`resolve`:

- `PostgresTokenStore` stores and revokes tokens. It implements `TokenStore`,
  with `AuthorizationCodeTokenStore` for the code grant and
  `RefreshTokenStore` for refresh.
- `tokenPolicy()` decides each token's scope and lifetimes, spreading the
  package's `defaultTokenPolicy`.
- `tokenGenerator()` mints the token strings with the package's
  `opaqueTokenGenerator`.

Tokens and codes reach the stores as `Secret` values, which print as
`[REDACTED]`. The stores hash each one's `expose()` text, and wrap what they
return in a new `Secret`.
- `PostgresAuthorizationCodeService` stores codes and implements the
  package's `AuthorizationCodeService` interface, taking code generation and expiry from
  `authorizationCodeServiceDefaults`.
- `PostgresClientService` implements the package's `ClientService` interface.

| `oauth2-server` model method | `@udibo/oauth2` equivalent | Notes |
| --- | --- | --- |
| `getAccessToken(bearerToken)` | `TokenReader.getToken(accessToken)` | What `protect()` calls. Returns `undefined` for a revoked token. The resource server checks the expiry itself. |
| `getClient(clientId, clientSecret)` | `ClientService.get(id)` and `getAuthenticated(id, secret)` | One method became two: `get` looks up a client with no credential, as `/authorize` does. `getAuthenticated` checks one: a confidential client only with its correct secret, and a public client only when it presents none. |
| `getRefreshToken(refreshToken)` | `getRefreshToken(refreshToken)` | Returns live tokens only, with `familyId`. Revoked and rotated-out tokens come from `getRevokedRefreshToken`. |
| `getUser(username, password)` | No equivalent | Only the password grant used it, and step 1 removes that grant. The login page uses `PostgresUserService.getAuthenticated`, and `authenticateUser` uses its `get(id)`. |
| `saveToken(token, client, user)` | `save(token)`, `saveRefreshToken(token)`, `exchangeCode(code, authorizationCode, token)`, `rotate(current, next)` | `save` stores a first issuance without a refresh token, such as a client-credentials token, and `saveRefreshToken` one with. The code grant calls `exchangeCode`, which claims the code and stores the token in one transaction, answering `exchanged`, or `claimed` when the code was already spent. The refresh grant calls `rotate`. |
| `revokeToken(token)` | `rotate(current, next)` for a refresh, and `revoke(value, tokenType)` for revocation | `oauth2-server` called `revokeToken` to spend the old refresh token before saving the new one. `rotate` does both in one transaction, holding a lock on the rotation family. `revoke` serves `POST /oauth/revoke` (RFC 7009), which `oauth2-server` 3.0 does not have. |
| `saveAuthorizationCode(code, client, user)` | `AuthorizationCodeService.save(authorizationCode)` | Also stores the PKCE challenge and method, scope and nonce. |
| `getAuthorizationCode(authorizationCode)` | `get(code)` | |
| `revokeAuthorizationCode(code)` | `revoke(code)`, or `exchangeCode` on the token store | It must answer `true` only for the call that removed a live code, which `DELETE … WHERE` gives. The code grant always exchanges through `exchangeCode`. |
| `validateScope(user, client, scope)` (optional, step 0 had none) | `tokenPolicy().acceptedScope(client, user, scope)` | Step 1 uses it to apply the default scope. It answers a decision: `{ kind: "accept" }`, `{ kind: "grant", scope }` or `{ kind: "reject" }`. |
| `verifyScope(token, scope)` (optional, step 0 had none) | `protect(requiredScope)` or `requireScope(scope)` | Scope is checked in middleware, not in the store. |
| `generateAccessToken`, `generateRefreshToken`, `generateAuthorizationCode` (optional, step 0 had none) | `tokenGenerator()`'s `generateAccessToken` and `generateRefreshToken`, and `generateCode` | The package's defaults are used. |
| `getUserFromClient(client)` (client credentials, step 0 had none) | `ClientService.getUser(client)` | Resolves `oauth_clients.user_id`. Usually `NULL`, which gives a token with no user. |
| — | `revokeCode(code, client, codeVerifierHash)` | New. When a spent code is presented again, it revokes what the code issued, and every rotation of it (RFC 6819 §4.4.1.1). It does so only for the client the code was issued to, presenting the verifier that redeemed it. |
| — | `getRevokedRefreshToken(refreshToken)` and `revokeFamily(familyId)` | New. Together they turn on refresh-token reuse detection. |
| — | `revokeByUser(userId)` | New. Ends every token issued to a user, for a password reset or a compromised account. |
| — | `hasLiveRefreshToken(familyId)` and `isWithinReplayGrace(tombstone, seconds)` | New. They answer the refresh grant's optional replay grace, which step 1 leaves off. |

### Protocol changes the behaviour tests record

The step-0 behaviour tests still pass. Each one changed only where the
protocol changed on purpose:

| Test | Change | Why |
| --- | --- | --- |
| Tokens for every test that needs one | Come from the authorization code flow instead of the password grant. | The password grant is removed. |
| Issues bearer tokens for a user's password | Now for a user's authorization code. | Same. |
| Refuses a wrong password (token endpoint) | Now refuses the password grant, with the right or a wrong password, as `unsupported_grant_type`. | Same. |
| Refuses a wrong client secret with 401 | Sends a `refresh_token` request instead of a `password` one. The 401 `invalid_client` is unchanged. | Same. |
| Every authorization request | Carries an S256 `code_challenge`, and every code exchange carries its `code_verifier`. | PKCE is required. |
| The consent flow | The form posts to `/oauth/consent`, read from the page. The browser then returns to the authorize URL, which redirects with the code. | The decision is recorded server-side, not posted to the authorize endpoint. |
| Refuses consent from a signed-out user | Posts to `/oauth/consent`. | Same. |
| Redirects consent with state and a code | Also checks the callback's `iss`. | RFC 9207 issuer identification. |
| Refuses a code exchanged with a different redirect URI | Expects `invalid_grant` instead of `invalid_request`. | RFC 6749 §5.2 makes a mismatched `redirect_uri` `invalid_grant`. |

The tests added in step 1 cover PKCE and `state`, rotation and reuse
detection, client credentials, revocation and consent. `test/storage.test.js`
builds a database as step 0 left it, migrates it, and checks the tokens issued
before the cutover and what is kept at rest.

### What step 1 still keeps

`oauth2-server`'s advisories leave with it; `npm audit` reports none at step 1.
What remains:

- **Plain-text passwords**, until step 3.
- **The login form carries no CSRF token.** Consent is posted with a
  per-request id from the session, behind the `SameSite=Lax` cookie.
- **Sessions live in `express-session`'s in-memory store.**

Do not deploy step 1 without fixing those.

## Run it

Requirements: Node.js 22.12 or later and PostgreSQL 13 or later.

```sh
npm ci
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/migrate_example
npm run db:setup   # drops and recreates the example's tables, migrates and seeds them
npm start          # http://localhost:3000
```

To move an existing step-0 database instead, run `npm run db:migrate` and
follow [the cutover](#the-cutover).

A machine client gets a token for its own credentials:

```sh
curl -u example-machine:example-machine-secret \
  -d grant_type=client_credentials \
  http://localhost:3000/oauth/token
```

Then call `GET /secret` with `Authorization: Bearer <access_token>`.

For a user's token, make a PKCE verifier and its challenge:

```sh
node -e "const c = require('node:crypto'); const v = c.randomBytes(32).toString('base64url'); console.log(v, c.createHash('sha256').update(v).digest('base64url'))"
```

Open
`http://localhost:3000/oauth/authorize?response_type=code&client_id=example-client&redirect_uri=http://localhost:3001/callback&state=xyz&code_challenge=<challenge>&code_challenge_method=S256`,
sign in as `alice` / `alice-password`, and allow access. The browser lands on
the unserved callback URL with a `code`. Exchange it, with the verifier, within
five minutes:

```sh
curl -u example-client:example-secret \
  -d grant_type=authorization_code -d code=<code> \
  -d redirect_uri=http://localhost:3001/callback -d code_verifier=<verifier> \
  http://localhost:3000/oauth/token
```

The response carries a refresh token. Exchange it with
`grant_type=refresh_token&refresh_token=<refresh_token>`, and revoke a token
with `POST /oauth/revoke` and `token=<token>`, both with the same client
credentials. The server describes itself at
`/.well-known/oauth-authorization-server`.

Set `ISSUER` to the site's origin (default `http://localhost:3000`). The
server puts it in that document and, as `iss`, on every authorization
response. Set `SESSION_SECRET` to anything other than its development default
outside a local run. `ACCESS_TOKEN_LIFETIME`, `REFRESH_TOKEN_LIFETIME` and
`AUTHORIZATION_CODE_LIFETIME` (seconds) still default to one hour, two weeks
and five minutes.

## Test

```sh
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/migrate_example
npm test                # the behaviour and cutover tests (node:test)
npm run test:contract   # the stores, through @udibo/oauth2's contract suites (Vitest)
```

Both drop and recreate the example's tables in that database, so run them one
at a time, never side by side. `npm test` sets every lifetime to three seconds
so one test can wait them out. `npm run test:contract` empties the tables for
every case, and seeds them again when it finishes.

## Tested with

| Step | Node.js | PostgreSQL | `@udibo/oauth2` | Last run |
| --- | --- | --- | --- | --- |
| `step-0-upstream` | 22 and 24 (CI), 26 (local) | 17 (CI), 18 (local) | — | 2026-11-03 |
| `step-1-udibo-package` | 26 (local) | 16 (local) | 0.114.2 | 2026-12-08 |

## The upstream example's README

Its text as published, with headings demoted to fit this page:

### PostgreSQL Example

The object exposed in model.js could be directly passed into the model parameter of the config object when initiating.

See schema.sql for the tables referred to in this example.

For example:

```js
var oauth = oauthserver({
  debug: true,
  model: require('./model')
});
```

#### Note

In this example, the postgres connection info is read from the `DATABASE_URL` environment variable which you can set when you run, for example:

```
$ DATABASE_URL=postgres://postgres:1234@localhost/postgres node index.js
```

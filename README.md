# Migrate from oauth2-server to @udibo/oauth2

This repository takes the PostgreSQL example of
[`express-oauth-server`](https://github.com/oauthjs/express-oauth-server),
which runs [`oauth2-server`](https://github.com/oauthjs/node-oauth2-server)
3.x, and moves it to [`@udibo/oauth2`](https://github.com/udibo/oauth2) and
then to [Udibo's hosted identity service](https://www.udibo.com/), one tagged step at a time. Each step
is a commit range you can read on its own; compare two tags to see exactly what
that step changes.

Use the tags to inspect the code changes. Use this README on `main` for the corrected setup and cutover instructions.

| Tag | What the app runs on |
| --- | --- |
| `step-0-upstream` | The upstream example, fixed only as far as it needs to run |
| `step-1-udibo-package` | `@udibo/oauth2` as its own authorization and resource server |
| `step-2-udibo-idp` | The app delegates sign-in to a configured issuer. Push CI uses a local provider. A separate workflow exercises a hosted Udibo development tenant. |
| `step-3-user-import` | Export users from PostgreSQL for import. After verification and client cutover, retire the source users table. |
| `step-4-password-migration` | Optional, instead of step 3's import: users imported without a hash, each password checked once at sign-in against an endpoint in front of the users table |

## Running the current app

`main` uses `@udibo/oauth2` 0.133.0. The step tags keep their original
dependencies. Use `main` for the current local rehearsal and the tags to
reproduce the individual steps.

The client discovers the issuer's signing keys from `jwks_uri` and verifies
ID token signatures. Keep the loopback host spelled exactly as registered.
The API rejects DPoP-bound tokens sent as bearer tokens.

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
- **Seed and tests:** synthetic users and behaviour tests for the upstream flows. Step 1 changes the assertions for the new protocol. Step 2 tests the app as a client and resource server.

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

This section describes the code at the `step-1-udibo-package` tag; step 2
removes the authorization server it describes. To run step 1, check out that
tag and follow its README.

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

Step 1 pins `@udibo/oauth2` 0.114.2, and so do the later steps.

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

The step-1 introspection policy returns token details to an authenticated confidential client asking about its own token. An authenticated caller outside that policy receives an inactive result. Invalid client authentication, and any public client, fails with 401 `invalid_client` before this policy runs.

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

   A client migrated from an empty secret has no grants. To enable it, assign the intended grants and, for a confidential client, provision its credential in the format step 1 expects.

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

Step 1 adapts the behaviour suite to the replacement server. The table lists the changed expectations.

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

## Step 2: sign in through an identity provider

Step 2 hands authorization to an identity provider. The app stops issuing
tokens and becomes two things:

- **An OAuth client.** `GET /login` sends the browser to the provider's
  authorization endpoint with the authorization code grant, a PKCE (S256)
  challenge and a `state`. `GET /callback` checks the response's `iss`
  ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), exchanges the code
  with the client's secret, reads the user from the provider's userinfo
  endpoint and starts a new session. `POST /logout` ends it. `DirectClient`
  from `@udibo/oauth2/client` does the protocol work.
- **A resource server.** `/secret` stays behind `ExpressResourceServer`'s
  `protect()`, now with a `JwksTokenReader`. It verifies the provider's JWT
  access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) against
  the provider's published keys and accepts only tokens issued for this API's
  audience. No database or network call is made per request once the keys are
  cached.

What goes: the `/oauth` routes, the login and consent pages and the consent
route, `model.js` with the Postgres stores, the contract suite that tested
them, and `body-parser`. `/public` is unchanged, and `/home` is now the page a
signed-in user lands on.

The database stays as step 1 left it. The app no longer connects to it, but
its `users` table is what step 3 imports into Udibo, so `schema.sql`,
`seed.sql`, the step-1 migration and `npm run db:setup` stay. The OAuth
tables have no reader any more.

The same code runs against the local identity provider and against a Udibo
tenant. Only the environment changes.

### Configuration

The app reads these from the environment. `npm start` also reads a `.env`
file; copy [`.env.example`](.env.example), which points at the local provider,
and keep `.env` out of version control.

| Variable | What it is |
| --- | --- |
| `AUTH_ISSUER` | The identity provider's issuer URL. The app discovers every endpoint from it. |
| `AUTH_CLIENT_ID` | The app's client id at the provider. |
| `AUTH_CLIENT_SECRET` | The app's client secret. The app is a confidential client, so it keeps the secret on the server. |
| `AUTH_REDIRECT_URI` | The callback URL registered for the client, exactly: `https://<your app>/callback`. |
| `AUTH_AUDIENCE` | The audience the provider puts on access tokens for this API. `/secret` refuses a token for any other. |
| `AUTH_SCOPE` | Optional. The scope the app signs in with; `openid profile` by default. |
| `AUTH_POST_LOGOUT_REDIRECT_URI` | Optional. Where the provider sends the browser after sign-out, when it supports that. It must be registered for the client. |
| `SESSION_SECRET` | Required. Signs the session cookie. Long and random, and different in every environment. |
| `SESSION_TTL_SECONDS` | Optional. How long a signed-in session lasts; eight hours by default. See [Sessions](#sessions). |
| `TRUST_PROXY` | Optional. Set it when a proxy in front of the app terminates TLS, to what Express's [`trust proxy`](https://expressjs.com/en/guide/behind-proxies.html) setting takes: `loopback`, a hop count such as `1`, or the proxy's addresses. |
| `NODE_ENV` | Set it to `production` outside a local run. |
| `PORT` | The port to listen on; 3000 by default. |

### Run it against the local identity provider

Requirements: Node.js 22.12 or later.

`@udibo/oauth2` ships a development identity provider, configured here by
[`idp.json`](idp.json): the synthetic users from `seed.sql`, under the same
ids, and three clients. Its state lives in memory, and it is for development
and CI only.

```sh
npm ci
cp .env.example .env
# Set SESSION_SECRET in .env to a fresh random value before starting the app.
npx udibo-oauth2 idp dev --config idp.json   # in one terminal: http://127.0.0.1:9000
npm start                                    # in another: http://127.0.0.1:3000
```

Open `http://127.0.0.1:3000/home` and sign in as `alice` / `alice-password`.
Use `127.0.0.1` rather than `localhost`: the issuer and the registered
redirect URI name `127.0.0.1`, and the session cookie belongs to the host you
open.

A machine client gets a token for this API from the provider:

```sh
curl -u example-machine:example-machine-secret \
  -d grant_type=client_credentials \
  http://127.0.0.1:9000/token
```

Then call `GET http://127.0.0.1:3000/secret` with
`Authorization: Bearer <access_token>`. A token from `other-api-machine`, which
the provider issues for another audience, is refused with `401`.

### Point it at a Udibo tenant

Register the app in your tenant's dashboard as described in
[Connect your first application](https://www.udibo.com/docs/identity/get-started):

1. Create a **confidential** application with the **authorization code**
   grant, and register its callback URL exactly, for example
   `https://app.example.com/callback`. Register a post-logout redirect URI too
   if you set `AUTH_POST_LOGOUT_REDIRECT_URI`.
2. Choose **JWT** access tokens, with your API's origin as the **audience**,
   for example `https://app.example.com`.
3. Allow the `openid` and `profile` scopes.
4. Put the tenant's issuer, the client id and secret, the callback URL and
   the audience in the app's environment. Nothing else changes.

Use separate registrations for development and production. Each environment
keeps its client secret in its own secret store.

Until step 3, your existing users have no account at the tenant. Move a live
app only once step 3 has imported them.

### Sign-out

`POST /logout` ends the app's session. When the provider advertises an
`end_session_endpoint`, the app then sends the browser there with an
`id_token_hint`, so the provider's session ends too. The local identity
provider does not advertise one, so after signing out there, the next sign-in
completes without asking for the password again. Sign-out takes a `POST`: a
link or an image on another page cannot sign a user out, and the
`SameSite=Lax` session cookie is not sent with a cross-site `POST`.

`/secret` verifies tokens locally, so it does not see a revocation at the
provider: a revoked access token keeps working until it expires. Keep access
tokens short-lived.

### Sessions

The app keeps sessions in memory with
[`memorystore`](https://github.com/roccomuso/memorystore), which drops each
session once its lifetime has passed and checks for expired ones every minute.
A session that only waits for a sign-in to finish lives ten minutes, as long
as a pending sign-in may. A signed-in session lives `SESSION_TTL_SECONDS` from
sign-in. Step 2 uses an in-memory store, not a Postgres one, because the app
no longer connects to a database, and this store needs no connection of its
own.

The session cookie is `HttpOnly` and `SameSite=Lax`, and `Secure` whenever
`AUTH_REDIRECT_URI` is an `https` URL. Behind a proxy that terminates TLS, the
app sees plain HTTP unless `TRUST_PROXY` lets it read the proxy's
`X-Forwarded-Proto`; without it, `express-session` will not send a `Secure`
cookie, and sign-in cannot finish.

An unexpected error gets a `500` with a fixed message, and the details go to
the log. Set `NODE_ENV=production` as well, as Express recommends for any
production deployment.

### Protocol changes the behaviour tests record

The behaviour tests now sign in through the provider, filling in its sign-in
page over HTTP as a browser would. Without `AUTH_ISSUER` set, they start the
local provider from `idp.json` on a free port, with five-second access tokens,
and stop it when they finish.

The step-0 and step-1 behaviours that still belong to the app keep their
tests:

| Test | At step 2 | Why |
| --- | --- | --- |
| Serves the public area without a token | Unchanged. | |
| Serves the secret area to a valid access token only | The token is the provider's JWT, from a user's sign-in. A missing or malformed token is still refused. | The provider issues the tokens. |
| Issues a machine client a token, which `/secret` accepts | The token comes from the provider's client-credentials grant. | Same. |
| Sends a signed-out user to the login page and back | `/home` sends the browser to `/login`, which sends it to the provider; the callback returns it to `/home`. The test also checks the authorization request carries an S256 PKCE challenge and `state`. | The provider signs users in. |
| Refuses a wrong password at the login page | At the provider's sign-in page, which then sends no code to the app. | Same. |
| Starts a new `SameSite=Lax` session at sign-in | The new session starts at the callback, and the session that started the sign-in is no longer honoured. | Same. |
| Only redirects to a path on this site after login | The return path is recorded at `/login` and followed after the callback. | Same. |
| Expires access tokens | Waits out the provider's access-token lifetime; skipped against a provider whose tokens live longer than a minute. | The provider sets the lifetime. |
| Redirects consent with state and the issuer | The app now checks them: a callback whose `iss` names another issuer is refused, and the genuine one still completes. | RFC 9207 is now the app's check to make. |

The tests of the token endpoint, the authorization endpoint, consent,
refresh rotation, revocation and introspection are gone. Those endpoints are
the provider's now, and the app has none of them. The cutover tests in
`test/storage.test.js` went with the stores they read.

New at step 2:

- A callback is accepted only from the browser that started the sign-in. One
  carrying another browser's code and `state` is refused, and the code stays
  unspent, so an attacker cannot sign a victim in to the attacker's account.
- A callback with an unknown `state`, an `error` or no code is refused,
  without a session.
- `/secret` refuses a token the provider issued for another audience, an ID
  token, and a missing token, with `WWW-Authenticate: Bearer`.
- Sign-out ends the session and follows the provider's end-session endpoint
  when there is one; a `GET` does not sign out.
- The return path is checked twice, each check with its own test: when
  `/login` records it, and again when the callback follows it.
- Sessions of sign-ins started and never finished are dropped once their
  lifetime passes, and the session cookie is `Secure` when the app is served
  over `https`.
- An unexpected error is answered with a fixed message.

### What step 2 still keeps

- **Sessions live in the app's memory.** They expire and are dropped, but a
  restart signs everyone out, and instances do not share them: use a shared
  session store before running more than one instance. Every anonymous visit
  to `/login` holds a session for up to ten minutes, so put a rate limit in
  front of `/login` on a public deployment.
- **The database still holds step 1's users with plain-text passwords**, until
  step 3 imports them.

## Step 3: import the users and move the clients

Step 3 adds commands to export the source users as bcrypt import records and to retire the PostgreSQL users table after cutover. The customer and Udibo coordinate the hosted import. Register each destination client separately. The app continues to use the issuer configured at step 2.

The order matters, and each part below follows it:

1. [Export](#export-the-users) the users table to a file.
2. [Import](#import-the-file) the file into your Udibo tenant.
3. [Verify](#verify-the-import) that imported users sign in.
4. [Move the clients](#move-the-clients) to their new registrations, one at a
   time.
5. [Retire](#retire-the-local-passwords) the users table after verification, once all clients, including machine clients, have stopped requesting tokens from step 1.

### Before you export

- **Usernames must be unique.** The upstream schema does not enforce it.
  Udibo usernames are unique per tenant, so the import cannot bring in two
  users with the same username. The import also trims leading and trailing
  spaces, so `alice` and `alice ` collide too. Find any before you export, and
  resolve them with the users concerned:

  ```sql
  SELECT regexp_replace(username, '^\s+|\s+$', '', 'g') AS username, count(*)
  FROM users
  GROUP BY 1
  HAVING count(*) > 1;
  ```

  If you leave one in, the import keeps the first record with that username
  and skips the rest as duplicates.

- **Usernames must be ones a user can sign in with.** The users table has no
  email addresses, so each user signs in at Udibo with their username alone.
  The import refuses a record whose username holds an `@`, looks like a phone
  number (seven or more digits, with nothing but `+`, spaces, `-`, `.` and
  brackets around them), or is longer than 50 characters. Udibo's sign-in
  page would read such a username as an email address or a phone number, or
  could not hold it. Check the source for these cases and blank usernames. Reconcile affected accounts before export.

  ```sql
  WITH source AS (
    SELECT username, regexp_replace(username, '^\s+|\s+$', '', 'g') AS cleaned
    FROM users
  )
  SELECT username FROM source
  WHERE cleaned = '' OR cleaned LIKE '%@%'
     OR (cleaned ~ '^\+?[0-9[:space:]().-]+$'
         AND length(regexp_replace(cleaned, '[^0-9]', '', 'g')) >= 7)
     OR length(cleaned) > 50;
  ```

- **Freeze account changes** from export through cutover, or agree how to reconcile them with the operator. A later import can add new accounts. It skips an existing username, so re-exporting a changed password will not update that account.

### Export the users

With `DATABASE_URL` pointing at the step-1 database:

```sh
npm run export:users -- /secure/path/users.ndjson
```

The command writes one [NDJSON](https://github.com/ndjson/ndjson-spec) record
per user, and prints only a count:

```json
{"username":"alice","legacyCredential":"$2b$12$…"}
```

| Field | What it holds |
| --- | --- |
| `username` | The `username` column, unchanged. The user signs in with it at Udibo. |
| `legacyCredential` | A bcrypt hash of the user's password, made by the export. |

The users table holds passwords in plain text, so the export hashes each one
with bcrypt ([`bcryptjs`](https://github.com/dcodeIO/bcrypt.js), which is pure
JavaScript and needs no build step). The cost is 12 by default, the highest
Udibo's import accepts; `--cost=10` or `--cost=11` takes less. In our runs,
cost 12 took about 0.4 seconds per user and cost 10 about 0.06 seconds, so
for a large table, expect the export to take a while at the default. bcrypt
reads only the first 72 bytes of a password; a longer password still
verifies, on those 72 bytes.

The export omits the source user ID. Keep a separate source-ID mapping and reconcile each import outcome. Verify the destination subject before transferring app data. A matching username alone cannot establish that an existing destination account belongs to the same person.

### The file is a credential

The file holds no password, but it holds a hash of every one, and anyone with
the file can try guesses against those hashes offline; weak passwords fall
first. The export:

- writes the records to `<file>.partial`, created with mode `0600` and
  readable by its owner only, and moves it to `<file>` only once every user
  is written;
- refuses a path that already exists, rather than overwriting it or taking
  on its permissions, and refuses an existing `<file>.partial`, or a link
  there, too. If `<file>` appears while the export runs, it is left as it
  was and the export fails;
- keeps export records out of terminal output. At the step-3 tag the exporter cleans up after Ctrl-C (`SIGINT`) and `SIGTERM`. Current `main` also handles `SIGHUP`. An unhandled interruption can leave a partial file. Remove it before retrying.

Write it outside the repository and anything that syncs or backs up
automatically, and send it only through the channel Udibo gives you for the
import, not by email or chat. Once the import is verified, delete the file and
every copy made on the way. The repository's `.gitignore` ignores `*.ndjson`
and `*.ndjson.partial`, in case one is written inside it.

### Import the file

Today, Udibo runs the import for you: you send the file, Udibo imports it
into your tenant and returns the import report: the number of users
imported, the number skipped because their username was already taken, and
each record it refused, with the reason. Each imported user keeps their
`legacyCredential` until their first sign-in.

Importing the same file again imports no one: every user is skipped as a
duplicate, and a user who has already signed in keeps their upgraded
password.

For a newly imported username with a supported bcrypt hash, verify the following at the destination. The manual rehearsal below records the outcome for the seeded accounts.

- They sign in at your tenant's sign-in page with the **same username and
  password** they used before. The page asks for an email or username; they
  enter their username. There is no password-reset email and no new
  password to choose.
- That first sign-in checks the password against the imported bcrypt hash,
  then upgrades the stored credential to Udibo's own password hashing. From
  then on, the imported hash is no longer used.
- The users table has no email addresses, so the import carries none. A user
  who forgets their password has nowhere to receive a reset until an email
  address is added to their account. The sign-in page still offers
  "Forgot password?" and a sign-in code by email; neither can reach a user
  without an email address.

### Verify the import

- Reconcile the number of input records with the imported, skipped and refused counts. Review each skip or refusal and verify the destination account before assigning any existing app data.
- Imported users sign in with their existing passwords. Try it with a
  synthetic user in a test tenant before your production tenant.

Then delete the file.

#### Verified against Udibo

On 2026-11-05 we ran the import tool directly on a local Udibo development server. The run below records what happened to two synthetic users. Hosted hand-off and first sign-in after a hosted import need a separate rehearsal.

In December the app moved to `@udibo/oauth2` 0.114.2. Its local tests passed
again on 2026-12-08; the run against Udibo below has not been repeated.

- **Versions:** the app used `@udibo/oauth2` 0.46.0, the development server used 0.45.1, with Node.js 26.12.1 and PostgreSQL 18.1.
- **Tenant:** a new tenant with this app registered as a confidential client
  with the authorization code grant, JWT access tokens for the audience
  `http://127.0.0.1:3000` and the callback `http://127.0.0.1:3000/callback`,
  plus the two machine clients the behaviour tests use.
- **Export:** `npm run export:users` wrote the two seed users, `alice` and
  `bob`, at bcrypt cost 12, to a file with mode `0600`.
- **Import:** `Imported 2 (0 identity link(s)), skipped 0 duplicate(s), 0
  error(s).` Both users held their bcrypt hash and no Udibo password.
- **Sign-in:** `alice` signed in through this app's `/login` at the tenant's
  sign-in page with `alice-password`, with no reset and no other prompt.
  `/home` showed "Signed in as alice", and `/secret` accepted an access token
  issued for this app's audience. After that first sign-in her bcrypt hash
  was gone and a Udibo password hash was stored in its place. Her second
  sign-in worked, and a wrong password was refused.
- **Import again:** `Imported 0 (0 identity link(s)), skipped 2
  duplicate(s), 0 error(s).` `alice` kept her upgraded password.
- **Retire:** `npm run db:retire-users -- --confirm` dropped the users table.
  Afterwards `alice` signed in again, and `bob` signed in for the first time,
  his hash upgraded the same way.
- **Refused usernames:** a separate synthetic file showed records without an
  email refused for the usernames `carol@example.test`, `5555550123`,
  `+1 555 555 0123`, `(555) 555-0123` and a 51-character name, and a second
  record for a username already taken skipped as a duplicate.
- **Behaviour tests:** `npm run test:behavior` against this tenant: 20
  passed, and the access-token expiry test was skipped, because the tenant's
  access tokens live an hour. Udibo's sign-in page refuses a form post with no
  `Origin` header (`403 Cross-site request rejected`), as a browser always
  sends one, so the tests' form filler sends `Origin` and `Referer` like a
  browser does.

### Move the clients

Register each step-1 client at Udibo and configure its new ID. Provision a new secret for each confidential client. Public clients use PKCE without a secret. The following is a deployment procedure to rehearse.

1. **Register each client at Udibo.** Give each the grants it uses at step 1:
   the authorization code grant for one that signs users in, with its
   redirect URIs registered exactly, and client credentials for a machine
   client. Choose JWT access tokens with your API's audience, as in
   [Point it at a Udibo tenant](#point-it-at-a-udibo-tenant).
2. **Have your APIs accept tokens from both servers** for the transition (see
   below).
3. **Move the clients one at a time.** Deploy the new issuer, client ID and,
   for a confidential client, its new secret. Check the client before moving
   the next. Its users sign in again at Udibo.
   An installed client, such as a mobile or desktop app, has moved only when
   its users have updated: older copies keep using the step-1 server.
4. **Turn the step-1 server off** once the last client has moved and the
   refresh tokens it issued have expired (14 days at step 1's default), or
   once you have revoked them and accept that anyone still on an old copy
   signs in again. Keep accepting its access tokens until the last one
   expires (one hour at step 1's default), then go back to the
   `JwksTokenReader` alone and drop the step-1 OAuth tables:

   ```sql
   DROP TABLE oauth_tokens, oauth_authorization_codes, oauth_clients;
   ```

This repository's app is a client too, and it moved at step 2; that is why
its `index.js` accepts only the provider's tokens. Between steps 1 and 3, a
real deployment runs two servers: the step-1 authorization server, deployed
as it was at the `step-1-udibo-package` tag for the clients that have not
moved yet, and the step-2 app. While both run, the step-1 server still signs
users in from the users table, with their plain-text passwords, so keep that
window short.

#### Accept tokens from both servers

The tagged app accepts tokens from one issuer. To stage a transition, retain the configured `JwksTokenReader` for Udibo JWTs and the step-1 `PostgresTokenStore` for opaque tokens. Give the old reader an explicit list of the clients allowed to call this API because its tokens carry no audience.

If the first reader rejects a token or cannot load its issuer’s keys, still try the second reader. Grant access only when a reader validates the token for this API. Record operational failures without logging tokens. Rehearse both issuers and a key-service outage before moving a client. The example CI does not exercise this two-server deployment. [Package switch-over guide](https://github.com/udibo/oauth2/blob/0.114.2/typescript/docs/guides/migrate-from-another-provider.md)
- **The second reader needs the step-1 database,** the same one the step-1
  server writes. Step 1's introspection endpoint is no substitute: it answers
  a client only about the client's own tokens, so an API cannot ask it about
  tokens issued to other clients without changing that policy.
- **The same person has two IDs.** Use the verified mapping between the old `users.id` and the destination `sub` when reading existing app data.
- **Scopes differ.** Step 1 gives a user's token that asks for no scope the
  `account` scope; Udibo grants the scopes you configure. An API that checks scopes
  must accept each server's for the transition.

### Retire the local passwords

After verifying the import, stop issuing tokens at step 1 and move every client that still depends on the users table. Then retire it:

```sh
npm run db:retire-users -- --confirm
```

It drops the `users` table and the index that held its passwords. `ANALYZE`,
which PostgreSQL's autovacuum also runs, copies a sample of each column into
`pg_statistic`: about a hundred passwords, in plain text. Dropping the table
leaves those copies on disk as dead rows, so the command then rewrites
`pg_statistic` with `VACUUM FULL`, and runs `CHECKPOINT` so PostgreSQL
removes the old files. `VACUUM FULL` of `pg_statistic` needs a superuser, or
on PostgreSQL 17 and later the `MAINTAIN` privilege or the `pg_maintain`
role; `CHECKPOINT` needs a superuser or the `pg_checkpoint` role. When the
role may not run either one, the command says so; run
`VACUUM FULL pg_statistic;` and `CHECKPOINT;` yourself as one. Without
`--confirm` it drops nothing, and when there is no users table it says so and
fails.

Why this order:

- **Not before the import is verified.** The table is the only source of
  the export. If the import has to be redone, you export again.
- **Wait for machine clients too.** The step-1 client-credentials grant looks up the client’s user through the users table, even when the client has no associated user. Move those clients before retirement. The step-1 reader can still validate outstanding access tokens from the OAuth tokens table.
- **Then promptly.** Every day the table stays, it holds every password in
  plain text.

With the required database privileges the command drops the table, rewrites the statistics relation and checkpoints. Check the command’s warnings and complete any outstanding database maintenance. Plain text can still survive elsewhere.

- **Backups, base backups, WAL archives and dumps** taken before the
  command ran hold every password in plain text. Destroy them as they leave
  your retention window, and do not restore one into a running system.
- **WAL segments** written before the checkpoint keep the plain text until
  PostgreSQL recycles and overwrites them.
- **The storage under the old files.** The files the drop and
  `VACUUM FULL` replaced are deleted, but the disk blocks under them are not
  wiped.

### What the tests cover

Step 3 keeps the app protocol and adjusts the test form submission for the development server. The list below describes current `main`. After the tag, tests added coverage for more file guards and the exporter gained `SIGHUP` cleanup.

- Every seeded user is exported, and each hash verifies against that user's
  password and not against a different one.
- No plain-text password reaches the file, the terminal or the error
  output.
- The file is created with mode `0600`. An existing file, an existing
  `.partial` file or a link there, and a file that appears while the export
  runs are all left as they were, and an existing file is refused before the
  users table is read.
- A failed export, and one interrupted with `SIGINT`, `SIGTERM` or `SIGHUP`,
  stops promptly and leaves no file behind, and a bcrypt cost outside 10 to
  12 is refused.
- The export needs an output path, and writes nothing to stdout without one.
- Retiring drops the users table only with `--confirm`, and a second run
  fails because there is nothing left to drop.
- After `ANALYZE` has copied passwords into `pg_statistic`, retiring leaves
  none of them in its files. This test reads the relation files, so it is
  skipped for a role that is neither a superuser nor a member of
  `pg_read_server_files`.

## Step 4 (optional): keep the passwords, checked against this server at sign-in

Step 3 carries every password across as a bcrypt hash, and for this app that
is the better path: no network call at sign-in, and nothing to keep running.
Step 4 shows the other path, for a previous system whose hashes Udibo cannot
read, or that exports none. Each user is imported with a `remotePassword`
that names their users row instead of a hash, and the Udibo tenant registers
a **migration source**: an HTTPS endpoint this repository runs in front of the
users table. Such an account is **pending**: it has no password Udibo can
check by itself. The first time its owner signs in at Udibo, Udibo sends the
password they typed to the endpoint once. When the endpoint confirms it,
Udibo stores the password in its own format and signs the person in, and
that person's later sign-ins never reach the endpoint. The app does not
change.

Udibo's
[password migration guide](https://www.udibo.com/docs/identity/password-migration)
is the reference for all of it, and its reference endpoint is the core of
`password-check.js`. Step 4 takes the place of step 3's import: decide before
you import, because a later import skips an account that already exists.

### What it costs

- **Udibo sends each pending user's plaintext password to your endpoint**,
  once for each sign-in attempt that reaches a check. The endpoint must treat
  it as a password: `password-check.js` never logs a request body.
- **The users table and the endpoint stay up until the end date you set.**
  Retiring the users table waits until then
  ([After the end date](#after-the-end-date)).
- **Failed password sign-ins on the Udibo tenant get slower**, for every
  account, while the source is on.
- **Pending users share one pause.** After five checks in a row that get no
  usable answer, Udibo sends none for 60 seconds, for every pending user on
  the tenant, then tries one.

### Export the users with `remotePassword`

```sh
npm run export:users -- --remote-password /secure/path/users.ndjson
```

Each record names the user's row instead of carrying a hash:

```json
{"username":"alice","remotePassword":{"subject":"2f0e5a8c-6a8e-4c5e-9a4e-5a6f1c2b3d01","login":"alice"}}
```

| Field | What it holds |
| --- | --- |
| `username` | The `username` column, as at step 3. |
| `remotePassword.subject` | The users row's `id`. The endpoint checks the password of the row with this id, and Udibo accepts its answer only for this subject. |
| `remotePassword.login` | The `username` column again. Udibo sends it with each check as a hint; the endpoint does not use it, since a username can move between rows. |

The file holds no password and no hash, but it maps every account to its
row: keep the step-3 handling ([The file is a credential](#the-file-is-a-credential)),
which the command applies the same way. `--cost` does not apply, and the
command refuses it beside `--remote-password`. [Before you export](#before-you-export)
applies unchanged.

### Run the password check

```sh
npm run password-check
```

| Environment variable | What it holds |
| --- | --- |
| `DATABASE_URL` | The step-1 database, which still holds the users table. A role that can only `SELECT` from `users` is enough. |
| `PASSWORD_MIGRATION_SECRET` | The `pmsec_` signing secret Udibo shows once when you connect the source (below). |
| `PASSWORD_CHECK_TLS_CERT`, `PASSWORD_CHECK_TLS_KEY` | PEM files for HTTPS. Without them it serves plain HTTP, for a proxy in front of it that terminates TLS. |
| `PASSWORD_CHECK_HOST`, `PASSWORD_CHECK_PORT` | Where it listens: `127.0.0.1` and `3001` by default. |

It answers `POST /password-check` and nothing else:

- **It verifies Udibo's signature first**, and answers `401` without reading
  the password when the signature, the timestamp (more than five minutes
  from its clock) or the request id does not hold. A request signed with the
  old and the new secret while a rotation overlaps is accepted.
- **It answers the test call** with the request's id.
- **It answers `no_match` to a check that names no subject.** Udibo sends
  those only when the tenant also checks people it did not import (the
  guide's _Check people you didn't import_), which needs an endpoint that
  can create a profile. Leave that off with this endpoint: every such
  sign-in is refused.
- **It checks the row named by `subject`**, comparing the password in
  constant time, and answers `match` with that subject, or `no_match`. An
  unknown subject is `no_match`.
- **It limits failures per subject**: after 10 failed checks in 15 minutes it
  answers `no_match` for that subject, even for the right password, until
  the 15 minutes pass. Only failures for a subject that names a user count,
  so the counts stay as few as your users. At Udibo's default lockout of 10 attempts, the checks
  Udibo sends stay within it; the limit is for someone who obtained the
  signing secret and sends requests straight to the endpoint. It counts in the process's memory,
  so with more than one instance behind a load balancer each counts on its
  own.

Udibo calls the endpoint over HTTPS at a public address, and refuses an
answer with a compressed body: turn off gzip and Brotli for this route at any
proxy in front of it, and keep request bodies out of the proxy's logs.

### Register the source in Udibo

In the Udibo tenant's dashboard, open **Sign-in** → **Migration**, which
needs the **Manage password migration** permission (the Owner access level
holds it by default):

1. **Check against your own endpoint.** Enter the endpoint's URL, such as
   `https://legacy.example.com/password-check`.
2. **Pick the end date**, at most a year away. Checks stop at 00:00 UTC on
   that day.
3. **Leave "Start checking passwords now" off** and connect, confirming with
   your own Udibo password or an authenticator code.
4. **Save the signing secret** the page shows once, as
   `PASSWORD_MIGRATION_SECRET`, and start the endpoint.
5. **Send a test call** under **Test call**. It carries no password; a
   `401` (shown as "a status other than 200") means the endpoint holds the
   wrong secret or its clock is off.
6. **Turn it on** under **Status**, confirming again.

Udibo sends checks only while the tenant's **Security** → **Attack
protection** → **Mode** is **Enforce**, the default.

### Import one user first, then the rest

Udibo runs the import on a hosted tenant: you send the file and ask
([Udibo runs the import for you](https://www.udibo.com/docs/identity/user-import#udibo-runs-the-import-for-you)).
A wrong `subject` looks like a wrong password every time, and a mapping
cannot be corrected after the import, so send a file with one test user's
line first:

```sh
(umask 077 && grep -F '"username":"alice"' /secure/path/users.ndjson > /secure/path/users-test.ndjson)
```

Sign in to the app as that user with their step-1 password. The tenant's
[audit log](https://www.udibo.com/docs/identity/audit-log) records
`auth.password.upgraded` with `verifierId` `remote:endpoint` when it works.
When it is refused although the password is right, the latest
`auth.sign_in.failed` event's `reason` says why: `migration_unavailable`
when the endpoint was reached and gave no usable answer, `wrong_password`
when it answered `no_match`, `not_checked` when Udibo paused checks, and
`no_password` when the source is off, past its end date, or protection is
not on Enforce. Then send the full file; it skips the test user.

**Status** on the Migration page then shows **Pending users** and
**Migrated users**.

### What the user sees

- **The same sign-in page as at step 2**, with their username and step-1
  password. The first sign-in waits for the endpoint's answer, which Udibo
  gives up on after 2 seconds; later ones do not involve it.
- **Every refusal is the normal sign-in error**: a wrong password, the
  endpoint down, the source off. The person cannot tell them apart.
- **The users table has no email addresses**, so a pending user cannot use
  "Forgot password?" or an emailed code, as at step 3. An administrator adds
  an address or sets a temporary password from the user's page.

### After the end date

Udibo sends no more checks, whatever the switch says. A user who never
signed in is left with no password at Udibo, and an administrator sets one
for them, since the import carried no email. Tell them before the date.

Then delete the source under **Danger zone**, stop the endpoint, and retire
the users table with `npm run db:retire-users -- --confirm`, as
[Retire the local passwords](#retire-the-local-passwords) describes. Until
then the table holds every password in plain text, as at step 3, so set an
end date no later than you need.

### What was tested

- **The endpoint and the export:** `npm test` covers the signature,
  timestamp and id checks, the test call, `match` and `no_match`, a subject
  sent with another user's login and password, the failure limit, and the
  `remotePassword` records, with nothing logged.
- **Against Udibo:** on 2026-12-02 we ran it against a local Udibo built
  from the [udibo/udibo](https://github.com/udibo/udibo) commit `bb080b0`,
  with Node.js 26.14.0 and PostgreSQL 18.6. A migration source pointed at
  `npm run password-check`, served over HTTPS with a test certificate,
  through Udibo's own outbound client and signer. The import of
  `npm run export:users -- --remote-password` reported 2 imported, 0
  skipped, 0 errors, and both users were pending. `alice` signing in with
  `bob-password` was refused and stayed pending; `alice` with
  `alice-password` signed in, and the audit log recorded
  `auth.password.upgraded` with `verifierId` `remote:endpoint`. Her pending
  state was replaced by a Udibo password hash, and with the endpoint stopped
  she signed in again.
- **Not run here:** a hosted tenant, the dashboard's forms, and the import
  Udibo runs for you. The live-tenant workflow signs in as a user created in
  Udibo, so it never reaches a check.

## Test

```sh
npm test
```

The behaviour tests start the local identity provider themselves. The export,
password-check and retire tests need `DATABASE_URL` to name a database that
`npm run db:setup` has built; it drops and recreates the example's tables
there, so use a database of its own. The retire tests work in scratch schemas
and leave its users table in place.

### Test against a Udibo tenant

With `AUTH_ISSUER` set, `npm run test:behavior` runs the behaviour tests against that provider instead. The
tenant needs:

- the app's registration, as in [Point it at a Udibo tenant](#point-it-at-a-udibo-tenant),
  with one difference: it is a **Development** application, whose callback
  URL is an `http` loopback URL, such as `http://127.0.0.1:3000/callback`. A
  Production application accepts only `https` callbacks for a web app. The tests serve the app over plain HTTP on
  `127.0.0.1`, and the app marks its session cookie `Secure` whenever the
  callback is `https`, so with an `https` callback no session survives and the
  sign-in tests fail;
- a machine client with the client-credentials grant and JWT access tokens
  for the app's audience;
- a second machine client whose JWT access tokens are for another audience;
- a synthetic user who signs in with a username and password and has no
  second factor. With a second factor the provider stops at its second-factor
  page, and every test that signs in fails there. Use a tenant that holds
  synthetic users only.

| Environment variable | Repository secret for the live-tenant workflow |
| --- | --- |
| `AUTH_ISSUER` | `UDIBO_ISSUER` |
| `AUTH_CLIENT_ID` | `UDIBO_CLIENT_ID` |
| `AUTH_CLIENT_SECRET` | `UDIBO_CLIENT_SECRET` |
| `AUTH_REDIRECT_URI` | `UDIBO_REDIRECT_URI` |
| `AUTH_AUDIENCE` | `UDIBO_AUDIENCE` |
| `TEST_USERNAME` | `UDIBO_TEST_USERNAME` |
| `TEST_PASSWORD` | `UDIBO_TEST_PASSWORD` |
| `TEST_MACHINE_CLIENT_ID` | `UDIBO_MACHINE_CLIENT_ID` |
| `TEST_MACHINE_CLIENT_SECRET` | `UDIBO_MACHINE_CLIENT_SECRET` |
| `TEST_OTHER_AUDIENCE_CLIENT_ID` | `UDIBO_OTHER_AUDIENCE_CLIENT_ID` |
| `TEST_OTHER_AUDIENCE_CLIENT_SECRET` | `UDIBO_OTHER_AUDIENCE_CLIENT_SECRET` |

The tests never follow the callback URL itself, so `AUTH_REDIRECT_URI` only
has to be registered; nothing needs to listen there. The
[live-tenant workflow](.github/workflows/live-tenant.yml) runs on demand and
every Monday. Until every secret above is set, it reports which are missing
and passes without running the tests.

## Tested with

The [December 21, 2026 hosted run](https://github.com/udibo/migrate-from-oauth2-server/actions/runs/50830564015) on 0.114.2 passed 20 tests and skipped one.

On 2026-12-26 the local suite and Chromium sign-in, protected home page and sign-out ran on `main` with 0.133.0, Node 26 and PostgreSQL 18. The table records earlier runs.

| Step | Node.js | PostgreSQL | `@udibo/oauth2` | Recorded step run |
| --- | --- | --- | --- | --- |
| `step-0-upstream` | 22 and 24 (CI), 26 (local) | 17 (CI), 18 (local) | — | 2026-11-03 |
| `step-1-udibo-package` | 26 (local) | 16 (local) | 0.114.2 | 2026-12-08 |
| `step-2-udibo-idp` | 26 (local) | — | 0.114.2 | 2026-12-08 |
| `step-3-user-import` | 26 (local) | 16 (local) | 0.114.2 | 2026-12-08 |
| `step-4-password-migration` | 26 (local) | 16 (local) | 0.114.2 | 2026-12-08 |

With `@udibo/oauth2` 0.46.0, [main CI](https://github.com/udibo/migrate-from-oauth2-server/actions/runs/46569142497) at `f20feff` exported both seed users and retired the disposable PostgreSQL users table on Node 22 and 24. The [November 30 hosted-tenant run](https://github.com/udibo/migrate-from-oauth2-server/actions/runs/46491613679) exercised the configured development tenant (20 passed, 1 skipped). The November 5 import and password upgrade above were verified by hand on a local development server.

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

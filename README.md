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
| `step-1-udibo-package` | `@udibo/oauth2` as its own authorization and resource server _(not yet published)_ |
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
  `revokeToken` for refresh tokens, and storage for authorization codes.
- **Server:** construct `ExpressOAuthServer` with `new`, send the rendered
  pages, add the login and consent views, keep the signed-in user in a session,
  call the authorize middleware, carry the authorize parameters through login,
  and redirect only to paths on this site after login.
- **Seed and tests:** synthetic data and behaviour tests for every flow, which
  every later step keeps passing.

What step 0 deliberately keeps from the upstream example, because the
migration changes it:

- **Passwords are stored and compared as plain text.**
- **The password grant is enabled.** OAuth 2.1 removes it.
- **The dependencies carry known advisories.** `npm audit` reports seven at
  step 0, including a critical one in `lodash` and two in `oauth2-server`
  itself (open redirect and code injection, affecting versions through 3.1.1).

Do not deploy step 0.

## Run it

Requirements: Node.js 22 or later and PostgreSQL 13 or later.

```sh
npm ci
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/migrate_example
npm run db:setup   # drops and recreates the example's tables, then seeds them
npm start          # http://localhost:3000
```

Request a token with the seeded client and user:

```sh
curl -u example-client:example-secret \
  -d 'grant_type=password&username=alice&password=alice-password' \
  http://localhost:3000/oauth/token
```

Then call `GET /secret` with `Authorization: Bearer <access_token>`. To try the
authorization-code flow, open
`http://localhost:3000/oauth/authorize?response_type=code&client_id=example-client&redirect_uri=http://localhost:3001/callback&state=xyz`,
sign in as `alice` / `alice-password`, and allow access; the browser lands on
the (unserved) callback URL with a `code` to exchange at `/oauth/token`.

Set `SESSION_SECRET` to anything other than its development default outside a
local run.

## Test

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5432/migrate_example npm test
```

The tests drop and recreate the example's tables in that database first.

## Tested with

| Step | Node.js | PostgreSQL | `@udibo/oauth2` | Last run |
| --- | --- | --- | --- | --- |
| `step-0-upstream` | 22 and 24 (CI), 26 (local) | 17 (CI), 18 (local) | — | 2026-11-03 |

## The upstream example's README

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

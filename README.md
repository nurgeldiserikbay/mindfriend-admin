# mindfriend-admin

Administration for MindFriend content (stage S5 in `mindfriend-docs/12-delivery-plan.md`).
Separate origin, identity and database from the user API (ADR-04, ADR-05).
Nothing here is deployed; there is no production provider, region or domain yet.

- `api/` NestJS 11 admin API under `/admin/v1` (admin OpenAPI 0.3 draft), PostgreSQL 16.
- `web/` React admin web client (S5-01c), see `web/README.md`.

## api

```sh
cd api
npm ci
export PG_ADMIN_URL=postgres://postgres@localhost:5432/postgres   # disposable test databases
npm test
```

Running it needs `DATABASE_URL_ADMIN` (login `mfa_api`, see `db/roles.sql`),
`ADMIN_DIGEST_KEY` (32 random bytes, base64), `ADMIN_RP_ID` and `ADMIN_ORIGIN`
(the only accepted browser origin, https in production). Migrations run with
the separate `mfa_migrator` login: `DATABASE_URL_MIGRATOR=... npm run migrate`.

The first two security administrators come from the offline bootstrap
ceremony: `npm run bootstrap -- <email>` prints a single-use enrollment
credential to hand over out of band. It stops working for good once two
security admins have registered security keys. See `api/docs/s5-01a-auth.md`.

## Content signing keys (INF07)

Production signs catalog releases offline: `CONTENT_SIGNING_MODE=detached`
with public keys in `CONTENT_KEYS`; the private key never reaches the
service. Ceremony, signing, rotation and revocation:
`api/docs/inf07-content-keys.md`. Offline tool: `npm run content-key`.

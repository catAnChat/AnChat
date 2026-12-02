# anChat

A Sinhala/English anonymous question wall with private profile inboxes, a public community feed, notifications, and light/dark themes. Asking questions never requires an account.

## Stack

- React + Vite frontend
- Node.js/Express API
- PostgreSQL 16
- PostgreSQL `LISTEN`/`NOTIFY` streamed to the browser with Server-Sent Events

Accounts use email or username with a password; email verification is not required.

## Local development

1. Install Node.js 20+.
2. Copy `.env.example` to `.env`.
3. Set `DATABASE_URL` to a PostgreSQL 16 database connection string and replace `JWT_SECRET` with a random value of at least 32 characters.
4. Run [`migrations/001_initial_schema.sql`](./migrations/001_initial_schema.sql) in the database.
5. Run `npm install`, then `npm run dev`.

The development command starts Vite and the API server together. The frontend proxies `/api` requests to the local Node server.

## EThioDeploy deployment

1. Create a fresh PostgreSQL 16 database. The selected migration starts with a fresh database; it does not import existing accounts or data.
2. Set the EThioDeploy migration directory to the repository's root `migrations/` folder; it contains [`001_initial_schema.sql`](./migrations/001_initial_schema.sql). If the platform does not apply migrations automatically, run that SQL file in the database SQL console.
3. Deploy the repository as a Node.js application. Build with `npm ci && npm run build`; start with `npm start`.
4. In the EThioDeploy server environment, set:
   - `DATABASE_URL`: the PostgreSQL connection string, kept server-side only.
   - `JWT_SECRET`: a private random secret of at least 32 characters.
   - `NODE_ENV=production`.
   - `TRUST_PROXY_HOPS`: the number of trusted reverse proxies in front of the Node server (default `1`).
   - `APP_URL`: the deployed application URL, needed for email links.
5. To enable notification emails, also set `RESEND_API_KEY` and `EMAIL_FROM`. These are optional; in-app notifications work without them.

The Node server serves both the built frontend and API on the same origin. Session tokens are stored in HTTP-only, same-site cookies. Never expose `DATABASE_URL`, `JWT_SECRET`, or email provider secrets as `VITE_*` variables or in browser code.

The schema creates the application tables and PostgreSQL triggers. Profile and notification live updates use database notifications and do not require `pg_cron`. To enforce the two-month question retention policy, schedule `select public.purge_expired_question_content();` daily using EThioDeploy's supported scheduler, if available.

## Build

```sh
npm run build
```

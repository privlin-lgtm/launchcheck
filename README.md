# LaunchCheck

Pre-launch safety checker for AI-built web apps. Developers Institute bootcamp final project.

LaunchCheck scans your own app before launch for three common mistakes:

1. Secrets committed to the GitHub repo
2. Missing security headers on the live site
3. Supabase tables readable with the public anon key

Status: in development. Build plan: [docs/PLAN.md](docs/PLAN.md).

## Stack

- **client/**: React + TypeScript (Vite), Redux Toolkit for auth and scan state
- **server/**: Node.js + Express API
- **Database**: PostgreSQL, schema in plain SQL migrations

## Project layout

```
client/                    React app (Vite)
  src/main.tsx             Entry point: mounts React and the Redux store
  src/App.tsx              Home page; shows API and database status
  src/store/index.ts       The Redux store and typed hooks
  src/store/authSlice.ts   Who is logged in (the JWT itself stays in an httpOnly cookie)
  vite.config.ts           Dev proxy: /api goes to the Express server
server/                    Express API
  src/index.js             Entry point: starts the HTTP server
  src/app.js               Middleware, routes and error handling
  src/db/pool.js           Shared Postgres connection pool
  src/db/migrate.js        Applies new .sql migrations in order
  src/db/migrations/       Schema changes, one numbered file each
  test/                    API tests (node:test)
docs/PLAN.md               Build plan and Trello card schedule
```

The browser only ever talks to one origin: Vite's proxy in development, a Vercel rewrite in production. That keeps the httpOnly auth cookie first-party and removes the need for CORS.

## Database schema

`users` → `apps` → `scans` → `findings`. Each row belongs to the one above it, and every API query reaches its rows through `apps.user_id`, so a user only sees their own data. Deleting a user deletes everything below it.

## Local setup

Needs Node.js 22 or newer and a PostgreSQL database.

```powershell
# 1. Create the database (local Postgres example)
createdb -U postgres launchcheck

# 2. Server: copy the env template to server/.env, edit DATABASE_URL, then:
cd server
npm install
npm run migrate
npm run dev        # API on http://localhost:4000

# 3. Client, in a second terminal:
cd client
npm install
npm run dev        # app on http://localhost:5173
```

Tests: `cd server; npm test` (needs the database).

## Deployment

- **Database:** Neon, project `launchcheck`, AWS Europe Central 1 (Frankfurt).
- **API:** Render web service defined in [render.yaml](render.yaml). Migrations run on every start; `DATABASE_URL` is set in the Render dashboard only.
- **API URL:** https://launchcheck-api-rtk0.onrender.com (free plan: sleeps after about 15 minutes idle, first request then takes up to a minute).
- **Client:** Vercel, root directory `client/`. The rewrite in [client/vercel.json](client/vercel.json) sends `/api/*` to the Render API, so the browser sees a single origin. JSON allows no comments, so the explanation lives here.

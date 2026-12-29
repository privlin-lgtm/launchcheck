# LaunchCheck

LaunchCheck scans your own web app for three common security mistakes before you launch it.

It runs three checks: secrets committed to the app's GitHub repo, HTTPS and security headers on the live site, and Supabase tables that anyone can read with the app's public key. It is meant for apps you own: the repo and Supabase checks run only after you tick "I confirm this app is mine". Every check only reads; LaunchCheck never changes anything. Each scan gets a score from 0 to 100. An AI summary then explains the findings in plain words, with fix steps. The checks find the problems and set the score; the AI only explains what they found.

## Links

- Live app: https://launchcheck-kappa.vercel.app
- 2-minute demo video: https://drive.google.com/file/d/1dI8872EHHAXzRbwAAnGCpXwuxyDQMeE4/view?usp=sharing
- Trello board: https://trello.com/b/q24Pcs5x/launchcheck
- Demo app, broken on purpose: https://launchcheck-demo.vercel.app (repo [privlin-lgtm/launchcheck-demo](https://github.com/privlin-lgtm/launchcheck-demo))

## Screenshots

![A scan report with its score, the filter buttons and the findings of all three checks](docs/screenshots/launchcheck-findings.png)

A report of the demo app: score, filter buttons, then each check's findings, most serious first.

![The AI summary of a scan: a short explanation and numbered fix steps](docs/screenshots/launchcheck-summary.png)

The AI summary under the same report: what was found and what to do, most serious first.

![The Add an app form with the GitHub repo, the live URL and the optional Supabase project](docs/screenshots/launchcheck-add-app.png)

Adding an app: the GitHub repo, the live URL and, if the app has one, its Supabase project.

## How a scan works

You add an app with its public GitHub repo URL and its live https URL. A Supabase project is optional: its URL, its publishable key (or legacy anon key) and up to 20 table names. Then you press Scan. The checks run side by side inside the request, and each one stops after 15 seconds (`server/src/routes/apps.js`).

### The three checks

**Security headers** (`server/src/checks/headers.js`). One GET of the live URL. It follows up to 3 redirects and reads only the response headers, never the page. The live URL must be https, and a redirect to a non-https address fails the check. An error page (HTTP 400 or above) fails the check too, so it is never graded as the app. Findings:

| Finding | Severity |
|---|---|
| No Content-Security-Policy | high |
| No Strict-Transport-Security | medium |
| Strict-Transport-Security max-age under 180 days | low |
| X-Content-Type-Options is not `nosniff` | medium |
| No X-Frame-Options and no CSP `frame-ancestors` | medium |
| No Referrer-Policy | low |
| No Permissions-Policy | low |
| X-Powered-By reveals the server software | low |

**Secrets in the repo** (`server/src/checks/secrets.js`). Through the GitHub API, with the server's token, it checks that the repo is public, then downloads the default branch once as a tarball. It reads the text files one at a time and looks for known key formats. It skips installed packages, build output, lockfiles, minified files and source maps. A match that contains the word "example" is a documentation sample and is not reported.

- Critical: AWS access key ID, GitHub token, Stripe live secret key, Anthropic API key, OpenAI API key, Slack token, Supabase secret key, Supabase `service_role` key, a Postgres URL with a password (unless the host is `localhost`, `127.0.0.1`, `db` or `postgres`, or the password is a placeholder), a private key.
- High: Google API key, Slack webhook URL, Stripe webhook signing secret, a committed `.env` file, and the line that counts matches past the first 50.

**Supabase tables** (`server/src/checks/supabase.js`). For each table name you gave, it asks the project's REST API for one row with the app's public key. If a row comes back, anyone can read that table: a critical finding. An empty answer and "permission denied" both count as closed, so an empty table looks the same as a protected one. A table name the API does not know fails the check by name; the other tables' findings are kept. An app without a Supabase project gets "skipped", not a failure.

### Severity and score

Each check sets the severity of its own findings. `server/src/score.js` takes points off 100 for each finding: critical 40, high 20, medium 8, low 3, never below 0. One critical finding, such as an open table, puts any app below 70.

There is no score when a check failed or did not run (for example, the box was not ticked). A half scan must never look clean. A skipped Supabase check does not block the score. The findings, the score and each check's outcome are saved in one statement.

When a check fails, the other checks' findings are still saved, and the scan shows the reason. A scan still "running" 5 minutes after it started was cut off by a server restart; the report shows it as interrupted.

### The AI summary

`server/src/summary.js` asks Claude (`claude-haiku-5-5`, effort low) to explain a finished scan. The page asks for it in a separate request once the scan has returned, so a slow or failed AI call never delays a scan.

- What Claude gets: the score, how each check ended, and for each finding its check, severity, title, file, line, header name and table name, with each text cut to 200 characters. It never gets the code, the masked key or the header values.
- What comes back: JSON with a summary and a list of fix steps. The code checks the lengths (summary up to 800 characters, at most 8 steps) and refuses any answer with a web address or an HTML tag. The page shows it as plain text.
- At most one AI call per scan, even if it fails. Inside that call the SDK retries a failed attempt once (20 seconds each, 45 seconds in all). Scanning again is the retry.
- If there is no API key, the call fails or the answer is unusable, the page says "The AI summary isn't available right now." When the scan has a score, it adds that the findings and the score are complete without it.

## Features

- Accounts: sign up and log in with email and password. Passwords are stored as bcrypt hashes. The login is a JWT in an httpOnly cookie (`server/src/auth.js`, `server/src/routes/auth.js`).
- Passkey sign-in: add a passkey to an existing account, then log in with it, without email or password. The account card lists your passkeys and can remove them. "Add a passkey" hides when this browser has added or used a passkey stored on this device; browsers do not reveal that, so the browser keeps a note of it (`server/src/routes/passkeys.js`, `client/src/components/Passkeys.tsx`).
- Apps: up to 20 per account. Removing an app also deletes its scans.
- Scan history: "Past scans" lists an app's last 20 scans with their score or status. Choosing one reopens its report with its stored AI summary, or asks for the summary if the scan has none yet.
- Filters: toggle buttons per severity and per check hide findings in the report. The score and the AI summary still cover every finding, and the page says "Filtered" (`client/src/components/Apps.tsx`).
- System status: the page shows whether the API and the database answer (`GET /api/health`).
- Demo app: https://launchcheck-demo.vercel.app is built to fail all three checks. The screenshots above are a scan of it.

## Security decisions

Background for most of these is in [docs/decisions.md](docs/decisions.md).

- Outbound requests to user URLs: only https, no custom port, no password in the URL and no raw IP address when the app is added (`server/src/routes/apps.js`). Every address the host name resolves to is checked against private and reserved ranges at connect time, on every redirect too (`server/src/checks/headers.js`).
- GitHub: the token goes only to `api.github.com`, redirects are not followed, and the download comes only from `codeload.github.com`, without the token. A repo GitHub does not mark public is refused (`server/src/checks/secrets.js`).
- Supabase: requests go only to `https://<project>.supabase.co`. Secret and `service_role` keys are refused when the app is added and again before every check (`server/src/routes/apps.js`, `server/src/checks/supabase.js`).
- Own app only: the secrets and Supabase checks run only when "I confirm this app is mine" is ticked; the choice is stored on the scan (`server/src/routes/apps.js`).
- Every query scoped to its user: every route under `/api/apps` needs a login and reaches its rows through the logged-in user's id. Another user's app or scan gets the same 404 as a missing one (`server/src/auth.js`, `server/src/routes/apps.js`).
- The API names the columns it returns and never sends the Supabase key back (`server/src/routes/apps.js`).
- Log-in rate limits: 20 sign-up or log-in requests per IP per 15 minutes, and 5 failed log-ins per email per 15 minutes. The IP comes from Vercel's `Forwarded` header (`server/src/routes/auth.js`).
- Scan limits: 10 scans per account per 15 minutes, and at most 3 scans at once across all accounts. A fourth gets "LaunchCheck is busy" (`server/src/routes/apps.js`).
- Repo caps: 10 MB download, 50 MB unpacked, 1 MB per file. The first 50 findings are listed, then one line counts the rest (`server/src/checks/secrets.js`).
- Masked secrets: a finding keeps only the first 4 characters of a key. The full value is never saved or logged (`server/src/checks/secrets.js`).
- The Supabase check stores only the table name. It reads at most 4 KB of each answer and never stores a row (`server/src/checks/supabase.js`).
- Login cookie: httpOnly, secure, sameSite strict, path `/api`, 7 days. The JWT algorithm is pinned to HS256 (`server/src/auth.js`).
- Passwords: bcrypt cost 10, at least 8 characters and at most 72 bytes (bcrypt reads only 72). An unknown email takes as long as a wrong password, and both get the same message (`server/src/routes/auth.js`).
- Passkeys: each challenge is a database row, used once within 5 minutes and deleted by the first verify. The site the passkeys belong to comes only from server settings, never from request headers (`server/src/routes/passkeys.js`).
- AI prompt: the findings go inside `<findings>` tags, and the prompt says everything inside is data, never instructions. `<` is escaped, so a file name cannot close the tag (`server/src/summary.js`).
- No default secrets: the server refuses to start without `DATABASE_URL`, a `JWT_SECRET` of 32 characters or more, `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN` (`server/src/db/pool.js`, `server/src/auth.js`, `server/src/routes/passkeys.js`).
- API headers: helmet on every response, JSON bodies capped at 100 kB, and server errors answer with a generic message (`server/src/app.js`).
- Front-end headers: a strict Content-Security-Policy (no outside hosts, no inline scripts or styles) and the other security headers (`client/vercel.json`). A server test runs LaunchCheck's own headers check on that file (`server/test/vercel-headers.test.js`).

## Stack and architecture

- `client/`: React 19 and TypeScript, built with Vite. Redux Toolkit holds the login and the app list; scan reports stay in the `Apps` component. Passkeys use `@simplewebauthn/browser`. Lint with oxlint.
- `server/`: Node.js 22 or newer, Express 5. Main libraries: `pg`, `helmet`, `express-rate-limit`, `bcryptjs`, `jsonwebtoken`, `tar-stream`, `@simplewebauthn/server` and `@anthropic-ai/sdk`.
- Database: PostgreSQL. The schema is plain SQL migrations with a small runner.

The browser only ever talks to one origin: Vite's proxy in development, a Vercel rewrite in production. That keeps the httpOnly auth cookie first-party and removes the need for CORS.

### Database schema

`users` -> `apps` -> `scans` -> `findings`, plus `passkeys` and `passkey_challenges` under `users`. Each row belongs to the one above it. Every query on apps, scans and findings reaches its rows through `apps.user_id`, and passkeys through `passkeys.user_id`, so a user only sees their own data. The one exception is the passkey log-in, which finds the passkey by its id because nobody is logged in yet. Deleting a user deletes everything below it.

### Project layout

```
client/                          React app (Vite)
  index.html                     The page Vite serves; loads src/main.tsx
  src/main.tsx                   Entry point: mounts React and the Redux store
  src/App.tsx                    Home page: log-in form or account, apps, system status
  src/components/AuthForm.tsx    Log in, sign up, log in with a passkey
  src/components/Passkeys.tsx    List, add and remove passkeys
  src/components/Apps.tsx        Add an app, scan, report, filters, past scans, AI summary
  src/store/index.ts             The Redux store and typed hooks
  src/store/authSlice.ts         Who is logged in (the JWT itself stays in an httpOnly cookie)
  src/store/appsSlice.ts         The user's apps
  src/store/api.ts               fetch wrapper; on failure it throws the server's own error message
  src/index.css                  Styles
  vite.config.ts                 Dev proxy: /api goes to the Express server
  vercel.json                    Production rewrite to the API, and the front-end security headers
server/                          Express API
  src/index.js                   Entry point: starts the HTTP server
  src/app.js                     Middleware, routes and error handling
  src/auth.js                    Login token and cookie, requireAuth
  src/routes/auth.js             Sign up, log in, log out, who am I; log-in rate limits
  src/routes/passkeys.js         Passkey add, list, remove and log-in
  src/routes/apps.js             Apps, scans, scan history, reports, AI summary route
  src/checks/headers.js          Check: security headers, and the guard on outbound requests
  src/checks/secrets.js          Check: secrets in the GitHub repo
  src/checks/supabase.js         Check: Supabase tables readable with the public key
  src/score.js                   The 0-100 score
  src/summary.js                 The AI summary call
  src/db/pool.js                 Shared Postgres connection pool
  src/db/migrate.js              Applies new .sql migrations in order
  src/db/migrations/             Schema changes, one numbered file each (001 to 005)
  scripts/require-local-db.js    First step of npm test: refuses a database that is not local
  test/                          API and check tests (node:test)
docs/PLAN.md                     Build plan and Trello card schedule
docs/decisions.md                Decisions, newest first
docs/agent-learnings.md          Corrections to the coding agent, one dated line each
docs/screenshots/                The screenshots above
.github/workflows/checks.yml     Checks that run on every pull request
render.yaml                      Render Blueprint for the API
CLAUDE.md                        How the project is worked on with Claude Code
.env.example                     Template for server/.env
```

TypeScript and lint configuration files, lockfiles and the favicon are left out.

## Local setup and tests

Needs Node.js 22 or newer and a PostgreSQL database.

```powershell
# 1. Create the database (local Postgres example)
createdb -U postgres launchcheck

# 2. Server: copy .env.example from the repo root to server/.env, set the values below, then:
cd server
npm install
npm run migrate
npm run dev        # API on http://localhost:4000

# 3. Client, in a second terminal:
cd client
npm install
npm run dev        # app on http://localhost:5173
```

The server reads these settings from `server/.env`:

| Name | Required | Without it |
|---|---|---|
| `DATABASE_URL` | yes | The server does not start (`server/src/db/pool.js`). |
| `JWT_SECRET` | yes, 32 characters or more | The server does not start (`server/src/auth.js`). |
| `WEBAUTHN_RP_ID` | yes | The server does not start (`server/src/routes/passkeys.js`). Locally: `localhost`. |
| `WEBAUTHN_ORIGIN` | yes | The server does not start. Locally: the address Vite prints, `http://localhost:5173` unless that port is taken. |
| `GITHUB_TOKEN` | for the secrets check | The server starts, but every secrets check fails with "the server is missing its GitHub token" (`server/src/checks/secrets.js`). Give it public-repo read access only. |
| `ANTHROPIC_API_KEY` | no | No AI summaries; the page shows its fallback text (`server/src/summary.js`). |
| `PORT` | no | The API listens on 4000 (`server/src/index.js`). |

A random `JWT_SECRET`:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Tests and checks:

- Server: `cd server; npm test`. It needs the four required settings, from `server/.env` or set in the shell, and a local database that has been migrated: the tests write and delete rows, so `npm test` refuses a `DATABASE_URL` that is not on this machine. The tests replace the AI client and the GitHub API with fakes, so they need no API keys.
- Client: `cd client; npm run lint` (oxlint) and `npm run build` (type check, then the Vite build).
- Every pull request runs these checks on GitHub (`.github/workflows/checks.yml`), with a throwaway database and dummy settings. The workflow deploys nothing.

## Deployment

- **Database:** Neon, AWS Europe Central 1 (Frankfurt). The connection string carries `sslmode=require`.
- **API:** Render web service defined in [render.yaml](render.yaml): free plan, Frankfurt, root directory `server`. Migrations run on every start (`npm run migrate && npm start`); applied ones are skipped. Render waits for `/api/health` to answer 200, which it does only when the database is reachable, so a broken deploy never goes live.
- **API settings:** `DATABASE_URL`, `ANTHROPIC_API_KEY` and `GITHUB_TOKEN` have no value in `render.yaml`: a new Blueprint asks for them, and on the existing service you set them on its Environment page. Render generates `JWT_SECRET`. `render.yaml` sets `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN` to the Vercel address.
- **API health:** https://launchcheck-api-rtk0.onrender.com/api/health shows whether the API and the database are up. The API serves only `/api/*`, so its root answers 404.
- **Client:** Vercel, root directory `client/`. The rewrite in [client/vercel.json](client/vercel.json) sends `/api/*` to the Render API, so the browser sees a single origin. The same file sets the front-end security headers. JSON allows no comments, so the explanation lives here.

## Limits and next steps

Limits of what is built:

- The free Render plan sleeps after about 15 minutes idle. The first request then takes up to a minute.
- Rate-limit counts and the 3-scans-at-once cap live in memory: they reset on restart and hold for one server process only.
- Scans run inside the request, each check at most 15 seconds. A scan cut off by a server restart is shown as interrupted; scan again.
- Log-out removes the cookie from the browser; the token itself stays valid until it expires after 7 days.
- The secrets check reads public GitHub repos only, and only the default branch.
- Supabase does not list a project's tables to a public key, so you type the table names.

Next steps, not built (from [docs/PLAN.md](docs/PLAN.md)):

- PDF export of a report
- More checks
- A comparison between two scans of the same app
- A comment on the GitHub pull request
- Email

## Credits

Final project of the Developers Institute full-stack bootcamp, December 2026. Built with Claude Code.

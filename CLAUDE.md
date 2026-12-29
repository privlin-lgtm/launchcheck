# LaunchCheck: how we work

LaunchCheck is live. `README.md` describes what it does and how it is built.

## Limits
- Merging is Paul's call: never merge a pull request or turn on auto-merge.
- Never push to `main`, the default branch. A push to `main` deploys the site (Vercel) and the API (Render).
- Merge commits only, no force-push or rebase.
- Never read `.env` files.

## Each change
- Start in plan mode with one paragraph: what the change does, and what done looks like (a check someone can run). Paul approves it before any code.
- No spec files for small changes. The paragraph goes at the top of the PR body.
- One branch and one PR per change. Claude pushes the branch and opens the PR.
- Before proposing an approach, read `docs/decisions.md`. When a real decision is made, add one line there: tried A, dropped because B, next C.

## Database
- The API runs migrations every time it starts (`npm run migrate && npm start` in `render.yaml`), so a merged migration reaches the live database with that deploy.
- Never edit a migration that has been applied. Add a new numbered file in `server/src/db/migrations/`.
- `npm test` in `server/` writes and deletes rows in the database `DATABASE_URL` names, which can come from `server/.env`. It must be a local database. `npm test` refuses any other host, but it can't see a tunnel from localhost to a hosted database, and running `node --test` directly skips the guard. Do neither.

## Review by risk
1. Gate first, all green. `.github/workflows/checks.yml` runs the same checks on every PR; it deploys nothing.
   - client: `npm run lint` and `npm run build` (type check, then build);
   - server: `npm test` (Git Bash, folder `server`, with `DATABASE_URL`, `JWT_SECRET`, `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN` inline; the workflow has dummy values that work). On a new database, run `npm run migrate` first.
2. Line-by-line read, then an independent Opus (`deep`) review, for:
   - auth: `server/src/auth.js`, `server/src/routes/auth.js`, `server/src/routes/passkeys.js`;
   - permissions and user scoping: `server/src/routes/apps.js` and any new route;
   - database: `server/src/db/`, every SQL query, and the test guard `server/scripts/require-local-db.js`;
   - outbound requests to user URLs: `server/src/checks/` and the SSRF guard;
   - new code that handles the GitHub token, the Supabase key or the AI call.
3. Light read, no agent review: contained UI changes (components, CSS, copy) and docs.

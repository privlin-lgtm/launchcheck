# LaunchCheck: how we work

## Each Trello card (from card 3)
- Start in plan mode with one paragraph: what the card does, and what done looks like (a check someone can run). Paul approves it before any code.
- No spec files for small cards. The paragraph goes at the top of the PR body.
- One branch and one PR per card. Claude pushes and opens the PR; it merges, with a merge commit, only after Paul confirms the checks are done.

## Decisions
- Before proposing an approach, read `docs/decisions.md`.
- When a real decision is made, add one line there: tried A, dropped because B, next C.

## Review by risk
1. Gate first, all green:
   - client: `npm run lint` and `npx tsc -b`;
   - server: `npm test` (Git Bash, folder `server`, `DATABASE_URL` and `JWT_SECRET` inline).
2. Line-by-line read, then an independent Opus (`deep`) review, for:
   - auth: `server/src/auth.js`, `server/src/routes/auth.js`;
   - permissions and user scoping: `server/src/routes/apps.js` and any new route;
   - database: `server/src/db/` and every SQL query;
   - outbound requests to user URLs: `server/src/checks/` and the SSRF guard;
   - new code that handles the GitHub token, the Supabase key or the AI call.
3. Light read, no agent review: contained UI changes (components, CSS, copy) and docs.

Never read `.env` files.

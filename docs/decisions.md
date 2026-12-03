# Decisions

Real decisions only, one line each: tried A, dropped because B, next C. Newest first. Read before proposing an approach.

- 1 Dec 2026: the video is 2 minutes, per the course coordinator's submission reminder (was 2:30).
- 2026-12-01 Front-end headers: a CSP with any outside host or 'unsafe-inline' dropped, because the Vite build has no inline scripts or styles, fonts are system fonts and the API is same-origin through the Vercel rewrite. Next: every directive 'self' (img-src also data:), set in `client/vercel.json`; HSTS left to Vercel's default. A server test (`server/test/vercel-headers.test.js`) runs our own headers check on that file.
- 2026-11-30 Secrets check, repo reading: GitHub trees plus one contents call per file dropped, because each scan would cost dozens of the token's 5,000 calls an hour. A hand-written tar reader also dropped (Paul). Next: one tarball call per scan, read as a stream with `tar-stream`, with download, unpacked and per-file caps.
- 2026-11-30 Secrets check, safety limit (approved by Ziv): it reads only the user's own app. Each scan needs an "I confirm this repo is mine" tick, stored on the scan (`scans.repo_confirmed`); without it the server refuses the secrets check and says so. The headers check still runs.
- 2026-11-30 GitHub token: no anonymous fallback (60 calls an hour, shared Render IP), because a check that fails at random is worse than one that fails loudly. A missing or refused token fails the secrets check with its reason. The token has public-repo read access only, and the check also refuses any repo GitHub does not mark public (one extra API call), so no one can scan Paul's private repos even with a wrongly set token.

- 2026-11-30 Per-IP key: dropped trust proxy hop counts for good, because live data (temporary `/api/debug/ip`) showed Vercel passes a caller's own leftmost X-Forwarded-For and X-Vercel-Forwarded-For through, so no hop count finds the real IP. Next: key the limit on Vercel's Forwarded header, which Vercel always overwrites (tested with faked single, list, IPv6 and odd-case values); req.ip fallback. Debug route removed in the same PR.

- 2026-11-29 Per-IP rate limit: fix skipped for now (Paul); the per-account limit (5 failed log-ins per email per 15 min) carries log-in. Reopened by Paul on 2026-11-30, before card 3, starting with the debug route below.
- 2026-11-29 Scans: run inside the request (max 15 s), no job queue. Next: a background job when the slower checks (cards 3, 5) join.
- 2026-11-26 trust proxy: tried 2 hops, then 3; neither fixed it, live `req.ip` is still one of a few proxy addresses (r= 18, 15, 17, 16, 17). 3 stays deployed (a faked X-Forwarded-For can't reset the count). Next: temporary `GET /api/debug/ip`, set the key from real headers, remove the route.
- 2026-11-26 bcrypt: tried cost 12, dropped because 255 ms on the laptop, likely seconds on Render's 0.1 CPU. Next: cost 10 (about 0.5 s per live log-in).
- 2026-11-26 Accepted limits, don't re-flag in review: direct onrender.com requests can fake their IP (dodge the per-IP limit or fill another IP's count); 5 wrong passwords lock the account 15 min (owner too); log-out doesn't revoke the token; sign-up 409 reveals an email exists; rate-limit counts in memory; a restart mid-scan leaves it `running`.
- 2026-11-25 Migrations: Render pre-deploy command dropped because it's paid-only. Next: `npm run migrate` in the start command. Plain SQL plus a small runner, no library.
- 2026-11-25 CORS: none. One origin (Vite proxy locally, Vercel rewrite live) keeps the httpOnly cookie first-party.

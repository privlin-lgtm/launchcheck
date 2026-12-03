# LaunchCheck build plan (24 Nov 2026, updated 25 Nov for the new course calendar)

> **25 Nov update:** Demo Day moved to **Sun 20 Dec, 18:00-19:00**. Final project sessions (18:00-21:00, all flexible work time) are Sun 29 Nov, Tue 1, Thu 3, Sun 6, Tue 8, Thu 10, Sun 13, Tue 15 and Thu 17 Dec. On Thu 3, Tue 8 and Tue 15, 18:00-19:00 is the fixed slot with Ziv. The feature freeze moves to the end of **Sun 13 Dec**, and the finishing week runs Mon 14 to Thu 17, with a last run-through on Sun 20 in the afternoon.

Ziv approved the scope on 24 Nov at 15:32. He liked two things: the checks produce the findings and the AI only writes the summary, and the safety limits (the user's own app only, read-only). Keep both visible in the demo and the slides.

Scope: [final-project-scope-draft-2026-11-20.md](final-project-scope-draft-2026-11-20.md). Demo Day: **Sun 20 Dec, 18:00-19:00**. Talk outline: [demo-day-guide-2026-11-20.md](demo-day-guide-2026-11-20.md).

## The shape of it
- **Three and a half weeks, three milestones.** The app is deployed from day one, so the final deploy is never a risk.
- **Working days:** Sun to Thu, plus Monday after BNI. Fri 27 Nov is blocked (family event). Nothing on Shabbat. Exelent hours come first on any day they clash.
- **Trello:** move one card a day at least (DI checks daily progress). One feature branch and one PR into main per task.

## Milestone 1: skeleton, auth and the first two checks (Wed 25 Nov to Thu 3 Dec)
| Day | Work | Trello card |
|---|---|---|
| Wed 25 | Repo layout (client/ + server/), Express + Vite React TS + Redux Toolkit, Postgres schema (users, apps, scans, findings) | 1 |
| Thu 26 | **Deploy the empty app now**: client on Vercel, API on Render or Railway, Postgres on Neon (see the note below) | 1 |
| Sun 29 | Sign up and log in: bcrypt, JWT in an httpOnly cookie, the Redux auth slice | 2 |
| Mon 30 | Validation, rate limits, every query scoped to its user; "add an app" form | 2 |
| Tue 1 | Check 2, security headers (the easiest; it gives a real result early) | 4 |
| Wed 2 / Thu 3 | Check 1, secrets in code, through the GitHub API (watch the rate limit; use a token) | 3 |

**Done when** a logged-in user can add an app on the live site, and a scan saves real header and secret findings.

## Milestone 2: the rest of the MVP (Sun 6 to Sun 13 Dec)
| Day | Work | Card |
|---|---|---|
| Sun 6 | Check 3, Supabase public tables, with the ownership confirmation step | 5 |
| Mon 7 | Severity rules and the score; findings stored as JSON | 6 |
| Tue 8 | AI summary: send findings only, never code, to Claude Haiku 5.5; a fallback text if the call fails | 7 |
| Wed 9 | Report page: score, filters, scan history | 8 |
| Thu 10 | The deliberately broken demo app (fake key, no headers, an open Supabase table), deployed | 9 |

| Sun 13 | Buffer session: catch up on anything that slipped, then tests for the checks and the scoring | 10 |

**Done when** a live scan of the demo app shows all three checks, the score and the AI summary. **Feature freeze at the end of Sun 13 Dec.** After that, only fixes.

## Milestone 3: finish and present (Mon 14 to Sun 20 Dec)
| Day | Work | Card |
|---|---|---|
| Mon 14 (after BNI) | Code comment pass (DI requires comments), README with screenshots | 10 |
| Tue 15 | Ziv slot at 18:00 (show the finished app), then record the 2-minute video | 10 |
| Wed 16 | Finish and deploy the portfolio site | 11 |
| Thu 17 (session) | Slides from the 10-part outline; first full timed rehearsal, live scan included | 10 |
| Sun 20, afternoon | Second rehearsal, record a backup video of the demo in case the wifi fails, check the live deploy | 10 |
| **Sun 20, 18:00** | **Demo Day.** Bring the CV, the portfolio link and the slides | |

## Fast track (Paul, 24 Nov: "about 4 days")
Use this one if the pace holds. The three-week plan above stays as the fallback.

| Day | Work | Cards |
|---|---|---|
| Wed 25 | Setup, schema, deploy the empty app, auth | 1, 2 |
| Thu 26 | Headers check, secrets check | 3, 4 |
| Sun 29 | Supabase check, scoring, AI summary | 5, 6, 7 |
| Mon 30 / Tue 1 | Report page, broken demo app, tests, README. **MVP done** | 8, 9, 10 (part) |

Then, from Wed 2 Dec, one additional feature at a time, each with its own branch, PR and Trello card: re-scan comparison, then PDF export, then the extra checks, then the PR comment. One a day or every two days keeps a real daily trail on Trello and GitHub until Demo Day. Don't backdate or spread out commits by hand; let the extra features be the daily work.

Fixed points: feature freeze at the end of Sun 13 Dec, then video, portfolio, slides and rehearsals from Mon 14 to Thu 17, and a last run-through on Sun 20. If the fast track slips, fall back to the milestone dates above. Nothing is lost.

## If time runs short, cut in this order
1. Scan history (keep only the latest scan)
2. Report filters
3. Supabase check: show it on the demo app only, without polishing the form

Never cut the deploy, auth, the AI-only-summarises rule or the safety limits. Those are what Ziv approved.

## Notes
- **Database:** our notes say Neon's free plan already holds 5 projects. Check whether there's room before 26 Nov. If not, use a new branch in an existing Neon project, or a free Supabase project.
- **LaunchCheck should pass its own checks.** Run it on itself before Demo Day and show the clean report as a slide.
- **Where the code work happens:** in Claude Code on your PC, inside the launchcheck folder. The repo isn't attached to this planning project, and planning only keeps the schedule. Because it's a solo course project, make sure you can explain every part of the code on Demo Day.
- **The additional features** (PDF, more checks, re-scan diff, PR comment, email) are the talk's "Future steps" slide, not build work.

## Trello due dates (set these on the cards)
| Card | Fast track | Latest (fallback) |
|---|---|---|
| 1 Setup, schema, deploy | Wed 25 Nov | Thu 26 Nov |
| 2 Auth and security | Wed 25 Nov | Mon 30 Nov |
| 3 Secrets check | Thu 26 Nov | Thu 3 Dec |
| 4 Headers check | Thu 26 Nov | Tue 1 Dec |
| 5 Supabase check | Sun 29 Nov | Sun 6 Dec |
| 6 Score and findings | Sun 29 Nov | Mon 7 Dec |
| 7 AI summary | Sun 29 Nov | Tue 8 Dec |
| 8 Report page | Tue 1 Dec | Wed 9 Dec |
| 9 Broken demo app | Tue 1 Dec | Thu 10 Dec |
| 10 Tests, comments, README, deploy, video | Sun 13 Dec | Thu 17 Dec |
| 11 Portfolio site | Wed 16 Dec | Wed 16 Dec |

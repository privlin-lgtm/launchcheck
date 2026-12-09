-- 005_ai_summary: what the AI summary (card 7) needs on each scan.
-- The summary text goes in scans.ai_summary, which has been there since 001. Its 001 comment says
-- "or the fallback text", which is out of date: a failed call is never stored (applied migrations
-- are never edited).
-- All three columns are nullable, so the previous server version keeps working during a deploy.
alter table scans
  -- How each check ended, as the scan route returns it: {"headers": "done", "supabase": "skipped", ...}.
  -- Null on scans from before card 7.
  add column checks jsonb,
  -- The AI summary's fix steps, one per item. Saved together with ai_summary.
  add column ai_steps text[],
  -- Set by the one request that may call the AI for this scan, before it calls. It is never
  -- cleared, so a scan gets at most one call, even if that call fails.
  add column ai_summary_started_at timestamptz;

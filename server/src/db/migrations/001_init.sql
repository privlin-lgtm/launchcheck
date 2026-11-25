-- 001_init: the four core tables. Ownership chain: users -> apps -> scans -> findings.
-- Every API query reaches its rows through apps.user_id, so a user only ever sees their own data.
-- IDs are random UUIDs, so they cannot be guessed from a URL.
-- Deleting a user deletes their apps, scans and findings (on delete cascade).

-- One row per account. The password is stored only as a bcrypt hash, never in plain text.
create table users (
  id uuid primary key default gen_random_uuid(),
  -- The API lowercases emails; the check makes sure, so "A@x.com" and "a@x.com" are one account.
  email text not null unique check (email = lower(email)),
  password_hash text not null,
  created_at timestamptz not null default now()
);

-- One row per web app a user wants to scan.
create table apps (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users (id) on delete cascade,
  repo_url text not null,
  live_url text not null,
  -- Optional Supabase project. The anon key is public by design, but it is still shown only to its owner.
  supabase_url text,
  supabase_anon_key text,
  -- When the user confirmed they own this app. The Supabase check refuses to run until this is set.
  ownership_confirmed_at timestamptz,
  created_at timestamptz not null default now(),
  -- Supabase URL and anon key come as a pair: both set or both empty.
  check ((supabase_url is null) = (supabase_anon_key is null))
);

create index apps_user_id_idx on apps (user_id);

-- One row per scan run of an app. Keeping old rows is the scan history.
create table scans (
  id uuid primary key default gen_random_uuid(),
  app_id uuid not null references apps (id) on delete cascade,
  status text not null default 'running' check (status in ('running', 'done', 'failed')),
  -- 0 to 100, computed from the findings' severities. Empty until the scan is done.
  score integer check (score between 0 and 100),
  -- Written by Claude from the findings only (never from code), or the fallback text.
  ai_summary text,
  -- Why a scan failed, so a failure is never silent.
  error text,
  started_at timestamptz not null default now(),
  finished_at timestamptz
);

-- Scan history for one app, newest first.
create index scans_app_id_started_at_idx on scans (app_id, started_at desc);

-- One row per problem a check found.
create table findings (
  id uuid primary key default gen_random_uuid(),
  scan_id uuid not null references scans (id) on delete cascade,
  -- Which of the three checks produced it.
  check_type text not null check (check_type in ('secrets', 'headers', 'supabase')),
  severity text not null check (severity in ('critical', 'high', 'medium', 'low')),
  title text not null,
  -- Check-specific evidence as JSON (file path and line, header name, table name...).
  -- A detected secret is stored masked, never in full.
  details jsonb not null default '{}'
);

create index findings_scan_id_idx on findings (scan_id);

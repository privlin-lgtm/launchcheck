-- 002_scan_repo_confirmed: record, on each scan, whether the user confirmed the GitHub repo is theirs.
-- The secrets check downloads and reads the whole repo, so it only runs on a scan where the user
-- ticked "I confirm this repo is mine" (the "user's own app only" limit). The API refuses the
-- secrets check when this is false. Old scans had no secrets check, so false is right for them.
alter table scans add column repo_confirmed boolean not null default false;

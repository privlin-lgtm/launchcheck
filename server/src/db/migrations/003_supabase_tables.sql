-- 003_supabase_tables: the tables the Supabase check reads (card 5).
-- Supabase refuses to list a project's tables to a public key (401 "Secret API key required",
-- tested 2 Dec 2026), so the user types the table names when adding the app.
-- Like the URL and the key, the names come with the Supabase project or not at all.
-- Existing apps have no Supabase project, so null is right for them.
alter table apps add column supabase_tables text[];
alter table apps add constraint apps_supabase_tables_with_url
  check ((supabase_url is null) = (supabase_tables is null));

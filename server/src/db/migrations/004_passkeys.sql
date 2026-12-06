-- 004_passkeys: passkey sign-in (extra card, 4 Dec 2026).
-- A passkey is an extra way into an existing account; users.password_hash stays not null,
-- so there is no passkey-only account. Deleting a user deletes their passkeys and challenges.

-- One row per passkey (WebAuthn credential) a user has added.
create table passkeys (
  -- The credential ID the authenticator made, base64url. Unique across all users,
  -- because the passkey log-in finds its user by this ID alone.
  id text primary key,
  user_id uuid not null references users (id) on delete cascade,
  -- The passkey's public key (COSE format). Public by nature: it can only check signatures.
  public_key bytea not null,
  -- Signature counter from the authenticator; a counter that goes backwards means a cloned key.
  -- Many passkeys (synced ones, Touch ID) always send 0.
  counter bigint not null default 0,
  -- How the browser can reach the authenticator (internal, hybrid, usb...). A hint only.
  transports text[],
  -- 'multiDevice' = a synced passkey (iCloud, Google); backed_up = its key is in the cloud now.
  device_type text check (device_type in ('singleDevice', 'multiDevice')),
  backed_up boolean,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);

-- The account page lists one user's passkeys.
create index passkeys_user_id_idx on passkeys (user_id);

-- One row per passkey ceremony in progress. The options call makes a random challenge,
-- the verify call must use it once within 5 minutes, and verify deletes the row whether it
-- passes or fails. The browser only holds this row's id, in an httpOnly cookie.
create table passkey_challenges (
  id uuid primary key default gen_random_uuid(),
  challenge text not null,
  -- 'register' = adding a passkey to the logged-in account; 'login' = signing in with one.
  purpose text not null check (purpose in ('register', 'login')),
  -- The account adding a passkey. A log-in challenge has no user yet.
  user_id uuid references users (id) on delete cascade,
  expires_at timestamptz not null,
  check ((purpose = 'register') = (user_id is not null))
);

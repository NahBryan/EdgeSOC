-- API keys for the VS Code extension and scripts. Only a SHA-256 hash of each key is stored;
-- the full key is shown once, when it is created in the dashboard.
CREATE TABLE api_keys (
  id            TEXT PRIMARY KEY,
  user_email    TEXT NOT NULL REFERENCES users(email),
  name          TEXT NOT NULL,
  prefix        TEXT NOT NULL,             -- first characters, to recognise the key in lists
  key_hash      TEXT NOT NULL UNIQUE,
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at  TEXT,
  expires_at    TEXT,
  revoked_at    TEXT
);
CREATE INDEX api_keys_user ON api_keys(user_email);

ALTER TABLE users ADD COLUMN last_login_at TEXT;

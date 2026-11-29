-- EdgeSOC core schema (shared by the web dashboard and the VS Code extension)

CREATE TABLE users (
  email       TEXT PRIMARY KEY,
  role        TEXT NOT NULL CHECK (role IN ('developer', 'analyst', 'admin')),
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE scans (
  id          TEXT PRIMARY KEY,
  repo        TEXT NOT NULL,
  commit_sha  TEXT,
  created_by  TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('queued', 'analysing', 'done', 'failed')),
  sarif_key   TEXT,                       -- R2 object key of the raw upload, if any
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE findings (
  id               TEXT PRIMARY KEY,
  scan_id          TEXT NOT NULL REFERENCES scans(id),
  scanner          TEXT NOT NULL,          -- semgrep | gitleaks | osv | checkov
  rule_id          TEXT NOT NULL,
  file_path        TEXT NOT NULL,
  start_line       INTEGER NOT NULL,
  end_line         INTEGER NOT NULL,
  snippet          TEXT NOT NULL,          -- already redacted by the client and again by the Worker
  scanner_message  TEXT NOT NULL,
  scanner_severity TEXT NOT NULL,
  -- agent output
  agent            TEXT,
  severity         TEXT CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
  cwe              TEXT,
  explanation      TEXT,
  fixed_snippet    TEXT,
  analysed_by      TEXT,                   -- model id or 'rules'
  -- human decision
  status           TEXT NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'analysed', 'approved', 'rejected', 'deferred')),
  decided_by       TEXT,
  decided_at       TEXT,
  decision_reason  TEXT
);
CREATE INDEX findings_scan ON findings(scan_id);

CREATE TABLE incidents (
  id          TEXT PRIMARY KEY,
  title       TEXT NOT NULL,
  source      TEXT NOT NULL,               -- firewall | dns | email | endpoint | cloud | code
  severity    TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
  risk_score  INTEGER NOT NULL DEFAULT 0,
  summary     TEXT NOT NULL,
  playbook    TEXT,                        -- JSON: proposed response actions
  status      TEXT NOT NULL DEFAULT 'open'
              CHECK (status IN ('open', 'approved', 'rejected', 'closed')),
  decided_by  TEXT,
  decided_at  TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Daily AI usage counter (cost guard)
CREATE TABLE usage_daily (
  day          TEXT PRIMARY KEY,           -- YYYY-MM-DD (UTC)
  triage_count INTEGER NOT NULL DEFAULT 0,
  deep_count   INTEGER NOT NULL DEFAULT 0
);

-- Append-only, hash-chained audit log. Each row's hash covers the previous row's hash,
-- so editing or deleting any row breaks every hash after it (GET /v1/audit/verify).
CREATE TABLE audit_log (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  at         TEXT NOT NULL,
  actor      TEXT NOT NULL,                -- user email or agent name
  action     TEXT NOT NULL,
  subject    TEXT NOT NULL,
  detail     TEXT NOT NULL,                -- JSON
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL
);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- Demo data so Analyst mode has something to show
INSERT INTO incidents (id, title, source, severity, risk_score, summary, playbook) VALUES
 ('inc_demo_1', 'Possible credential phishing: invoice-update[.]top', 'email', 'high', 78,
  'Three staff received an email linking to a look-alike Microsoft 365 login page. One user clicked the link at 09:42.',
  '[{"action":"block_domain","target":"invoice-update.top"},{"action":"reset_credentials","target":"user:a.ngu"}]'),
 ('inc_demo_2', 'Public R2 bucket exposes payroll exports', 'cloud', 'critical', 91,
  'Bucket "hr-exports" allows anonymous reads; 12 CSV files with salary data are reachable.',
  '[{"action":"revoke_public_access","target":"bucket:hr-exports"}]');

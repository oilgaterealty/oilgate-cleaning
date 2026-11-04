CREATE TABLE IF NOT EXISTS outbox (
 id TEXT PRIMARY KEY, inquiry_id TEXT NOT NULL UNIQUE REFERENCES inquiries(id),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','inflight','retry','sent','unknown','dead')),
 attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL DEFAULT 0,
 lease_until REAL NOT NULL DEFAULT 0, last_code TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_version VALUES (2);

PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS inquiries (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL,
 service TEXT NOT NULL CHECK(service IN ('House cleaning','Short-term rental cleaning')),
 size TEXT NOT NULL, location TEXT NOT NULL, timeframe TEXT NOT NULL, notes TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'New' CHECK(status IN ('New','Reviewed','Closed')),
 version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cleaners (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, user_id TEXT UNIQUE,
 version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, space TEXT NOT NULL, type TEXT NOT NULL CHECK(type IN ('House','STR')),
 date TEXT NOT NULL, cleaner_id TEXT REFERENCES cleaners(id),
 inquiry_id TEXT UNIQUE REFERENCES inquiries(id),
 status TEXT NOT NULL DEFAULT 'Planned' CHECK(status IN ('Planned','In progress','Complete')),
 version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_cleaner_idx ON jobs(cleaner_id);
CREATE TABLE IF NOT EXISTS idempotency (
 scope TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL, response TEXT NOT NULL,
 PRIMARY KEY(scope,key)
);
INSERT OR IGNORE INTO schema_version VALUES (1);

-- DESIGN DRAFT ONLY: never applied or PostgreSQL-tested.
-- CLI unavailable: this is NOT a Supabase migration filename.
-- Inspect approved shared platform conventions before generating a real migration.
BEGIN;
CREATE SCHEMA cleaning_private;
REVOKE ALL ON SCHEMA cleaning_private FROM PUBLIC, anon, authenticated;
CREATE TABLE cleaning_private.workspaces (id uuid PRIMARY KEY, name text NOT NULL);
CREATE TABLE cleaning_private.memberships (
 workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 user_id uuid NOT NULL REFERENCES auth.users(id),
 role text NOT NULL CHECK (role IN ('manager','cleaner')), PRIMARY KEY (workspace_id,user_id)
);
CREATE TABLE cleaning_private.inquiries (
 id uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 name text NOT NULL, email text NOT NULL, service text NOT NULL,
 size text NOT NULL, location text NOT NULL, timeframe text NOT NULL, notes text NOT NULL DEFAULT '',
 status text NOT NULL CHECK(status IN ('New','Reviewed','Closed')) DEFAULT 'New',
 version integer NOT NULL DEFAULT 1 CHECK(version > 0),
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(workspace_id,id)
);
CREATE TABLE cleaning_private.cleaners (
 id uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 user_id uuid, name text NOT NULL, version integer NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(workspace_id,id), UNIQUE(workspace_id,user_id),
 FOREIGN KEY(workspace_id,user_id) REFERENCES cleaning_private.memberships(workspace_id,user_id)
);
CREATE TABLE cleaning_private.jobs (
 id uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 space text NOT NULL, type text NOT NULL CHECK(type IN ('House','STR')), date date NOT NULL,
 cleaner_id uuid, inquiry_id uuid,
 status text NOT NULL CHECK(status IN ('Planned','In progress','Complete')) DEFAULT 'Planned',
 version integer NOT NULL DEFAULT 1 CHECK(version > 0), created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(workspace_id,cleaner_id) REFERENCES cleaning_private.cleaners(workspace_id,id),
 FOREIGN KEY(workspace_id,inquiry_id) REFERENCES cleaning_private.inquiries(workspace_id,id), UNIQUE(workspace_id,inquiry_id)
);
CREATE TABLE cleaning_private.idempotency (
 workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 scope text NOT NULL, key text NOT NULL, digest text NOT NULL, response jsonb NOT NULL,
 PRIMARY KEY(workspace_id,scope,key)
);
ALTER TABLE cleaning_private.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.inquiries ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.cleaners ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.idempotency ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON ALL TABLES IN SCHEMA cleaning_private FROM PUBLIC, anon, authenticated;
-- No policies/grants: deny-all until an approved scoped adapter is implemented.
-- Future application role must not use service_role/BYPASSRLS to avoid policy work.
COMMIT;

-- NEW, UNAPPLIED CLEANING CONTRACT. Not an existing Oilgate API or tested migration.
-- Requires approved shared platform ownership, role/schema review, PostgreSQL tests,
-- and CLI-generated migration before use. Do not apply to Realty's managed project.
-- Fresh-schema proposal; do NOT apply on top of another draft blindly.
BEGIN;
CREATE ROLE cleaning_ingest NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA cleaning_private;
CREATE SCHEMA cleaning_api;
REVOKE ALL ON SCHEMA cleaning_private,cleaning_api FROM PUBLIC;
GRANT USAGE ON SCHEMA cleaning_private TO authenticated,cleaning_ingest;
GRANT USAGE ON SCHEMA cleaning_api TO authenticated,anon;
CREATE TABLE cleaning_private.workspaces (
 id uuid PRIMARY KEY, name text NOT NULL, intake_enabled boolean NOT NULL DEFAULT false
);
CREATE TABLE cleaning_private.memberships (
 workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 user_id uuid NOT NULL REFERENCES auth.users(id), role text NOT NULL CHECK(role IN ('manager','cleaner')),
 PRIMARY KEY(workspace_id,user_id),UNIQUE(workspace_id,user_id,role)
);
CREATE TABLE cleaning_private.inquiries (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 name text NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 100),
 email text NOT NULL CHECK(length(email)<=150 AND email ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'),
 service text NOT NULL CHECK(service IN ('House cleaning','Short-term rental cleaning')),
 size text NOT NULL CHECK(length(trim(size)) BETWEEN 1 AND 100),
 location text NOT NULL CHECK(length(trim(location)) BETWEEN 1 AND 100),
 timeframe text NOT NULL CHECK(timeframe IN ('Just exploring','Within the next few weeks','In the coming months','Timing to be discussed')),
 notes text NOT NULL DEFAULT '' CHECK(length(notes)<=1000),
 status text NOT NULL DEFAULT 'New' CHECK(status IN ('New','Reviewed','Closed')),
 version integer NOT NULL DEFAULT 1 CHECK(version>0), created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(workspace_id,id)
);
CREATE TABLE cleaning_private.cleaners (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 name text NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 100),user_id uuid,
 member_role text NOT NULL DEFAULT 'cleaner' CHECK(member_role='cleaner'),
 version integer NOT NULL DEFAULT 1,created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(workspace_id,id),UNIQUE(workspace_id,user_id),
 FOREIGN KEY(workspace_id,user_id,member_role) REFERENCES cleaning_private.memberships(workspace_id,user_id,role)
);
CREATE TABLE cleaning_private.jobs (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 space text NOT NULL CHECK(length(trim(space)) BETWEEN 1 AND 100),type text NOT NULL CHECK(type IN ('House','STR')),
 date date NOT NULL,cleaner_id uuid,inquiry_id uuid,
 status text NOT NULL DEFAULT 'Planned' CHECK(status IN ('Planned','In progress','Complete')),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(workspace_id,cleaner_id) REFERENCES cleaning_private.cleaners(workspace_id,id),
 FOREIGN KEY(workspace_id,inquiry_id) REFERENCES cleaning_private.inquiries(workspace_id,id),UNIQUE(workspace_id,inquiry_id)
);
CREATE TABLE cleaning_private.receipts (
 workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),scope text NOT NULL,key text NOT NULL,
 digest text NOT NULL,response jsonb NOT NULL,PRIMARY KEY(workspace_id,scope,key)
);
CREATE TABLE cleaning_private.outbox (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),workspace_id uuid NOT NULL REFERENCES cleaning_private.workspaces(id),
 inquiry_id uuid NOT NULL UNIQUE REFERENCES cleaning_private.inquiries(id),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','inflight','retry','sent','unknown','dead')),
 attempts integer NOT NULL DEFAULT 0,next_attempt timestamptz NOT NULL DEFAULT now(),
 lease_until timestamptz,lease_id uuid,worker_uid uuid, last_code text NOT NULL DEFAULT '',created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE cleaning_private.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.inquiries ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.cleaners ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cleaning_private.outbox ENABLE ROW LEVEL SECURITY;
GRANT INSERT ON cleaning_private.outbox TO cleaning_ingest;
CREATE POLICY ingest_outbox ON cleaning_private.outbox FOR INSERT TO cleaning_ingest WITH CHECK(status='pending' AND attempts=0);
GRANT SELECT,UPDATE ON cleaning_private.outbox TO authenticated;
CREATE POLICY manager_outbox ON cleaning_private.outbox TO authenticated USING(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=outbox.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager')) WITH CHECK(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=outbox.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager'));
GRANT SELECT ON cleaning_private.memberships TO authenticated;
CREATE POLICY own_membership ON cleaning_private.memberships FOR SELECT TO authenticated USING(user_id=(SELECT auth.uid()));
GRANT SELECT ON cleaning_private.workspaces TO cleaning_ingest;
CREATE POLICY enabled_intake ON cleaning_private.workspaces FOR SELECT TO cleaning_ingest USING(intake_enabled);
GRANT INSERT ON cleaning_private.inquiries TO cleaning_ingest;
GRANT SELECT(id) ON cleaning_private.inquiries TO cleaning_ingest;
CREATE POLICY ingest_insert ON cleaning_private.inquiries FOR INSERT TO cleaning_ingest WITH CHECK(
 status='New' AND version=1 AND EXISTS(SELECT 1 FROM cleaning_private.workspaces w WHERE w.id=workspace_id AND w.intake_enabled));
CREATE POLICY ingest_receipt_id ON cleaning_private.inquiries FOR SELECT TO cleaning_ingest USING(
 EXISTS(SELECT 1 FROM cleaning_private.workspaces w WHERE w.id=workspace_id AND w.intake_enabled));
GRANT SELECT,INSERT ON cleaning_private.receipts TO cleaning_ingest,authenticated;
CREATE POLICY ingest_receipts ON cleaning_private.receipts TO cleaning_ingest USING(scope='public-intake') WITH CHECK(scope='public-intake');
CREATE POLICY own_receipts ON cleaning_private.receipts TO authenticated USING(scope=(SELECT auth.uid())::text AND
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=receipts.workspace_id AND m.user_id=(SELECT auth.uid()))) WITH CHECK(scope=(SELECT auth.uid())::text AND
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=receipts.workspace_id AND m.user_id=(SELECT auth.uid())));
GRANT SELECT,UPDATE ON cleaning_private.inquiries TO authenticated;
CREATE POLICY manager_inquiries ON cleaning_private.inquiries TO authenticated USING(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=inquiries.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager')) WITH CHECK(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=inquiries.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager'));
GRANT SELECT,INSERT ON cleaning_private.cleaners TO authenticated;
CREATE POLICY visible_cleaners ON cleaning_private.cleaners FOR SELECT TO authenticated USING(user_id=(SELECT auth.uid()) OR
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=cleaners.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager'));
CREATE POLICY manager_create_cleaner ON cleaning_private.cleaners FOR INSERT TO authenticated WITH CHECK(
 version=1 AND EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=cleaners.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager')
 -- Composite FK enforces an existing same-workspace cleaner membership.
);
GRANT SELECT,INSERT,UPDATE ON cleaning_private.jobs TO authenticated;
CREATE POLICY visible_jobs ON cleaning_private.jobs FOR SELECT TO authenticated USING(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=jobs.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager') OR
 EXISTS(SELECT 1 FROM cleaning_private.cleaners c WHERE c.workspace_id=jobs.workspace_id AND c.id=jobs.cleaner_id AND c.user_id=(SELECT auth.uid())));
CREATE POLICY manager_create_job ON cleaning_private.jobs FOR INSERT TO authenticated WITH CHECK(status='Planned' AND version=1 AND
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=jobs.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager'));
CREATE POLICY assigned_update_job ON cleaning_private.jobs FOR UPDATE TO authenticated USING(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=jobs.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager') OR
 EXISTS(SELECT 1 FROM cleaning_private.cleaners c WHERE c.workspace_id=jobs.workspace_id AND c.id=jobs.cleaner_id AND c.user_id=(SELECT auth.uid()))) WITH CHECK(
 EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=jobs.workspace_id AND m.user_id=(SELECT auth.uid()) AND m.role='manager') OR
 EXISTS(SELECT 1 FROM cleaning_private.cleaners c WHERE c.workspace_id=jobs.workspace_id AND c.id=jobs.cleaner_id AND c.user_id=(SELECT auth.uid())));

CREATE FUNCTION cleaning_api.guard_update_v1() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE staff_role text;
BEGIN
 SELECT role INTO staff_role FROM cleaning_private.memberships WHERE workspace_id=OLD.workspace_id AND user_id=auth.uid();
 IF staff_role IS NULL OR NEW.version<>OLD.version+1 OR
 (to_jsonb(NEW)-'status'-'version'-'cleaner_id')<>(to_jsonb(OLD)-'status'-'version'-'cleaner_id') THEN RAISE SQLSTATE 'PT403' USING MESSAGE='update_refused'; END IF;
 IF TG_TABLE_NAME='jobs' THEN
  IF NEW.cleaner_id IS DISTINCT FROM OLD.cleaner_id AND staff_role<>'manager' THEN RAISE SQLSTATE 'PT403' USING MESSAGE='assignment_refused'; END IF;
  IF NEW.status<>OLD.status AND NOT ((OLD.status='Planned' AND NEW.status='In progress') OR (OLD.status='In progress' AND NEW.status='Complete')) THEN RAISE SQLSTATE 'PT409' USING MESSAGE='invalid_transition'; END IF;
 ELSE
  IF staff_role<>'manager' OR NOT ((OLD.status='New' AND NEW.status IN ('Reviewed','Closed')) OR (OLD.status='Reviewed' AND NEW.status='Closed')) THEN RAISE SQLSTATE 'PT409' USING MESSAGE='invalid_transition'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER job_update_guard BEFORE UPDATE ON cleaning_private.jobs FOR EACH ROW EXECUTE FUNCTION cleaning_api.guard_update_v1();
CREATE TRIGGER inquiry_update_guard BEFORE UPDATE ON cleaning_private.inquiries FOR EACH ROW EXECUTE FUNCTION cleaning_api.guard_update_v1();

CREATE FUNCTION cleaning_api.cleaning_contract_v1() RETURNS jsonb LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path='' AS $$ SELECT '{"contract":"cleaning_v1"}'::jsonb $$;
-- Only this constrained function uses a definer: dedicated NOLOGIN/NOBYPASSRLS role,
-- column-limited rights, no PII SELECT privilege, no dynamic SQL or supplied role.
CREATE FUNCTION cleaning_api.cleaning_intake_v1(p_workspace uuid,p_payload jsonb,p_key text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE receipt cleaning_private.receipts%ROWTYPE; record_id uuid; payload_digest text; field text;
BEGIN
 IF p_workspace IS NULL OR p_payload IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_-]{16,80}$' OR jsonb_typeof(p_payload) IS DISTINCT FROM 'object' OR
    (p_payload-'name'-'email'-'service'-'size'-'location'-'timeframe'-'notes')<>'{}'::jsonb THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_intake'; END IF;
 FOREACH field IN ARRAY ARRAY['name','email','service','size','location','timeframe'] LOOP
  IF jsonb_typeof(p_payload->field) IS DISTINCT FROM 'string' THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_intake'; END IF;
 END LOOP;
 IF p_payload?'notes' AND jsonb_typeof(p_payload->'notes') IS DISTINCT FROM 'string' THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_intake'; END IF;
 PERFORM 1 FROM cleaning_private.workspaces WHERE id=p_workspace AND intake_enabled;
 IF NOT FOUND THEN RAISE SQLSTATE 'PT503' USING MESSAGE='intake_not_enabled'; END IF;
 payload_digest=encode(sha256(convert_to(p_payload::text,'UTF8')),'hex');
 PERFORM pg_advisory_xact_lock(hashtextextended(p_workspace::text||p_key,0));
 SELECT * INTO receipt FROM cleaning_private.receipts WHERE workspace_id=p_workspace AND scope='public-intake' AND key=p_key;
 IF FOUND THEN
  IF receipt.digest<>payload_digest THEN RAISE SQLSTATE 'PT409' USING MESSAGE='idempotency_conflict'; END IF;
  RETURN receipt.response||'{"created":false}'::jsonb;
 END IF;
 INSERT INTO cleaning_private.inquiries(workspace_id,name,email,service,size,location,timeframe,notes)
 VALUES(p_workspace,trim(p_payload->>'name'),trim(p_payload->>'email'),p_payload->>'service',trim(p_payload->>'size'),trim(p_payload->>'location'),p_payload->>'timeframe',coalesce(p_payload->>'notes','')) RETURNING id INTO record_id;
 INSERT INTO cleaning_private.receipts VALUES(p_workspace,'public-intake',p_key,payload_digest,jsonb_build_object('id',record_id));
 INSERT INTO cleaning_private.outbox(workspace_id,inquiry_id) VALUES(p_workspace,record_id);
 RETURN jsonb_build_object('id',record_id,'created',true);
END $$;
GRANT USAGE,CREATE ON SCHEMA cleaning_api TO cleaning_ingest;
ALTER FUNCTION cleaning_api.cleaning_intake_v1(uuid,jsonb,text) OWNER TO cleaning_ingest;
REVOKE CREATE ON SCHEMA cleaning_api FROM cleaning_ingest;

CREATE FUNCTION cleaning_api.cleaning_command_v1(p_workspace uuid,p_action text,p_resource text,p_payload jsonb DEFAULT '{}',p_key text DEFAULT NULL,p_id uuid DEFAULT NULL,p_version integer DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE staff_role text; output jsonb; old_record jsonb; receipt cleaning_private.receipts%ROWTYPE; payload_digest text; new_id uuid;
BEGIN
 SELECT role INTO staff_role FROM cleaning_private.memberships WHERE workspace_id=p_workspace AND user_id=auth.uid();
 IF p_workspace IS NULL OR p_action IS NULL OR p_resource IS NULL OR p_payload IS NULL OR jsonb_typeof(p_payload) IS DISTINCT FROM 'object' THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_command'; END IF;
 IF staff_role IS NULL OR p_resource NOT IN ('inquiries','jobs','cleaners') OR (staff_role<>'manager' AND p_resource<>'jobs') THEN RAISE SQLSTATE 'PT403' USING MESSAGE='membership_required'; END IF;
 IF p_action='list' THEN
  EXECUTE format('SELECT coalesce(jsonb_agg(to_jsonb(r)),''[]''::jsonb) FROM (SELECT * FROM cleaning_private.%I WHERE workspace_id=$1 ORDER BY created_at DESC LIMIT 500) r',p_resource) INTO output USING p_workspace;
  RETURN output;
 END IF;
 IF p_action='create' THEN
  IF staff_role<>'manager' OR p_resource='inquiries' OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_-]{16,80}$' THEN RAISE SQLSTATE 'PT403' USING MESSAGE='creation_refused'; END IF;
  payload_digest=encode(sha256(convert_to((jsonb_build_object('resource',p_resource,'payload',p_payload))::text,'UTF8')),'hex');
  PERFORM pg_advisory_xact_lock(hashtextextended(p_workspace::text||auth.uid()::text||p_key,0));
  SELECT * INTO receipt FROM cleaning_private.receipts WHERE workspace_id=p_workspace AND scope=auth.uid()::text AND key=p_key;
  IF FOUND THEN
   IF receipt.digest<>payload_digest THEN RAISE SQLSTATE 'PT409' USING MESSAGE='idempotency_conflict'; END IF;
   RETURN jsonb_build_object('record',receipt.response,'created',false);
  END IF;
  IF p_resource='cleaners' THEN
   IF (p_payload-'name'-'user_id')<>'{}'::jsonb OR jsonb_typeof(p_payload->'name') IS DISTINCT FROM 'string' OR
    (p_payload?'user_id' AND jsonb_typeof(p_payload->'user_id') NOT IN ('string','null')) THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_cleaner'; END IF;
   INSERT INTO cleaning_private.cleaners(workspace_id,name,user_id) VALUES(p_workspace,p_payload->>'name',(p_payload->>'user_id')::uuid) RETURNING to_jsonb(cleaners.*) INTO output;
  ELSE
   IF (p_payload-'space'-'type'-'date'-'cleaner_id'-'inquiry_id')<>'{}'::jsonb OR jsonb_typeof(p_payload->'space') IS DISTINCT FROM 'string' OR jsonb_typeof(p_payload->'type') IS DISTINCT FROM 'string' OR jsonb_typeof(p_payload->'date') IS DISTINCT FROM 'string' THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_job'; END IF;
   INSERT INTO cleaning_private.jobs(workspace_id,space,type,date,cleaner_id,inquiry_id) VALUES(p_workspace,p_payload->>'space',p_payload->>'type',(p_payload->>'date')::date,(p_payload->>'cleaner_id')::uuid,(p_payload->>'inquiry_id')::uuid) RETURNING to_jsonb(jobs.*) INTO output;
  END IF;
  INSERT INTO cleaning_private.receipts VALUES(p_workspace,auth.uid()::text,p_key,payload_digest,output);
  RETURN jsonb_build_object('record',output,'created',true);
 END IF;
 IF p_action='update' AND p_resource IN ('jobs','inquiries') THEN
  IF p_id IS NULL OR p_version IS NULL OR p_version<1 OR p_payload='{}'::jsonb OR
   (p_payload?'status' AND jsonb_typeof(p_payload->'status') IS DISTINCT FROM 'string') THEN RAISE SQLSTATE 'PT422' USING MESSAGE='version_and_changes_required'; END IF;
  EXECUTE format('SELECT to_jsonb(r) FROM cleaning_private.%I r WHERE workspace_id=$1 AND id=$2 FOR UPDATE',p_resource) INTO old_record USING p_workspace,p_id;
  IF old_record IS NULL THEN RAISE SQLSTATE 'PT404' USING MESSAGE='record_not_found'; END IF;
  IF (old_record->>'version')::integer<>p_version THEN RAISE SQLSTATE 'PT409' USING MESSAGE='stale_version'; END IF;
  IF p_payload?'status' AND p_payload->>'status'=old_record->>'status' THEN RAISE SQLSTATE 'PT409' USING MESSAGE='invalid_transition'; END IF;
  IF p_resource='jobs' THEN
   IF (p_payload-'status'-'cleaner_id')<>'{}'::jsonb OR (staff_role='cleaner' AND (p_payload-'status')<>'{}'::jsonb) THEN RAISE SQLSTATE 'PT403' USING MESSAGE='update_refused'; END IF;
   UPDATE cleaning_private.jobs SET status=coalesce(p_payload->>'status',status),cleaner_id=CASE WHEN p_payload?'cleaner_id' THEN (p_payload->>'cleaner_id')::uuid ELSE cleaner_id END,version=version+1 WHERE workspace_id=p_workspace AND id=p_id RETURNING to_jsonb(jobs.*) INTO output;
  ELSE
   IF (p_payload-'status')<>'{}'::jsonb THEN RAISE SQLSTATE 'PT403' USING MESSAGE='update_refused'; END IF;
   UPDATE cleaning_private.inquiries SET status=p_payload->>'status',version=version+1 WHERE workspace_id=p_workspace AND id=p_id RETURNING to_jsonb(inquiries.*) INTO output;
  END IF;
  RETURN output;
 END IF;
 RAISE SQLSTATE 'PT422' USING MESSAGE='command_refused';
END $$;
CREATE FUNCTION cleaning_api.cleaning_outbox_v1(p_workspace uuid,p_action text,p_id uuid DEFAULT NULL,p_lease uuid DEFAULT NULL,p_status text DEFAULT NULL,p_code text DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE event cleaning_private.outbox%ROWTYPE; output jsonb;
BEGIN
 IF p_workspace IS NULL OR p_action IS NULL OR NOT EXISTS(SELECT 1 FROM cleaning_private.memberships m WHERE m.workspace_id=p_workspace AND m.user_id=auth.uid() AND m.role='manager') THEN RAISE SQLSTATE 'PT403' USING MESSAGE='manager_required'; END IF;
 IF p_action='claim' THEN
  UPDATE cleaning_private.outbox SET status='unknown',last_code='expired_lease_unknown' WHERE workspace_id=p_workspace AND status='inflight' AND lease_until<=now();
  SELECT * INTO event FROM cleaning_private.outbox WHERE workspace_id=p_workspace AND status IN ('pending','retry') AND next_attempt<=now() ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
  UPDATE cleaning_private.outbox SET status='inflight',attempts=attempts+1,lease_until=now()+interval '60 seconds',lease_id=gen_random_uuid(),worker_uid=auth.uid() WHERE id=event.id RETURNING to_jsonb(outbox.*) INTO output;
  RETURN output;
 ELSIF p_action='complete' THEN
  IF p_id IS NULL OR p_lease IS NULL OR p_status IS NULL OR p_status NOT IN ('sent','retry','unknown','dead') OR p_code IS NULL OR p_code !~ '^[a-z_]{1,60}$' THEN RAISE SQLSTATE 'PT422' USING MESSAGE='invalid_outcome'; END IF;
  UPDATE cleaning_private.outbox SET status=CASE WHEN p_status='retry' AND attempts>=5 THEN 'dead' ELSE p_status END,
   next_attempt=now()+make_interval(secs=>least(3600,30*(2^attempts))::integer),last_code=p_code,lease_until=NULL
   WHERE workspace_id=p_workspace AND id=p_id AND lease_id=p_lease AND worker_uid=auth.uid() AND status='inflight' RETURNING to_jsonb(outbox.*) INTO output;
  IF output IS NULL THEN RAISE SQLSTATE 'PT409' USING MESSAGE='lease_refused'; END IF;
  RETURN output;
 END IF;
 RAISE SQLSTATE 'PT422' USING MESSAGE='outbox_action_refused';
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA cleaning_api FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cleaning_api.cleaning_contract_v1() TO anon,authenticated;
GRANT EXECUTE ON FUNCTION cleaning_api.cleaning_command_v1(uuid,text,text,jsonb,text,uuid,integer) TO authenticated;
GRANT EXECUTE ON FUNCTION cleaning_api.cleaning_outbox_v1(uuid,text,uuid,uuid,text,text) TO authenticated;
-- Activation deliberately withheld: after real SQL/RLS/provider tests + approvals,
-- grant EXECUTE of intake only to anon, and enable a specific workspace. Never
-- grant anonymous table SELECT. This file does NOT enable any intake/workspace.
COMMIT;

-- Application and consent authority is realm bound; runtime access is through
-- guarded functions, never direct access to credentials or grants.
CREATE TABLE bloc.oidc_client (
 realm_id uuid NOT NULL REFERENCES bloc.realm,
 client_id uuid NOT NULL,
 display_name text NOT NULL CHECK(char_length(display_name) BETWEEN 1 AND 80 AND octet_length(display_name)<=320),
 enabled boolean NOT NULL DEFAULT false,
 approval_mode text NOT NULL DEFAULT 'user' CHECK(approval_mode IN ('user','admin')),
 allowed_scopes text[] NOT NULL DEFAULT ARRAY['openid']::text[] CHECK(allowed_scopes <@ ARRAY['openid','profile','email']::text[] AND 'openid'=ANY(allowed_scopes)),
 redirect_uris text[] NOT NULL CHECK(cardinality(redirect_uris) BETWEEN 1 AND 32),
 sector_host text NOT NULL CHECK(octet_length(sector_host) BETWEEN 1 AND 255),
 first_enabled_at timestamptz,
 secret_digest bytea NOT NULL CHECK(octet_length(secret_digest)=32),
 version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 policy_version bigint NOT NULL DEFAULT 1 CHECK(policy_version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(realm_id,client_id)
);
CREATE TABLE bloc.oidc_consent (
 realm_id uuid NOT NULL, user_id uuid NOT NULL, client_id uuid NOT NULL,
 approved_scopes text[] NOT NULL DEFAULT ARRAY[]::text[] CHECK(approved_scopes <@ ARRAY['openid','profile','email']::text[]),
 revocation_epoch bigint NOT NULL DEFAULT 0 CHECK(revocation_epoch>=0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(realm_id,user_id,client_id),
 FOREIGN KEY(realm_id,user_id) REFERENCES bloc.realm_user(realm_id,id),
 FOREIGN KEY(realm_id,client_id) REFERENCES bloc.oidc_client(realm_id,client_id)
);
DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action IN (''oidc_client_create'',''oidc_client_update'',''oidc_client_rotate''))';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action IN (''oidc_client_create'',''oidc_client_update'',''oidc_client_rotate'') AND realm_id IS NOT NULL AND realm_user_id IS NULL))';
END $$;
CREATE FUNCTION bloc.oidc_clients(digest bytea, parent_id uuid, record_id uuid)
RETURNS TABLE(client_id text, display_name text, enabled boolean, approval_mode text, allowed_scopes text[], redirect_uris text[], sector_host text, first_enabled boolean, version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
 PERFORM bloc.directory_authority(digest);
 RETURN QUERY SELECT c.client_id::text,c.display_name,c.enabled,c.approval_mode,c.allowed_scopes,c.redirect_uris,c.sector_host,c.first_enabled_at IS NOT NULL,c.version FROM bloc.oidc_client c WHERE c.realm_id=parent_id AND (record_id IS NULL OR c.client_id=record_id) ORDER BY c.created_at,c.client_id;
END $$;
CREATE FUNCTION bloc.oidc_client_save(digest bytea, operation text, parent_id uuid, record_id uuid, expected_version bigint, client_name text, callbacks text[], host text, active boolean, mode text, scopes text[], credential bytea, confirmed boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE aid uuid; c bloc.oidc_client; event_action text; checked timestamptz; must_clear boolean;
BEGIN
 aid:=bloc.directory_authority(digest); checked:=clock_timestamp();
 IF NOT EXISTS(SELECT FROM bloc.realm WHERE id=parent_id) THEN RETURN 'missing'; END IF;
 IF operation='create' THEN
  IF client_name IS NULL OR callbacks IS NULL OR host IS NULL OR credential IS NULL OR cardinality(callbacks) NOT BETWEEN 1 AND 32 THEN RETURN 'invalid'; END IF;
  INSERT INTO bloc.oidc_client(realm_id,client_id,display_name,redirect_uris,sector_host,secret_digest,created_at,updated_at) VALUES(parent_id,record_id,client_name,callbacks,host,credential,checked,checked);
  event_action:='oidc_client_create';
 ELSIF operation IN ('save','rotate') THEN
  SELECT * INTO c FROM bloc.oidc_client WHERE realm_id=parent_id AND client_id=record_id FOR UPDATE;
  IF c.client_id IS NULL THEN RETURN 'missing'; END IF;
  IF expected_version IS NULL OR c.version<>expected_version THEN RETURN 'stale'; END IF;
  IF operation='rotate' THEN
   IF credential IS NULL OR octet_length(credential)<>32 THEN RETURN 'invalid'; END IF;
   UPDATE bloc.oidc_client SET secret_digest=credential,version=version+1,updated_at=checked WHERE realm_id=parent_id AND client_id=record_id;
   event_action:='oidc_client_rotate';
  ELSE
   IF client_name IS NULL OR callbacks IS NULL OR host IS NULL OR active IS NULL OR mode NOT IN ('user','admin') OR scopes IS NULL OR cardinality(callbacks) NOT BETWEEN 1 AND 32 OR NOT(scopes <@ ARRAY['openid','profile','email']::text[]) OR NOT('openid'=ANY(scopes)) THEN RETURN 'invalid'; END IF;
   IF c.first_enabled_at IS NOT NULL AND c.sector_host<>host THEN RETURN 'host'; END IF;
   must_clear:=(c.enabled AND NOT active) OR c.approval_mode<>mode;
   IF must_clear AND confirmed IS DISTINCT FROM true THEN RETURN 'confirm'; END IF;
   UPDATE bloc.oidc_client SET display_name=client_name,redirect_uris=callbacks,sector_host=host,enabled=active,approval_mode=mode,allowed_scopes=scopes,first_enabled_at=CASE WHEN active THEN coalesce(first_enabled_at,checked) ELSE first_enabled_at END,version=version+1,policy_version=policy_version+1,updated_at=checked WHERE realm_id=parent_id AND client_id=record_id;
   IF must_clear THEN
    UPDATE bloc.oidc_consent SET approved_scopes=ARRAY[]::text[],revocation_epoch=revocation_epoch+1,updated_at=checked WHERE realm_id=parent_id AND client_id=record_id;
   ELSE
    UPDATE bloc.oidc_consent g SET approved_scopes=ARRAY(SELECT s FROM unnest(g.approved_scopes) s WHERE s=ANY(scopes)),updated_at=checked WHERE g.realm_id=parent_id AND g.client_id=record_id AND NOT(g.approved_scopes <@ scopes);
   END IF;
   event_action:='oidc_client_update';
  END IF;
 ELSE RETURN 'invalid'; END IF;
 INSERT INTO bloc.security_audit_event(installation_id,administrator_id,action,outcome,realm_id) VALUES(1,aid,event_action,'success',parent_id);
 RETURN 'ok';
END $$;
REVOKE ALL ON TABLE bloc.oidc_client,bloc.oidc_consent FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
REVOKE ALL ON FUNCTION bloc.oidc_clients(bytea,uuid,uuid),bloc.oidc_client_save(bytea,text,uuid,uuid,bigint,text,text[],text,boolean,text,text[],bytea,boolean) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_clients(bytea,uuid,uuid),bloc.oidc_client_save(bytea,text,uuid,uuid,bigint,text,text[],text,boolean,text,text[],bytea,boolean) TO bloc_runtime;

DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action=''oidc_signing_compromise'')';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action=''oidc_signing_compromise'' AND realm_id IS NOT NULL AND realm_user_id IS NULL))';
END $$;
CREATE FUNCTION bloc.oidc_signing_compromise(r uuid, expected bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.oidc_signing_authority;
BEGIN
 PERFORM id FROM bloc.installation WHERE id=1 FOR UPDATE;
 SELECT * INTO a FROM bloc.oidc_signing_authority WHERE realm_id=r FOR UPDATE;
 IF a.realm_id IS NULL OR a.generation IS DISTINCT FROM expected OR NOT EXISTS(SELECT FROM bloc.oidc_signing_key WHERE realm_id=r AND kid=a.active_kid AND status='active') THEN RETURN false; END IF;
 UPDATE bloc.oidc_signing_authority SET issuance_enabled=false,generation=generation+1 WHERE realm_id=r;
 UPDATE bloc.oidc_signing_key SET status='compromised',retired_at=clock_timestamp() WHERE realm_id=r AND kid=a.active_kid;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id) VALUES(1,'oidc_signing_compromise','success',r);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_signing_compromise(uuid,bigint) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_signing_compromise(uuid,bigint) TO bloc_operator;

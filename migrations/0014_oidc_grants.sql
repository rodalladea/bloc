DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action IN (''oidc_revoke''))';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action IN (''oidc_revoke'') AND realm_id IS NOT NULL AND realm_user_id IS NOT NULL))';
END $$;
CREATE FUNCTION bloc.oidc_grants(r uuid, session bytea)
RETURNS TABLE(client_id text, display_name text, approved_scopes text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;
BEGIN
 s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL THEN RETURN; END IF;
 RETURN QUERY SELECT c.client_id::text,c.display_name,g.approved_scopes
 FROM bloc.oidc_consent g JOIN bloc.oidc_client c ON c.realm_id=g.realm_id AND c.client_id=g.client_id
 WHERE g.realm_id=r AND g.user_id=s.user_id AND c.approval_mode='user' AND cardinality(g.approved_scopes)>0
 ORDER BY c.created_at,c.client_id;
END $$;
CREATE FUNCTION bloc.oidc_revoke(r uuid, c uuid, session bytea, browser bytea, token bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; s bloc.realm_user_session; saved bytea;
BEGIN
 checked:=bloc.realm_lock();
 s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL THEN RETURN false; END IF;
 saved:=bloc.realm_form(r,'account',browser,session,NULL,NULL);
 IF saved IS NULL OR saved IS DISTINCT FROM token THEN RETURN false; END IF;
 UPDATE bloc.oidc_consent SET approved_scopes=ARRAY[]::text[],revocation_epoch=revocation_epoch+1,updated_at=checked
 WHERE realm_id=r AND client_id=c AND user_id=s.user_id AND cardinality(approved_scopes)>0;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id)
 VALUES(1,'oidc_revoke','success',r,s.user_id,r,s.user_id);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_grants(uuid,bytea),bloc.oidc_revoke(uuid,uuid,bytea,bytea,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_grants(uuid,bytea),bloc.oidc_revoke(uuid,uuid,bytea,bytea,bytea) TO bloc_runtime;

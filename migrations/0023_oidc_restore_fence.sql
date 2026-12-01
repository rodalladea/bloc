DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action=''oidc_signing_reconcile'')';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action=''oidc_signing_reconcile'' AND realm_id IS NOT NULL AND realm_user_id IS NULL))';
END $$;
CREATE FUNCTION bloc.oidc_restore_fence() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
 IF NOT OLD.recovery_required AND NEW.recovery_required THEN
  DELETE FROM bloc.oidc_interaction;
  UPDATE bloc.oidc_signing_authority SET issuance_enabled=false,generation=generation+1;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER oidc_restore BEFORE UPDATE OF recovery_required ON bloc.installation FOR EACH ROW EXECUTE FUNCTION bloc.oidc_restore_fence();
CREATE FUNCTION bloc.oidc_signing_status(r uuid)
RETURNS TABLE(active_kid text,generation bigint,public_key text,issuance_enabled boolean,key_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
 PERFORM id FROM bloc.installation WHERE id=1 FOR UPDATE;
 RETURN QUERY SELECT a.active_kid,a.generation,k.public_jwk::text,a.issuance_enabled,k.status FROM bloc.oidc_signing_authority a JOIN bloc.oidc_signing_key k ON k.realm_id=a.realm_id AND k.kid=a.active_kid WHERE a.realm_id=r;
END $$;
CREATE FUNCTION bloc.oidc_signing_reconcile(r uuid, selected text, material jsonb, expected bigint, fingerprint bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE authority bloc.oidc_signing_authority;
BEGIN
 PERFORM bloc.realm_lock();
 SELECT * INTO authority FROM bloc.oidc_signing_authority WHERE realm_id=r FOR UPDATE;
 IF authority.realm_id IS NULL OR authority.issuance_enabled OR authority.active_kid IS DISTINCT FROM selected OR authority.generation IS DISTINCT FROM expected OR NOT EXISTS(SELECT FROM bloc.oidc_signing_key k WHERE k.realm_id=r AND k.kid=selected AND k.status='active' AND k.public_jwk=material AND octet_length(fingerprint)=32 AND k.private_fingerprint=fingerprint) THEN RETURN false; END IF;
 UPDATE bloc.oidc_signing_authority SET issuance_enabled=true,generation=generation+1 WHERE realm_id=r;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id) VALUES(1,'oidc_signing_reconcile','success',r);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_restore_fence(),bloc.oidc_signing_status(uuid),bloc.oidc_signing_reconcile(uuid,text,jsonb,bigint,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_signing_status(uuid),bloc.oidc_signing_reconcile(uuid,text,jsonb,bigint,bytea) TO bloc_operator;

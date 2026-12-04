ALTER TABLE bloc.realm_identity_provider ADD COLUMN revocation_generation bigint NOT NULL DEFAULT 1 CHECK(revocation_generation>0);

CREATE FUNCTION bloc.broker_disable_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    IF OLD.enabled AND NOT NEW.enabled THEN NEW.revocation_generation:=OLD.revocation_generation+1; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER broker_disable_generation BEFORE UPDATE OF enabled ON bloc.realm_identity_provider
FOR EACH ROW EXECUTE FUNCTION bloc.broker_disable_generation();
REVOKE ALL ON FUNCTION bloc.broker_disable_generation() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE TABLE bloc.realm_primary_proof (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    kind text NOT NULL CHECK(kind IN ('password','broker')),
    observed_at timestamptz NOT NULL,
    password_verified_at timestamptz,
    credential_version bigint,
    provider_id uuid,
    link_id uuid,
    provider_generation bigint,
    upstream_auth_time timestamptz,
    interaction_id uuid,
    UNIQUE(realm_id,user_id,id),
    FOREIGN KEY(realm_id,interaction_id) REFERENCES bloc.oidc_interaction(realm_id,id) ON DELETE SET NULL (interaction_id),
    FOREIGN KEY(realm_id,user_id) REFERENCES bloc.realm_user(realm_id,id),
    FOREIGN KEY(realm_id,provider_id) REFERENCES bloc.realm_identity_provider(realm_id,id),
    CHECK (
        (kind='password' AND credential_version IS NOT NULL AND credential_version>0
            AND password_verified_at IS NOT NULL AND provider_id IS NULL AND link_id IS NULL
            AND provider_generation IS NULL AND upstream_auth_time IS NULL AND interaction_id IS NULL)
        OR (kind='broker' AND credential_version IS NULL AND password_verified_at IS NULL
            AND provider_id IS NOT NULL AND link_id IS NOT NULL AND provider_generation IS NOT NULL AND provider_generation>0)
    )
);
-- Keep the captured link incarnation after unlink, so that removal is immediately
-- visible to every consumer. A new link always has a new UUID.
CREATE INDEX primary_proof_source ON bloc.realm_primary_proof(realm_id,provider_id,link_id);
REVOKE ALL ON bloc.realm_primary_proof FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

ALTER TABLE bloc.realm_user_session ADD COLUMN primary_proof_id uuid,
    ALTER COLUMN password_verified_at DROP DEFAULT,
    ALTER COLUMN password_verified_at DROP NOT NULL,
    ALTER COLUMN credential_version DROP NOT NULL;
ALTER TABLE bloc.realm_mfa_flow ADD COLUMN primary_proof_id uuid,
    ALTER COLUMN password_verified_at DROP NOT NULL,
    ALTER COLUMN credential_version DROP NOT NULL;

-- The previous schema required real password evidence on every session. Reuse
-- the management UUID for its historical proof so no timestamp matching is needed.
INSERT INTO bloc.realm_primary_proof(id,realm_id,user_id,kind,observed_at,password_verified_at,credential_version)
SELECT id,realm_id,user_id,'password',password_verified_at,password_verified_at,credential_version
FROM bloc.realm_user_session;
UPDATE bloc.realm_user_session SET primary_proof_id=id;
ALTER TABLE bloc.realm_user_session ALTER COLUMN primary_proof_id SET NOT NULL,
    ADD FOREIGN KEY(realm_id,user_id,primary_proof_id) REFERENCES bloc.realm_primary_proof(realm_id,user_id,id);

-- Temporary pre-upgrade evidence has no source/purpose binding in the new model.
DO $$
DECLARE
    closed_flows bigint;
    closed_recovery_forms bigint;
    closed_recovery_links bigint;
BEGIN
    DELETE FROM bloc.realm_mfa_flow;
    GET DIAGNOSTICS closed_flows = ROW_COUNT;
    DELETE FROM bloc.realm_mfa_recovery_form;
    GET DIAGNOSTICS closed_recovery_forms = ROW_COUNT;
    DELETE FROM bloc.realm_mfa_recovery_link;
    GET DIAGNOSTICS closed_recovery_links = ROW_COUNT;
    RAISE NOTICE 'closed pre-upgrade realm MFA authority: flows=%, recovery_forms=%, recovery_links=%',
        closed_flows, closed_recovery_forms, closed_recovery_links;
END
$$;
ALTER TABLE bloc.realm_mfa_flow ALTER COLUMN primary_proof_id SET NOT NULL,
    ADD FOREIGN KEY(realm_id,user_id,primary_proof_id) REFERENCES bloc.realm_primary_proof(realm_id,user_id,id);
CREATE INDEX mfa_flow_primary ON bloc.realm_mfa_flow(primary_proof_id);
CREATE INDEX realm_session_primary ON bloc.realm_user_session(primary_proof_id);

CREATE FUNCTION bloc.realm_primary_live(r uuid,u uuid,proof uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,bloc,pg_temp AS $$
    SELECT EXISTS(
        SELECT FROM bloc.realm_primary_proof q
        JOIN bloc.realm t ON t.id=q.realm_id AND t.status='active'
        JOIN bloc.realm_user a ON (a.realm_id,a.id)=(q.realm_id,q.user_id) AND a.status='active'
        WHERE (q.realm_id,q.user_id,q.id)=(r,u,proof)
        AND CASE q.kind WHEN 'password' THEN EXISTS(
            SELECT FROM bloc.realm_user_credential c WHERE (c.realm_id,c.user_id,c.credential_version)=(r,u,q.credential_version)
        ) ELSE EXISTS(
            SELECT FROM bloc.realm_external_identity e JOIN bloc.realm_identity_provider p
            ON (p.realm_id,p.id)=(e.realm_id,e.provider_id)
            WHERE (e.realm_id,e.user_id,e.id,e.provider_id)=(r,u,q.link_id,q.provider_id)
              AND p.enabled AND p.revocation_generation=q.provider_generation
        ) END
    );
$$;
REVOKE ALL ON FUNCTION bloc.realm_primary_live(uuid,uuid,uuid) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.realm_password_proof(r uuid,u uuid,v bigint,at_time timestamptz)
RETURNS uuid LANGUAGE plpgsql SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE proof uuid;
BEGIN
    IF at_time IS NULL OR v IS NULL THEN RAISE EXCEPTION 'missing password evidence'; END IF;
    INSERT INTO bloc.realm_primary_proof(realm_id,user_id,kind,observed_at,password_verified_at,credential_version)
    VALUES(r,u,'password',at_time,at_time,v) RETURNING id INTO proof;
    RETURN proof;
END $$;
REVOKE ALL ON FUNCTION bloc.realm_password_proof(uuid,uuid,bigint,timestamptz) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE OR REPLACE FUNCTION bloc.mfa_session_seed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    SELECT factor_epoch INTO NEW.factor_epoch FROM bloc.realm_user_mfa_state WHERE realm_id=NEW.realm_id AND user_id=NEW.user_id;
    IF NEW.primary_proof_id IS NULL THEN
        NEW.primary_proof_id:=bloc.realm_password_proof(NEW.realm_id,NEW.user_id,NEW.credential_version,NEW.password_verified_at);
    END IF;
    RETURN NEW;
END $$;
CREATE FUNCTION bloc.mfa_flow_primary() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    IF NEW.primary_proof_id IS NULL AND NEW.parent_id IS NOT NULL THEN
        SELECT primary_proof_id INTO STRICT NEW.primary_proof_id FROM bloc.realm_mfa_flow
        WHERE id=NEW.parent_id AND realm_id=NEW.realm_id AND user_id=NEW.user_id;
    ELSIF NEW.primary_proof_id IS NULL THEN
        NEW.primary_proof_id:=bloc.realm_password_proof(NEW.realm_id,NEW.user_id,NEW.credential_version,NEW.password_verified_at);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER mfa_flow_primary BEFORE INSERT ON bloc.realm_mfa_flow FOR EACH ROW EXECUTE FUNCTION bloc.mfa_flow_primary();
REVOKE ALL ON FUNCTION bloc.mfa_flow_primary() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE OR REPLACE FUNCTION bloc.realm_account(r uuid,digest bytea,refresh boolean)
RETURNS TABLE(user_id text,session_id text,email text,display_name text,version bigint,credential_version bigint,phc text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;
BEGIN
    s:=bloc.realm_session(r,digest,refresh);
    RETURN QUERY SELECT u.id::text,s.id::text,u.email,u.display_name,u.version,c.credential_version,c.password_hash
    FROM bloc.realm_user u LEFT JOIN bloc.realm_user_credential c ON (c.realm_id,c.user_id)=(u.realm_id,u.id)
    WHERE u.realm_id=r AND u.id=s.user_id;
END $$;

CREATE OR REPLACE FUNCTION bloc.realm_session_pre_mfa(r uuid,digest bytea,refresh boolean) RETURNS bloc.realm_user_session LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session; p bloc.realm_authentication_settings; checked timestamptz;
BEGIN
 checked:=bloc.realm_lock();
 SELECT * INTO s FROM bloc.realm_user_session WHERE realm_id=r AND session_digest=digest;
 IF s.id IS NULL THEN RETURN NULL; END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF s.revoked_at IS NOT NULL OR s.expires_at<=checked OR s.created_at+make_interval(secs=>p.session_absolute_seconds)<=checked OR s.last_activity_at+make_interval(secs=>p.session_idle_seconds)<=checked
 OR NOT bloc.realm_primary_live(r,s.user_id,s.primary_proof_id) THEN
  UPDATE bloc.realm_user_session SET revoked_at=coalesce(revoked_at,checked) WHERE id=s.id;
  DELETE FROM bloc.realm_form_state WHERE session_id=s.id;
  RETURN NULL;
 END IF;
 IF refresh THEN
  UPDATE bloc.realm_user_session SET last_activity_at=greatest(last_activity_at,checked),expires_at=least(created_at+make_interval(secs=>p.session_absolute_seconds),checked+make_interval(secs=>p.session_idle_seconds)) WHERE id=s.id RETURNING * INTO s;
 END IF;
 RETURN s;
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_flow_snapshot_pre_recovery(r uuid,bearer bytea,browser bytea,token bytea) RETURNS TABLE(status text,authority bloc.realm_mfa_flow,now_seconds bigint,installation_id text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE f bloc.realm_mfa_flow;checked timestamptz;
BEGIN
 checked:=bloc.realm_lock();now_seconds:=floor(extract(epoch FROM checked))::bigint;SELECT security_id::text INTO installation_id FROM bloc.installation WHERE id=1;
 SELECT * INTO f FROM bloc.realm_mfa_flow WHERE realm_id=r AND bearer_digest=bearer;
 IF f.id IS NULL THEN status:='expired';RETURN NEXT;RETURN;END IF;
 IF f.browser_digest IS DISTINCT FROM browser OR (token IS NOT NULL AND f.csrf_token IS DISTINCT FROM token) THEN status:='csrf';RETURN NEXT;RETURN;END IF;
 IF f.consumed_at IS NOT NULL THEN status:='consumed';RETURN NEXT;RETURN;END IF;
 IF f.expires_at<=checked THEN status:='expired';RETURN NEXT;RETURN;END IF;
 IF NOT EXISTS(SELECT FROM bloc.realm_user u JOIN bloc.realm t ON t.id=u.realm_id JOIN bloc.realm_user_mfa_state m ON m.realm_id=u.realm_id AND m.user_id=u.id JOIN bloc.realm_authentication_settings p ON p.realm_id=u.realm_id WHERE u.realm_id=r AND u.id=f.user_id AND u.status='active' AND t.status='active' AND bloc.realm_primary_live(r,f.user_id,f.primary_proof_id) AND m.factor_epoch=f.factor_epoch AND p.version=f.policy_version AND u.version=f.user_version)
 OR (f.parent_id IS NOT NULL AND NOT EXISTS(SELECT FROM bloc.realm_mfa_flow parent WHERE parent.id=f.parent_id AND parent.consumed_at IS NULL AND parent.expires_at>checked AND parent.factor_epoch=f.factor_epoch AND parent.policy_version=f.policy_version AND parent.primary_proof_id=f.primary_proof_id)) THEN status:='stale';RETURN NEXT;RETURN;END IF;
 IF f.purpose='handoff' AND NOT EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation g WHERE g.id=f.recovery_generation_id AND g.realm_id=r AND g.user_id=f.user_id AND g.invalidated_at IS NULL AND g.acknowledged_at IS NULL) THEN status:='stale';RETURN NEXT;RETURN;END IF;
 IF f.session_id IS NOT NULL AND NOT EXISTS(SELECT FROM bloc.realm_user_session s WHERE s.id=f.session_id AND (bloc.realm_session(r,s.session_digest,false)).id IS NOT NULL) THEN status:='stale';RETURN NEXT;RETURN;END IF;
 status:='ok';authority:=f;RETURN NEXT;
END $$;

CREATE OR REPLACE FUNCTION bloc.realm_new_session(r uuid,u uuid,v bigint,digest bytea,browser bytea,token bytea,device text) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; p bloc.realm_authentication_settings; sid uuid;
BEGIN
 checked:=bloc.realm_lock(); SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 DELETE FROM bloc.realm_user_session WHERE id IN(SELECT expired.id FROM bloc.realm_user_session expired WHERE (expired.revoked_at IS NOT NULL OR expired.expires_at<=checked) AND NOT EXISTS(SELECT FROM bloc.realm_mfa_flow f WHERE f.session_id=expired.id) LIMIT 1000);
 IF (SELECT count(*) FROM bloc.realm_user_session)>=100000 THEN RAISE EXCEPTION 'capacity' USING ERRCODE='54000'; END IF;
 UPDATE bloc.realm_user_session SET revoked_at=checked WHERE id IN(SELECT id FROM bloc.realm_user_session WHERE realm_id=r AND user_id=u AND revoked_at IS NULL ORDER BY created_at DESC,id DESC OFFSET (p.session_limit-1));
 DELETE FROM bloc.realm_form_state f USING bloc.realm_user_session s WHERE f.session_id=s.id AND s.realm_id=r AND s.user_id=u AND s.revoked_at IS NOT NULL;
 INSERT INTO bloc.realm_user_session(realm_id,user_id,session_digest,credential_version,password_verified_at,created_at,last_activity_at,expires_at,device_label) VALUES(r,u,digest,v,checked,checked,checked,checked+make_interval(secs=>least(p.session_idle_seconds,p.session_absolute_seconds)),device) RETURNING id INTO sid;
 IF bloc.realm_form(r,'account',browser,digest,NULL,token) IS NULL THEN RAISE EXCEPTION 'form capacity' USING ERRCODE='54000'; END IF;
 RETURN sid;
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_issue_primary_session(r uuid,u uuid,proof uuid,epoch bigint,method text,factor uuid,digest bytea,browser bytea,token bytea,device text) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE p bloc.realm_authentication_settings;checked timestamptz;sid uuid; q bloc.realm_primary_proof;
BEGIN
 checked:=bloc.realm_lock();
 IF NOT bloc.realm_primary_live(r,u,proof) THEN RAISE EXCEPTION 'primary proof expired' USING ERRCODE='28000'; END IF;
 SELECT * INTO STRICT q FROM bloc.realm_primary_proof WHERE id=proof AND realm_id=r AND user_id=u;SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF (SELECT count(*) FROM bloc.realm_user_session)>=100000 THEN RAISE EXCEPTION 'capacity' USING ERRCODE='54000';END IF;
 UPDATE bloc.realm_user_session SET revoked_at=checked WHERE id IN(SELECT id FROM bloc.realm_user_session WHERE realm_id=r AND user_id=u AND revoked_at IS NULL ORDER BY created_at DESC,id DESC OFFSET (p.session_limit-1));
 DELETE FROM bloc.realm_form_state f USING bloc.realm_user_session s WHERE f.session_id=s.id AND s.realm_id=r AND s.user_id=u AND s.revoked_at IS NOT NULL;
 INSERT INTO bloc.realm_user_session(realm_id,user_id,session_digest,primary_proof_id,credential_version,created_at,last_activity_at,expires_at,device_label,factor_epoch,password_verified_at,mfa_method,mfa_factor_id,mfa_verified_at) VALUES(r,u,digest,q.id,q.credential_version,checked,checked,checked+make_interval(secs=>least(p.session_idle_seconds,p.session_absolute_seconds)),device,epoch,q.password_verified_at,method,factor,CASE WHEN method IS NULL THEN NULL ELSE checked END) RETURNING id INTO sid;
 IF bloc.realm_form(r,'account',browser,digest,NULL,token) IS NULL THEN RAISE EXCEPTION 'form capacity' USING ERRCODE='54000';END IF;RETURN sid;
END $$;

REVOKE ALL ON FUNCTION bloc.mfa_issue_primary_session(uuid,uuid,uuid,bigint,text,uuid,bytea,bytea,bytea,text) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE OR REPLACE FUNCTION bloc.mfa_verify_commit(r uuid,bearer bytea,browser bytea,token bytea,factor uuid,step bigint,verified boolean,new_session bytea,new_browser bytea,new_token bytea,device text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE snapshot record;f bloc.realm_mfa_flow;checked timestamptz;accepted boolean;
BEGIN
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,bearer,browser,token);IF snapshot.status<>'ok' THEN RETURN snapshot.status;END IF;f:=snapshot.authority;checked:=clock_timestamp();
 IF f.purpose NOT IN('login','reauthenticate') THEN RETURN 'authority';END IF;
 accepted:=verified AND step BETWEEN floor(extract(epoch FROM checked)/30)::bigint-1 AND floor(extract(epoch FROM checked)/30)::bigint+1 AND EXISTS(SELECT FROM bloc.realm_user_factor a JOIN bloc.realm_totp_factor t ON t.factor_id=a.id JOIN bloc.realm_authentication_settings p ON p.realm_id=a.realm_id WHERE a.id=factor AND a.realm_id=r AND a.user_id=f.user_id AND a.kind='totp' AND a.revoked_at IS NULL AND p.mfa_mode<>'disabled' AND 'totp'=ANY(p.mfa_allowed_methods) AND t.last_accepted_step<step);
 IF NOT coalesce(accepted,false) THEN
  UPDATE bloc.realm_mfa_flow SET failed_attempts=least(5,failed_attempts+1),consumed_at=CASE WHEN failed_attempts>=4 THEN checked ELSE consumed_at END WHERE id=f.id RETURNING * INTO f;
  RETURN CASE WHEN f.failed_attempts>=5 THEN 'limited' ELSE 'invalid' END;
 END IF;
 UPDATE bloc.realm_totp_factor SET last_accepted_step=step WHERE factor_id=factor;
 UPDATE bloc.realm_user_factor SET last_used_at=checked WHERE id=factor;
 IF f.purpose='reauthenticate' THEN
  UPDATE bloc.realm_mfa_flow SET proof_verified_at=checked,verified_method='totp',factor_id=factor WHERE id=f.id;RETURN 'reauthenticated';
 END IF;
 IF EXISTS(SELECT FROM bloc.realm_authentication_settings WHERE realm_id=r AND mfa_recovery_codes_enabled) AND EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation WHERE realm_id=r AND user_id=f.user_id AND invalidated_at IS NULL AND acknowledged_at IS NULL) THEN UPDATE bloc.realm_mfa_flow SET proof_verified_at=checked,verified_method='totp',factor_id=factor WHERE id=f.id;RETURN 'handoff_required';END IF;
 UPDATE bloc.realm_mfa_flow SET consumed_at=checked WHERE id=f.id;
 PERFORM bloc.mfa_issue_primary_session(r,f.user_id,f.primary_proof_id,f.factor_epoch,'totp',factor,new_session,new_browser,new_token,device);
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_sign_in','success',r,f.user_id,r,f.user_id,factor);
 RETURN 'ok';
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_complete_enrollment(f bloc.realm_mfa_flow,method text,factor uuid,generation_id uuid,digests bytea[],handoff_id uuid,handoff_envelope bytea,key_id uuid,new_bearer bytea,new_csrf bytea,new_session bytea,new_browser bytea,new_token bytea,device text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz;p bloc.realm_authentication_settings;parent_purpose text;epoch bigint;handoff boolean;n integer;
BEGIN
 checked:=clock_timestamp();SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=f.realm_id;SELECT purpose INTO parent_purpose FROM bloc.realm_mfa_flow WHERE id=f.parent_id;
 IF parent_purpose='recovery' THEN
  UPDATE bloc.realm_user_factor SET revoked_at=checked WHERE realm_id=f.realm_id AND user_id=f.user_id AND id<>factor AND revoked_at IS NULL;
  UPDATE bloc.realm_mfa_recovery_generation SET invalidated_at=coalesce(invalidated_at,checked) WHERE realm_id=f.realm_id AND user_id=f.user_id;
 END IF;
 UPDATE bloc.realm_user_mfa_state s SET factor_epoch=s.factor_epoch+1,updated_at=checked,preferred_factor_id=CASE WHEN EXISTS(SELECT FROM bloc.realm_user_factor a WHERE a.id=s.preferred_factor_id AND a.revoked_at IS NULL) THEN s.preferred_factor_id ELSE factor END WHERE s.realm_id=f.realm_id AND s.user_id=f.user_id RETURNING factor_epoch INTO epoch;
 UPDATE bloc.realm_mfa_flow SET consumed_at=coalesce(consumed_at,checked) WHERE realm_id=f.realm_id AND user_id=f.user_id;
 UPDATE bloc.realm_user_session SET revoked_at=checked WHERE realm_id=f.realm_id AND user_id=f.user_id AND revoked_at IS NULL;
 DELETE FROM bloc.realm_form_state WHERE session_id IN(SELECT id FROM bloc.realm_user_session WHERE realm_id=f.realm_id AND user_id=f.user_id);
 DELETE FROM bloc.realm_mfa_recovery_link WHERE realm_id=f.realm_id AND user_id=f.user_id;
 handoff:=p.mfa_recovery_codes_enabled AND NOT EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation WHERE realm_id=f.realm_id AND user_id=f.user_id AND invalidated_at IS NULL AND acknowledged_at IS NOT NULL);
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_factor_enroll','success',f.realm_id,f.user_id,f.realm_id,f.user_id,factor);
 IF handoff THEN
  PERFORM bloc.mfa_create_handoff(f,epoch,method,factor,generation_id,digests,handoff_id,handoff_envelope,key_id,new_bearer,new_csrf);
  RETURN 'handoff';
 END IF;
 PERFORM bloc.mfa_issue_primary_session(f.realm_id,f.user_id,f.primary_proof_id,epoch,method,factor,new_session,new_browser,new_token,device);
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_sign_in','success',f.realm_id,f.user_id,f.realm_id,f.user_id,factor);
 RETURN 'ok';
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_handoff_ack(r uuid,bearer bytea,browser bytea,token bytea,saved boolean,new_session bytea,new_browser bytea,new_token bytea,device text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE snapshot record;f bloc.realm_mfa_flow;checked timestamptz;
BEGIN
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,bearer,browser,token);IF snapshot.status<>'ok' THEN RETURN snapshot.status;END IF;f:=snapshot.authority;checked:=clock_timestamp();
 IF f.purpose<>'handoff' OR f.proof_verified_at IS NULL OR f.factor_id IS NULL OR f.verified_method IS NULL THEN RETURN 'authority';END IF;
 IF NOT saved THEN RETURN 'invalid';END IF;
 UPDATE bloc.realm_mfa_recovery_generation SET acknowledged_at=checked WHERE id=f.recovery_generation_id AND realm_id=r AND user_id=f.user_id AND invalidated_at IS NULL AND acknowledged_at IS NULL;IF NOT FOUND THEN RETURN 'stale';END IF;
 UPDATE bloc.realm_mfa_flow SET consumed_at=checked,payload_id=NULL WHERE id=f.id;DELETE FROM bloc.mfa_encrypted_payload WHERE id=f.payload_id;
 PERFORM bloc.mfa_issue_primary_session(r,f.user_id,f.primary_proof_id,f.factor_epoch,f.verified_method,f.factor_id,new_session,new_browser,new_token,device);
 UPDATE bloc.realm_user_session SET mfa_verified_at=f.proof_verified_at WHERE realm_id=r AND session_digest=new_session;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_sign_in','success',r,f.user_id,r,f.user_id,f.factor_id);
 RETURN 'ok';
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_replace_handoff(r uuid,bearer bytea,browser bytea,token bytea,generation_id uuid,digests bytea[],handoff_id uuid,handoff_envelope bytea,key_id uuid,key_generation bigint,new_bearer bytea,new_csrf bytea,new_session bytea,new_browser bytea,new_token bytea,device text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE snapshot record;f bloc.realm_mfa_flow;p bloc.realm_authentication_settings;c bloc.mfa_encryption_control;checked timestamptz;
BEGIN
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,bearer,browser,token);IF snapshot.status<>'ok' THEN RETURN snapshot.status;END IF;f:=snapshot.authority;checked:=clock_timestamp();
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF f.purpose NOT IN('handoff','login') OR f.proof_verified_at IS NULL OR f.factor_id IS NULL OR f.verified_method IS NULL OR NOT EXISTS(SELECT FROM bloc.realm_user_factor WHERE id=f.factor_id AND realm_id=r AND user_id=f.user_id AND revoked_at IS NULL AND kind=f.verified_method AND kind=ANY(p.mfa_allowed_methods)) THEN RETURN 'authority';END IF;
 IF f.purpose='login' AND (NOT p.mfa_recovery_codes_enabled OR NOT EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation WHERE realm_id=r AND user_id=f.user_id AND invalidated_at IS NULL AND acknowledged_at IS NULL)) THEN
  UPDATE bloc.realm_mfa_flow SET consumed_at=checked WHERE id=f.id;
  PERFORM bloc.mfa_issue_primary_session(r,f.user_id,f.primary_proof_id,f.factor_epoch,f.verified_method,f.factor_id,new_session,new_browser,new_token,device);
 UPDATE bloc.realm_user_session SET mfa_verified_at=f.proof_verified_at WHERE realm_id=r AND session_digest=new_session;
  INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_sign_in','success',r,f.user_id,r,f.user_id,f.factor_id);RETURN 'ok';
 END IF;
 IF NOT p.mfa_recovery_codes_enabled THEN RETURN 'authority';END IF;
 SELECT * INTO c FROM bloc.mfa_encryption_control WHERE id=1;IF c.generation<>key_generation OR c.active_key_id IS DISTINCT FROM key_id THEN RETURN 'key_conflict';END IF;
 UPDATE bloc.realm_mfa_flow SET consumed_at=checked,payload_id=NULL WHERE id=f.id OR parent_id=f.id;
 DELETE FROM bloc.mfa_encrypted_payload WHERE id=f.payload_id AND purpose=3;
 PERFORM bloc.mfa_create_handoff(f,f.factor_epoch,f.verified_method,f.factor_id,generation_id,digests,handoff_id,handoff_envelope,key_id,new_bearer,new_csrf);
 RETURN 'handoff';
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_webauthn_finish(r uuid,bearer bytea,browser bytea,token bytea,ceremony uuid,registration boolean,verified boolean,credential bytea,original bytea,updated bytea,transports text[],factor uuid,key_id uuid,key_generation bigint,generation_id uuid,digests bytea[],handoff_id uuid,handoff_envelope bytea,new_bearer bytea,new_csrf bytea,new_session bytea,new_browser bytea,new_token bytea,device text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE f bloc.realm_mfa_flow;child bloc.realm_mfa_flow;checked timestamptz;c bloc.mfa_encryption_control;target uuid;p bloc.realm_authentication_settings;
BEGIN
 f:=bloc.mfa_webauthn_parent(r,bearer,browser,token);IF NOT bloc.mfa_webauthn_eligible(f,registration) THEN RETURN 'stale';END IF;checked:=clock_timestamp();
 SELECT * INTO child FROM bloc.realm_mfa_flow WHERE id=ceremony AND realm_id=r AND user_id=f.user_id AND parent_id=f.id AND consumed_at IS NULL AND expires_at>checked AND purpose=CASE WHEN registration THEN 'webauthn_registration' ELSE 'webauthn_authentication' END;
 IF child.id IS NULL THEN RETURN 'stale';END IF;
 IF NOT coalesce(verified,false) THEN RETURN bloc.mfa_reject(child.id);END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF registration OR (f.purpose='login' AND p.mfa_recovery_codes_enabled AND EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation WHERE realm_id=r AND user_id=f.user_id AND invalidated_at IS NULL AND acknowledged_at IS NULL)) THEN
  SELECT * INTO c FROM bloc.mfa_encryption_control WHERE id=1;IF c.generation<>key_generation OR c.active_key_id IS DISTINCT FROM key_id THEN RETURN 'key_conflict';END IF;
 END IF;
 IF registration THEN
  IF EXISTS(SELECT FROM bloc.realm_webauthn_factor WHERE credential_id=credential) THEN RETURN bloc.mfa_reject(child.id);END IF;
  IF f.operation LIKE 'webauthn_replace:%' THEN target:=substring(f.operation FROM 18)::uuid;END IF;
  IF f.purpose<>'recovery' AND (SELECT count(*) FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=f.user_id AND kind='webauthn' AND revoked_at IS NULL)>=(CASE WHEN target IS NULL THEN 10 ELSE 11 END) THEN RETURN 'stale';END IF;
  IF target IS NOT NULL THEN UPDATE bloc.realm_user_factor SET revoked_at=checked WHERE realm_id=r AND user_id=f.user_id AND id=target AND revoked_at IS NULL;END IF;
  INSERT INTO bloc.realm_user_factor(id,realm_id,user_id,kind,label,last_used_at) VALUES(factor,r,f.user_id,'webauthn',child.label,checked);
  INSERT INTO bloc.realm_webauthn_factor(factor_id,realm_id,user_id,credential_id,public_credential,transports) VALUES(factor,r,f.user_id,credential,updated,transports);
  RETURN bloc.mfa_complete_enrollment(child,'webauthn',factor,generation_id,digests,handoff_id,handoff_envelope,key_id,new_bearer,new_csrf,new_session,new_browser,new_token,device);
 END IF;
 SELECT w.factor_id INTO factor FROM bloc.realm_webauthn_factor w JOIN bloc.realm_user_factor a ON a.id=w.factor_id WHERE w.realm_id=r AND w.user_id=f.user_id AND w.credential_id=credential AND a.revoked_at IS NULL AND w.public_credential=original;
 IF factor IS NULL THEN RETURN 'stale';END IF;
 UPDATE bloc.realm_webauthn_factor w SET public_credential=updated WHERE w.factor_id=factor;
 UPDATE bloc.realm_user_factor SET last_used_at=checked WHERE id=factor;
 UPDATE bloc.realm_mfa_flow SET consumed_at=checked WHERE id=child.id;
 IF f.purpose='reauthenticate' THEN UPDATE bloc.realm_mfa_flow SET proof_verified_at=checked,verified_method='webauthn',factor_id=factor WHERE id=f.id;RETURN 'reauthenticated';END IF;
 IF p.mfa_recovery_codes_enabled AND EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation WHERE realm_id=r AND user_id=f.user_id AND invalidated_at IS NULL AND acknowledged_at IS NULL) THEN
  PERFORM bloc.mfa_create_handoff(f,f.factor_epoch,'webauthn',factor,generation_id,digests,handoff_id,handoff_envelope,key_id,new_bearer,new_csrf);RETURN 'handoff';
 END IF;
 UPDATE bloc.realm_mfa_flow SET consumed_at=checked WHERE id=f.id OR parent_id=f.id;
 PERFORM bloc.mfa_issue_primary_session(r,f.user_id,f.primary_proof_id,f.factor_epoch,'webauthn',factor,new_session,new_browser,new_token,device);
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_sign_in','success',r,f.user_id,r,f.user_id,factor);RETURN 'ok';
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_account_remove(r uuid,bearer bytea,browser bytea,token bytea,session bytea,expected bigint,target uuid,confirmed boolean,new_session bytea,new_browser bytea,new_token bytea,device text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE snapshot record;f bloc.realm_mfa_flow;s bloc.realm_user_session;p bloc.realm_authentication_settings;checked timestamptz;remaining bigint;eligible bigint;epoch bigint;method text;factor uuid;factor_at timestamptz;
BEGIN
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,bearer,browser,token);IF snapshot.status<>'ok' THEN RETURN snapshot.status;END IF;f:=snapshot.authority;checked:=clock_timestamp();s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL OR s.id IS DISTINCT FROM f.session_id OR f.operation IS DISTINCT FROM 'factor_remove:'||target::text THEN RETURN 'stale';END IF;
 IF f.factor_epoch<>expected THEN RETURN 'stale';END IF;
 IF NOT EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=f.user_id AND id=target AND revoked_at IS NULL) THEN RETURN 'missing';END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 SELECT count(*),count(*) FILTER(WHERE kind=ANY(p.mfa_allowed_methods)) INTO remaining,eligible FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=f.user_id AND revoked_at IS NULL AND id<>target;
 IF p.mfa_mode='required' AND eligible=0 THEN RETURN 'required';END IF;
 IF p.mfa_mode<>'disabled' AND remaining>0 AND eligible=0 THEN RETURN 'required';END IF;
 IF remaining=0 AND p.mfa_mode='optional' AND NOT confirmed THEN RETURN 'confirm';END IF;
 IF p.mfa_mode<>'disabled' AND remaining>0 THEN
  IF f.factor_id<>target THEN method:=f.verified_method;factor:=f.factor_id;factor_at:=f.proof_verified_at;
  ELSIF EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=s.user_id AND id=s.mfa_factor_id AND id<>target AND revoked_at IS NULL AND kind=ANY(p.mfa_allowed_methods)) THEN method:=s.mfa_method;factor:=s.mfa_factor_id;factor_at:=s.mfa_verified_at;END IF;
  IF factor IS NULL THEN RETURN 'remaining_factor';END IF;
 END IF;
 f:=bloc.mfa_take_proof(r,session,browser,'factor_remove:'||target::text,f.id);IF f.id IS NULL THEN RETURN 'stale';END IF;
 UPDATE bloc.realm_user_factor SET revoked_at=checked WHERE id=target;
 UPDATE bloc.realm_user_mfa_state m SET factor_epoch=m.factor_epoch+1,preferred_factor_id=CASE WHEN m.preferred_factor_id=target THEN NULL ELSE m.preferred_factor_id END,updated_at=checked WHERE realm_id=r AND user_id=f.user_id RETURNING factor_epoch INTO epoch;
 UPDATE bloc.realm_user_session SET revoked_at=coalesce(revoked_at,checked) WHERE realm_id=r AND user_id=f.user_id;
 DELETE FROM bloc.realm_form_state WHERE session_id IN(SELECT id FROM bloc.realm_user_session WHERE realm_id=r AND user_id=f.user_id);
 UPDATE bloc.realm_mfa_flow SET consumed_at=coalesce(consumed_at,checked) WHERE realm_id=r AND user_id=f.user_id;
 DELETE FROM bloc.realm_mfa_recovery_link WHERE realm_id=r AND user_id=f.user_id;
 IF remaining=0 THEN UPDATE bloc.realm_mfa_recovery_generation SET invalidated_at=coalesce(invalidated_at,checked) WHERE realm_id=r AND user_id=f.user_id;END IF;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id,mfa_factor_id) VALUES(1,'realm_mfa_factor_remove','success',r,f.user_id,r,f.user_id,target);
 PERFORM bloc.mfa_issue_primary_session(r,f.user_id,f.primary_proof_id,epoch,method,factor,new_session,new_browser,new_token,device);
 UPDATE bloc.realm_user_session SET mfa_verified_at=CASE WHEN method IS NULL THEN NULL ELSE factor_at END WHERE realm_id=r AND session_digest=new_session;
 RETURN 'ok';
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_create_handoff(f bloc.realm_mfa_flow,epoch bigint,method text,factor uuid,generation_id uuid,digests bytea[],handoff_id uuid,handoff_envelope bytea,key_id uuid,new_bearer bytea,new_csrf bytea) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz;n integer;
BEGIN
 checked:=clock_timestamp();
 IF NOT bloc.mfa_flow_capacity(f.realm_id,f.user_id,true) THEN RAISE EXCEPTION 'MFA flow capacity' USING ERRCODE='54000';END IF;
 IF cardinality(digests) IS DISTINCT FROM 10 OR EXISTS(SELECT FROM unnest(digests) digest WHERE octet_length(digest)<>32 OR digest IS NULL) THEN RAISE EXCEPTION 'invalid recovery generation';END IF;
 UPDATE bloc.realm_mfa_recovery_generation SET invalidated_at=coalesce(invalidated_at,checked) WHERE realm_id=f.realm_id AND user_id=f.user_id;
 INSERT INTO bloc.realm_mfa_recovery_generation(id,realm_id,user_id) VALUES(generation_id,f.realm_id,f.user_id);
 FOR n IN 1..10 LOOP INSERT INTO bloc.realm_mfa_recovery_code(generation_id,ordinal,code_digest) VALUES(generation_id,n,digests[n]);END LOOP;
 INSERT INTO bloc.mfa_encrypted_payload(id,realm_id,user_id,purpose,encryption_key_id,encrypted_payload) VALUES(handoff_id,f.realm_id,f.user_id,3,key_id,handoff_envelope);
 INSERT INTO bloc.realm_mfa_flow(id,realm_id,user_id,bearer_digest,browser_digest,purpose,primary_proof_id,credential_version,factor_epoch,policy_version,user_version,password_verified_at,factor_id,csrf_token,payload_id,created_at,expires_at,proof_verified_at,verified_method,recovery_generation_id)
 VALUES(handoff_id,f.realm_id,f.user_id,new_bearer,f.browser_digest,'handoff',f.primary_proof_id,f.credential_version,epoch,f.policy_version,f.user_version,f.password_verified_at,factor,new_csrf,handoff_id,checked,f.expires_at,coalesce(f.proof_verified_at,checked),method,generation_id);
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id) VALUES(1,'realm_mfa_code_issue','success',f.realm_id,f.user_id,f.realm_id,f.user_id);
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_code_recover(r uuid,bearer bytea,browser bytea,token bytea,generation uuid,digest bytea,new_bearer bytea,new_csrf bytea) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE snapshot record;f bloc.realm_mfa_flow;checked timestamptz;p bloc.realm_authentication_settings;
BEGIN
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,bearer,browser,token);IF snapshot.status<>'ok' THEN RETURN snapshot.status;END IF;f:=snapshot.authority;checked:=clock_timestamp();
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF f.purpose NOT IN('login','reauthenticate') OR p.mfa_mode='disabled' OR NOT p.mfa_recovery_codes_enabled THEN RETURN 'stale';END IF;
 UPDATE bloc.realm_mfa_recovery_code c SET consumed_at=checked WHERE c.generation_id=generation AND c.code_digest=digest AND c.consumed_at IS NULL AND EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation g WHERE g.id=c.generation_id AND g.realm_id=r AND g.user_id=f.user_id AND g.invalidated_at IS NULL AND g.acknowledged_at IS NOT NULL);
 IF NOT FOUND THEN RETURN bloc.mfa_reject(f.id);END IF;
 UPDATE bloc.realm_mfa_flow SET consumed_at=coalesce(consumed_at,checked) WHERE realm_id=r AND user_id=f.user_id;
 UPDATE bloc.realm_user_session SET revoked_at=checked WHERE realm_id=r AND user_id=f.user_id AND revoked_at IS NULL;
 DELETE FROM bloc.realm_form_state WHERE session_id IN(SELECT id FROM bloc.realm_user_session WHERE realm_id=r AND user_id=f.user_id);
 IF NOT bloc.mfa_flow_capacity(r,f.user_id,true) THEN RAISE EXCEPTION 'capacity' USING ERRCODE='54000';END IF;
 INSERT INTO bloc.realm_mfa_flow(realm_id,user_id,bearer_digest,browser_digest,purpose,primary_proof_id,credential_version,factor_epoch,policy_version,user_version,password_verified_at,csrf_token,created_at,expires_at)
 VALUES(r,f.user_id,new_bearer,browser,'recovery',f.primary_proof_id,f.credential_version,f.factor_epoch,f.policy_version,f.user_version,f.password_verified_at,new_csrf,checked,least(f.expires_at,checked+make_interval(secs=>p.mfa_flow_ttl_seconds)));
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id) VALUES(1,'realm_mfa_code_consume','success',r,f.user_id,r,f.user_id);
 RETURN 'ok';
END $$;

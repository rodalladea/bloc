ALTER TABLE bloc.realm_broker_attempt ADD COLUMN owner_proof_id uuid REFERENCES bloc.realm_primary_proof(id);
CREATE UNIQUE INDEX broker_owner_proof ON bloc.realm_broker_attempt(owner_proof_id) WHERE owner_proof_id IS NOT NULL;

-- The independent provider may authenticate only an existing owner. The parent
-- holds the requested link and its original browser and downstream interaction.
ALTER TABLE bloc.realm_broker_attempt ADD CONSTRAINT broker_attempt_realm_key UNIQUE(realm_id,id),
    ADD COLUMN parent_attempt_id uuid,
    ADD FOREIGN KEY(realm_id,parent_attempt_id) REFERENCES bloc.realm_broker_attempt(realm_id,id) ON DELETE CASCADE;
CREATE INDEX broker_parent ON bloc.realm_broker_attempt(realm_id,parent_attempt_id) WHERE parent_attempt_id IS NOT NULL;

CREATE FUNCTION bloc.broker_start_scoped(r uuid,p uuid,v bigint,browser bytea,csrf bytea,requested_state bytea,nonce bytea,
    envelope bytea,interaction uuid,interaction_browser bytea,session bytea,response_issuer boolean,parent_id uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE parent bloc.realm_broker_attempt; outcome text;
BEGIN
    IF parent_id IS NOT NULL THEN
        parent:=bloc.broker_live(r,parent_id,browser);
        IF parent.id IS NULL OR parent.stage<>'awaiting_decision' OR parent.provider_id=p OR parent.parent_attempt_id IS NOT NULL
            OR parent.purpose<>'sign_in' OR interaction IS NOT NULL OR session IS NOT NULL THEN RETURN 'invalid'; END IF;
    END IF;
    outcome:=bloc.broker_start(r,p,v,browser,csrf,requested_state,nonce,envelope,interaction,interaction_browser,session,response_issuer);
    IF parent.id IS NOT NULL AND outcome='ok' THEN
        UPDATE bloc.realm_broker_attempt SET parent_attempt_id=parent.id,require_fresh=true,expires_at=least(expires_at,parent.expires_at)
        WHERE state_digest=requested_state;
        RETURN 'ok_fresh';
    END IF;
    RETURN outcome;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_start_scoped(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid)
FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_start_scoped(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid) TO bloc_runtime;

CREATE FUNCTION bloc.broker_owner_choices(r uuid,id uuid,browser bytea) RETURNS SETOF bloc.realm_identity_provider
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,id,browser);
    IF a.id IS NULL OR a.parent_attempt_id IS NOT NULL OR a.stage<>'awaiting_decision' THEN RETURN; END IF;
    RETURN QUERY SELECT p.* FROM bloc.broker_choices(r,NULL) p WHERE p.id<>a.provider_id ORDER BY p.display_name,p.id;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_owner_choices(uuid,uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_owner_choices(uuid,uuid,bytea) TO bloc_runtime;

-- An unknown subject cannot inherit an earlier user's identity on reactivation.
ALTER TABLE bloc.realm_user ADD COLUMN authentication_changed_at timestamptz NOT NULL DEFAULT '-infinity';
CREATE FUNCTION bloc.broker_user_lifecycle() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN NEW.authentication_changed_at:=clock_timestamp(); END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER broker_user_lifecycle BEFORE UPDATE OF status ON bloc.realm_user FOR EACH ROW EXECUTE FUNCTION bloc.broker_user_lifecycle();
REVOKE ALL ON FUNCTION bloc.broker_user_lifecycle() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.broker_primary_login(a bloc.realm_broker_attempt, identity bloc.realm_external_identity,
    bearer bytea, account_browser bytea, new_token bytea, device text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; proof uuid; epoch bigint; policy bloc.realm_authentication_settings; u bloc.realm_user; factors boolean;
BEGIN
    checked:=bloc.realm_lock();
    SELECT * INTO STRICT u FROM bloc.realm_user WHERE realm_id=a.realm_id AND id=identity.user_id;
    IF u.status<>'active' OR u.authentication_changed_at>=a.created_at THEN RETURN 'stale'; END IF;
    SELECT * INTO STRICT policy FROM bloc.realm_authentication_settings WHERE realm_id=a.realm_id;
    SELECT factor_epoch INTO STRICT epoch FROM bloc.realm_user_mfa_state WHERE realm_id=a.realm_id AND user_id=u.id;
    SELECT EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=a.realm_id AND user_id=u.id AND revoked_at IS NULL) INTO factors;
    INSERT INTO bloc.realm_primary_proof(realm_id,user_id,kind,observed_at,provider_id,provider_generation,link_id,upstream_auth_time,interaction_id)
    SELECT a.realm_id,u.id,'broker',checked,p.id,p.revocation_generation,identity.id,a.upstream_auth_time,a.interaction_id
    FROM bloc.realm_identity_provider p WHERE p.realm_id=a.realm_id AND p.id=a.provider_id AND p.version=a.provider_version AND p.enabled
    RETURNING id INTO STRICT proof;

    IF policy.mfa_mode='disabled' OR (policy.mfa_mode='optional' AND NOT factors) THEN
        PERFORM bloc.mfa_issue_primary_session(a.realm_id,u.id,proof,epoch,NULL,NULL,bearer,account_browser,new_token,device);
        INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id)
        VALUES(1,'broker_primary_sign_in','success',a.realm_id,u.id,a.realm_id,u.id);
        RETURN 'session';
    END IF;
    IF NOT bloc.mfa_flow_capacity(a.realm_id,u.id,true) THEN RAISE EXCEPTION 'MFA flow capacity' USING ERRCODE='54000'; END IF;
    INSERT INTO bloc.realm_mfa_flow(realm_id,user_id,bearer_digest,browser_digest,purpose,primary_proof_id,
        factor_epoch,policy_version,user_version,csrf_token,created_at,expires_at)
    VALUES(a.realm_id,u.id,bearer,a.browser_digest,CASE WHEN factors THEN 'login' ELSE 'initial_enrollment' END,
        proof,epoch,policy.version,u.version,new_token,checked,checked+make_interval(secs=>policy.mfa_flow_ttl_seconds));
    RETURN 'mfa';
END $$;
REVOKE ALL ON FUNCTION bloc.broker_primary_login(bloc.realm_broker_attempt,bloc.realm_external_identity,bytea,bytea,bytea,text)
FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.broker_sign_in(r uuid,id uuid,browser bytea,token bytea,owner_session bytea,confirm boolean,
    bearer bytea,account_browser bytea,new_token bytea,device text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt; s bloc.realm_user_session; identity bloc.realm_external_identity; outcome text; parent bloc.realm_broker_attempt; proof uuid;
BEGIN
    a:=bloc.broker_live(r,id,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' OR a.purpose<>'sign_in' THEN RETURN 'stale'; END IF;
    IF NOT coalesce(bloc.realm_form_valid(r,'anonymous',browser,token,NULL,NULL),false) THEN RETURN 'csrf'; END IF;
    IF a.parent_attempt_id IS NOT NULL THEN
        parent:=bloc.broker_live(r,a.parent_attempt_id,browser);
        IF confirm OR parent.id IS NULL OR parent.stage<>'awaiting_decision' OR parent.provider_id=a.provider_id OR
           a.upstream_auth_time IS NULL OR a.upstream_auth_time<date_trunc('second',a.created_at) THEN RETURN 'proof'; END IF;
        SELECT * INTO identity FROM bloc.realm_external_identity e WHERE e.realm_id=r AND e.provider_id=a.provider_id AND e.subject=a.subject;
        IF identity.id IS NULL THEN RETURN 'proof'; END IF;
        outcome:=bloc.broker_primary_login(a,identity,bearer,account_browser,new_token,device);
        IF outcome='mfa' THEN
            SELECT primary_proof_id INTO STRICT proof FROM bloc.realm_mfa_flow WHERE realm_id=r AND bearer_digest=bearer;
        ELSIF outcome='session' THEN
            SELECT primary_proof_id INTO STRICT proof FROM bloc.realm_user_session WHERE realm_id=r AND session_digest=bearer;
        ELSE RETURN outcome; END IF;
        UPDATE bloc.realm_broker_attempt SET owner_proof_id=proof WHERE realm_broker_attempt.id=parent.id;
        DELETE FROM bloc.realm_broker_attempt WHERE realm_broker_attempt.id=a.id;
        RETURN outcome;
    END IF;
    IF confirm THEN
        s:=bloc.realm_session(r,owner_session,false);
        IF s.id IS NULL OR a.owner_proof_id IS DISTINCT FROM s.primary_proof_id OR NOT EXISTS(
            SELECT FROM bloc.realm_primary_proof q WHERE q.id=s.primary_proof_id AND q.observed_at>=a.created_at
            AND q.observed_at>=clock_timestamp()-interval '5 minutes' AND q.provider_id IS DISTINCT FROM a.provider_id
        ) THEN RETURN 'proof'; END IF;
    END IF;
    identity:=bloc.broker_resolve_identity(a,s.user_id);
    IF identity.id IS NULL THEN RETURN CASE WHEN confirm THEN 'conflict' ELSE 'prove' END; END IF;
    outcome:=bloc.broker_primary_login(a,identity,bearer,account_browser,new_token,device);
    IF outcome IN ('session','mfa') THEN DELETE FROM bloc.realm_broker_attempt b WHERE b.id=a.id; END IF;
    RETURN outcome;
END $$;

CREATE FUNCTION bloc.broker_verify_owner_password(r uuid,id uuid,browser bytea,csrf bytea,target uuid,credential bigint,
    user_version bigint,bearer bytea,account_browser bytea,new_token bytea,device text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt; outcome text; proof uuid;
BEGIN
    a:=bloc.broker_live(r,id,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' OR a.purpose<>'sign_in' OR a.parent_attempt_id IS NOT NULL THEN RETURN 'stale'; END IF;
    outcome:=bloc.realm_commit(r,'login',NULL,browser,csrf,NULL,target,credential,user_version,ARRAY[device],bearer,account_browser,new_token);
    IF outcome='ok' THEN
        SELECT primary_proof_id INTO STRICT proof FROM bloc.realm_user_session WHERE realm_id=r AND user_id=target AND session_digest=bearer;
    ELSIF outcome='mfa' THEN
        SELECT primary_proof_id INTO STRICT proof FROM bloc.realm_mfa_flow WHERE realm_id=r AND user_id=target AND bearer_digest=bearer;
    ELSE RETURN outcome; END IF;
    UPDATE bloc.realm_broker_attempt SET owner_proof_id=proof WHERE realm_broker_attempt.id=a.id;
    RETURN outcome;
END $$;

CREATE FUNCTION bloc.broker_session_continuation(r uuid,digest bytea,original_browser bytea)
RETURNS TABLE(kind text,target text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session; a uuid; q bloc.realm_primary_proof;
BEGIN
    s:=bloc.realm_session(r,digest,false); IF s.id IS NULL THEN RETURN; END IF;
    SELECT * INTO STRICT q FROM bloc.realm_primary_proof WHERE id=s.primary_proof_id;
    SELECT id INTO a FROM bloc.realm_broker_attempt WHERE realm_id=r AND owner_proof_id=q.id AND browser_digest=original_browser;
    IF a IS NOT NULL AND (bloc.broker_live(r,a,original_browser)).id IS NOT NULL THEN RETURN QUERY SELECT 'owner'::text,a::text; RETURN; END IF;
    IF q.kind='broker' THEN
        IF EXISTS(SELECT FROM bloc.oidc_interaction WHERE id=q.interaction_id AND realm_id=r AND status='pending') THEN
            RETURN QUERY SELECT 'interaction'::text,q.interaction_id::text;
        ELSE RETURN QUERY SELECT 'account'::text,NULL::text; END IF;
    END IF;
END $$;

CREATE FUNCTION bloc.broker_owner_target(r uuid,id uuid,browser bytea,session bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt; s bloc.realm_user_session;
BEGIN
    a:=bloc.broker_live(r,id,browser); IF a.owner_proof_id IS NULL THEN RETURN NULL; END IF;
    s:=bloc.realm_session(r,session,false); IF s.id IS NULL OR s.primary_proof_id<>a.owner_proof_id THEN RETURN NULL; END IF;
    RETURN (SELECT email FROM bloc.realm_user WHERE realm_id=r AND bloc.realm_user.id=s.user_id);
END $$;
REVOKE ALL ON FUNCTION bloc.broker_sign_in(uuid,uuid,bytea,bytea,bytea,boolean,bytea,bytea,bytea,text),
    bloc.broker_verify_owner_password(uuid,uuid,bytea,bytea,uuid,bigint,bigint,bytea,bytea,bytea,text),
    bloc.broker_owner_target(uuid,uuid,bytea,bytea),bloc.broker_session_continuation(uuid,bytea,bytea)
FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_sign_in(uuid,uuid,bytea,bytea,bytea,boolean,bytea,bytea,bytea,text),
    bloc.broker_verify_owner_password(uuid,uuid,bytea,bytea,uuid,bigint,bigint,bytea,bytea,bytea,text),
    bloc.broker_owner_target(uuid,uuid,bytea,bytea),bloc.broker_session_continuation(uuid,bytea,bytea) TO bloc_runtime;

CREATE OR REPLACE FUNCTION bloc.broker_owner_view(r uuid,attempt uuid,browser bytea)
RETURNS TABLE(label text, disposition text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' THEN RETURN; END IF;
    RETURN QUERY SELECT p.display_name,
        CASE WHEN a.parent_attempt_id IS NOT NULL THEN 'continue' WHEN a.purpose='link' THEN 'confirm'
        WHEN EXISTS(SELECT FROM bloc.realm_external_identity e WHERE e.realm_id=r AND e.provider_id=p.id AND e.subject=a.subject)
            OR (p.first_login_mode='create_on_first_login' AND a.verified_email IS NOT NULL
                AND NOT EXISTS(SELECT FROM bloc.realm_user WHERE realm_id=r AND email=a.verified_email)) THEN 'continue'
        ELSE 'prove' END
    FROM bloc.realm_identity_provider p WHERE p.realm_id=r AND p.id=a.provider_id;
END $$;

-- Retire primary evidence only after all its guarded consumers have expired.
ALTER FUNCTION bloc.maintain_access() RENAME TO maintain_access_before_broker;
REVOKE ALL ON FUNCTION bloc.maintain_access_before_broker() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.maintain_access() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE total integer; affected integer;
BEGIN
    total:=bloc.maintain_access_before_broker();
    DELETE FROM bloc.realm_broker_attempt WHERE id IN (
        SELECT id FROM bloc.realm_broker_attempt WHERE expires_at<=clock_timestamp() ORDER BY expires_at,id LIMIT 100
    );
    GET DIAGNOSTICS affected=ROW_COUNT; total:=total+affected;
    DELETE FROM bloc.realm_primary_proof WHERE id IN (
        SELECT q.id FROM bloc.realm_primary_proof q
        WHERE NOT EXISTS(SELECT FROM bloc.realm_user_session s WHERE s.primary_proof_id=q.id)
          AND NOT EXISTS(SELECT FROM bloc.realm_mfa_flow f WHERE f.primary_proof_id=q.id)
          AND NOT EXISTS(SELECT FROM bloc.realm_broker_attempt a WHERE a.owner_proof_id=q.id)
        ORDER BY q.observed_at,q.id LIMIT 100
    );
    GET DIAGNOSTICS affected=ROW_COUNT; RETURN total+affected;
END $$;
CREATE INDEX broker_proof_age ON bloc.realm_primary_proof(observed_at,id);
REVOKE ALL ON FUNCTION bloc.maintain_access() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.maintain_access() TO bloc_maintenance;

CREATE OR REPLACE FUNCTION bloc.mfa_account_reauthenticate(r uuid,session bytea,browser bytea,token bytea,expected bigint,op text,new_bearer bytea,new_csrf bytea) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;p bloc.realm_authentication_settings;u bloc.realm_user;checked timestamptz;need_factor boolean;
BEGIN
 checked:=bloc.realm_lock();s:=bloc.realm_session(r,session,false);IF s.id IS NULL THEN RETURN 'authority';END IF;
 IF NOT coalesce(bloc.realm_form_valid(r,'account',browser,token,session,NULL),false) THEN RETURN 'csrf';END IF;
 IF expected IS NULL OR NOT EXISTS(SELECT FROM bloc.realm_user_credential c WHERE c.realm_id=r AND c.user_id=s.user_id AND c.credential_version=expected) THEN RETURN 'stale';END IF;
 IF NOT bloc.mfa_account_operation(r,s.user_id,op) THEN RETURN 'missing';END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;SELECT * INTO u FROM bloc.realm_user WHERE realm_id=r AND id=s.user_id;
 need_factor:=p.mfa_mode<>'disabled' AND EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=s.user_id AND revoked_at IS NULL);
 IF need_factor AND NOT EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=s.user_id AND revoked_at IS NULL AND kind=ANY(p.mfa_allowed_methods)) THEN RETURN 'authority';END IF;
 IF NOT bloc.mfa_flow_capacity(r,s.user_id,true) THEN RAISE EXCEPTION 'capacity' USING ERRCODE='54000';END IF;
 INSERT INTO bloc.realm_mfa_flow(realm_id,user_id,bearer_digest,browser_digest,purpose,operation,credential_version,factor_epoch,policy_version,user_version,password_verified_at,session_id,csrf_token,created_at,expires_at,proof_verified_at)
 VALUES(r,s.user_id,new_bearer,browser,'reauthenticate',op,expected,s.factor_epoch,p.version,u.version,checked,s.id,new_csrf,checked,least(s.expires_at,checked+make_interval(secs=>least(300,p.mfa_flow_ttl_seconds))),CASE WHEN need_factor THEN NULL ELSE checked END);
 RETURN CASE WHEN need_factor THEN 'mfa' ELSE 'ok' END;
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_take_proof(r uuid,session_digest bytea,browser_digest bytea,operation text,expected_flow uuid DEFAULT NULL) RETURNS bloc.realm_mfa_flow LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;f bloc.realm_mfa_flow;snapshot record;p bloc.realm_authentication_settings;checked timestamptz;
BEGIN
 checked:=bloc.realm_lock();s:=bloc.realm_session(r,session_digest,false);IF s.id IS NULL THEN RETURN NULL;END IF;
 SELECT q.* INTO f FROM bloc.realm_mfa_flow q WHERE q.realm_id=r AND q.user_id=s.user_id AND q.session_id=s.id AND q.browser_digest=mfa_take_proof.browser_digest AND q.operation=mfa_take_proof.operation AND q.purpose='reauthenticate' AND q.consumed_at IS NULL ORDER BY q.created_at DESC,q.id DESC LIMIT 1;
 IF f.id IS NULL OR (expected_flow IS NOT NULL AND f.id<>expected_flow) THEN RETURN NULL;END IF;
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,f.bearer_digest,browser_digest,NULL);IF snapshot.status<>'ok' THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT FROM bloc.realm_primary_proof q WHERE q.id=f.primary_proof_id AND q.observed_at BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp() AND (q.kind='password' OR q.upstream_auth_time BETWEEN date_trunc('second',f.created_at)-interval '5 minutes' AND clock_timestamp())) OR f.proof_verified_at IS NULL OR f.proof_verified_at<checked-interval '5 minutes' OR f.proof_verified_at>checked OR NOT bloc.mfa_account_operation(r,s.user_id,operation) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF p.mfa_mode<>'disabled' AND EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=s.user_id AND revoked_at IS NULL) AND NOT EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=s.user_id AND id=f.factor_id AND kind=f.verified_method AND kind=ANY(p.mfa_allowed_methods) AND revoked_at IS NULL) THEN RETURN NULL;END IF;
 UPDATE bloc.realm_mfa_flow SET consumed_at=checked WHERE id=f.id;RETURN f;
END $$;

CREATE OR REPLACE FUNCTION bloc.mfa_account_continue(r uuid,bearer bytea,browser bytea) RETURNS TABLE(status text,operation text,epoch bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE snapshot record;f bloc.realm_mfa_flow;
BEGIN
 SELECT * INTO snapshot FROM bloc.mfa_flow_snapshot(r,bearer,browser,NULL);status:=snapshot.status;
 IF status='ok' THEN f:=snapshot.authority;IF f.purpose<>'reauthenticate' OR f.proof_verified_at IS NULL OR NOT EXISTS(SELECT FROM bloc.realm_primary_proof q WHERE q.id=f.primary_proof_id AND q.observed_at BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp() AND (q.kind='password' OR q.upstream_auth_time BETWEEN date_trunc('second',f.created_at)-interval '5 minutes' AND clock_timestamp())) OR f.proof_verified_at<clock_timestamp()-interval '5 minutes' OR NOT bloc.mfa_account_operation(r,f.user_id,f.operation) THEN status:='stale';ELSE operation:=f.operation;epoch:=f.factor_epoch;END IF;END IF;RETURN NEXT;
END $$;

CREATE OR REPLACE FUNCTION bloc.realm_commit(r uuid,operation text,session bytea,browser bytea,token bytea,link bytea,target uuid,expected bigint,policy bigint,values_text text[],new_session bytea,new_browser bytea,new_token bytea) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;p bloc.realm_authentication_settings;f bloc.realm_mfa_flow;v bigint;checked timestamptz;sid uuid;
BEGIN
 IF operation<>'password' THEN RETURN bloc.realm_commit_pre_mfa_recovery(r,operation,session,browser,token,link,target,expected,policy,values_text,new_session,new_browser,new_token);END IF;
 checked:=bloc.realm_lock();s:=bloc.realm_session(r,session,false);IF s.id IS NULL THEN RETURN 'authority';END IF;
 IF NOT coalesce(bloc.realm_form_valid(r,'account',browser,token,session,NULL),false) THEN RETURN 'csrf';END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 IF expected IS NULL OR NOT EXISTS(SELECT FROM bloc.realm_user_credential c WHERE c.realm_id=r AND c.user_id=s.user_id AND c.credential_version=expected) THEN RETURN 'authority';END IF;IF p.version<>policy THEN RETURN 'policy';END IF;
 IF p.mfa_mode='disabled' OR NOT EXISTS(SELECT FROM bloc.realm_user_factor WHERE realm_id=r AND user_id=s.user_id AND revoked_at IS NULL) THEN RETURN bloc.realm_commit_pre_mfa_recovery(r,operation,session,browser,token,link,target,expected,policy,values_text,new_session,new_browser,new_token);END IF;
 f:=bloc.mfa_take_proof(r,session,browser,'password');IF f.id IS NULL THEN RETURN 'mfa_required';END IF;
 PERFORM bloc.realm_invalidate(r,s.user_id);
 UPDATE bloc.realm_user_credential SET password_hash=values_text[1],credential_version=credential_version+1,password_changed_at=checked WHERE realm_id=r AND user_id=s.user_id RETURNING credential_version INTO v;
 sid:=bloc.mfa_issue_session(r,s.user_id,v,s.factor_epoch,checked,f.verified_method,f.factor_id,new_session,new_browser,new_token,values_text[2]);
 UPDATE bloc.realm_user_session SET mfa_verified_at=f.proof_verified_at WHERE id=sid;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id) VALUES(1,'realm_password_change','success',r,s.user_id,r,s.user_id);RETURN 'ok';
END $$;

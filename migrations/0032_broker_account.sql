CREATE TABLE bloc.realm_broker_account_operation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id uuid NOT NULL, user_id uuid NOT NULL, session_id uuid NOT NULL,
    browser_digest bytea NOT NULL REFERENCES bloc.realm_form_state(browser_digest) ON DELETE CASCADE,
    provider_id uuid NOT NULL, operation text NOT NULL CHECK(operation IN ('link','unlink')),
    link_id uuid, provider_version bigint NOT NULL, proof_id uuid,
    policy_version bigint, factor_epoch bigint, proof_expires_at timestamptz,
    created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
    UNIQUE(realm_id,id),
    FOREIGN KEY(realm_id,user_id,session_id) REFERENCES bloc.realm_user_session(realm_id,user_id,id) ON DELETE CASCADE,
    FOREIGN KEY(realm_id,provider_id) REFERENCES bloc.realm_identity_provider(realm_id,id),
    FOREIGN KEY(realm_id,user_id,proof_id) REFERENCES bloc.realm_primary_proof(realm_id,user_id,id) ON DELETE CASCADE,
    CHECK ((operation='unlink')=(link_id IS NOT NULL)),
    CHECK(expires_at<=created_at+interval '10 minutes')
);
CREATE INDEX broker_account_operation_expiry ON bloc.realm_broker_account_operation(expires_at,id);
CREATE INDEX broker_account_operation_session ON bloc.realm_broker_account_operation(session_id);
REVOKE ALL ON bloc.realm_broker_account_operation FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
ALTER TABLE bloc.realm_broker_attempt ADD COLUMN account_operation_id uuid, ADD COLUMN reauth_operation text,
    ADD FOREIGN KEY(realm_id,account_operation_id) REFERENCES bloc.realm_broker_account_operation(realm_id,id) ON DELETE CASCADE,
    ADD CHECK ((account_operation_id IS NULL AND reauth_operation IS NULL) OR
          (purpose='link' AND num_nonnulls(account_operation_id,reauth_operation)=1));

CREATE FUNCTION bloc.broker_account_links(r uuid,digest bytea)
RETURNS TABLE(provider text,label text,enabled boolean,linked boolean,alternative boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;
BEGIN
    s:=bloc.realm_session(r,digest,false); IF s.id IS NULL THEN RETURN; END IF;
    RETURN QUERY SELECT p.id::text,p.display_name,p.enabled,e.id IS NOT NULL,
        EXISTS(SELECT FROM bloc.realm_user_credential WHERE realm_id=r AND user_id=s.user_id)
        OR EXISTS(SELECT FROM bloc.realm_external_identity other JOIN bloc.realm_identity_provider q
            ON (q.realm_id,q.id)=(other.realm_id,other.provider_id) WHERE other.realm_id=r AND other.user_id=s.user_id AND q.enabled AND q.id<>p.id)
        FROM bloc.realm_identity_provider p LEFT JOIN bloc.realm_external_identity e
        ON (e.realm_id,e.provider_id,e.user_id)=(r,p.id,s.user_id)
        WHERE p.realm_id=r AND (p.enabled OR e.id IS NOT NULL) ORDER BY p.display_name,p.id;
END $$;

CREATE FUNCTION bloc.broker_account_intent(r uuid,digest bytea,browser bytea,csrf bytea,p uuid,op text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session; provider bloc.realm_identity_provider; link uuid; new_id uuid; checked timestamptz;
BEGIN
    checked:=bloc.realm_lock(); s:=bloc.realm_session(r,digest,false);
    IF s.id IS NULL OR NOT coalesce(bloc.realm_form_valid(r,'account',browser,csrf,digest,NULL),false) THEN RETURN 'csrf'; END IF;
    SELECT * INTO provider FROM bloc.realm_identity_provider WHERE realm_id=r AND id=p;
    SELECT id INTO link FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=s.user_id AND provider_id=p;
    IF provider.id IS NULL OR op NOT IN ('link','unlink') OR (op='link' AND (link IS NOT NULL OR NOT provider.enabled))
        OR (op='unlink' AND link IS NULL) THEN RETURN 'stale'; END IF;
    IF NOT EXISTS(SELECT FROM bloc.broker_account_links(r,digest) k WHERE k.provider=p::text AND k.alternative) THEN RETURN 'last'; END IF;
    DELETE FROM bloc.realm_broker_account_operation WHERE id IN(SELECT id FROM bloc.realm_broker_account_operation WHERE expires_at<=checked ORDER BY expires_at,id LIMIT 100);
    IF (SELECT count(*) FROM bloc.realm_broker_account_operation WHERE session_id=s.id)>=5 OR
       (SELECT count(*) FROM bloc.realm_broker_account_operation WHERE realm_id=r)>=1000 OR
       (SELECT count(*) FROM bloc.realm_broker_account_operation)>=10000 THEN RETURN 'capacity'; END IF;
    INSERT INTO bloc.realm_broker_account_operation(realm_id,user_id,session_id,browser_digest,provider_id,operation,link_id,
        provider_version,created_at,expires_at) VALUES(r,s.user_id,s.id,browser,p,op,link,provider.version,checked,least(s.expires_at,checked+interval '10 minutes')) RETURNING id INTO new_id;
    RETURN new_id::text;
END $$;

ALTER FUNCTION bloc.mfa_account_operation(uuid,uuid,text) RENAME TO mfa_account_operation_before_broker;
REVOKE ALL ON FUNCTION bloc.mfa_account_operation_before_broker(uuid,uuid,text) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.mfa_account_operation(r uuid,u uuid,op text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    IF op LIKE 'broker:%' THEN
        RETURN EXISTS(SELECT FROM bloc.realm_broker_account_operation a JOIN bloc.realm_identity_provider p
            ON (p.realm_id,p.id,p.version)=(a.realm_id,a.provider_id,a.provider_version)
            WHERE a.realm_id=r AND a.user_id=u AND op='broker:'||a.id::text AND a.expires_at>clock_timestamp());
    END IF;
    RETURN bloc.mfa_account_operation_before_broker(r,u,op);
END $$;
REVOKE ALL ON FUNCTION bloc.mfa_account_operation(uuid,uuid,text) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.broker_account_authorize(r uuid,digest bytea,browser bytea,csrf bytea,id uuid,op text)
RETURNS bloc.realm_broker_account_operation LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session; a bloc.realm_broker_account_operation; f bloc.realm_mfa_flow;
BEGIN
    s:=bloc.realm_session(r,digest,false);
    IF s.id IS NULL OR NOT coalesce(bloc.realm_form_valid(r,'account',browser,csrf,digest,NULL),false) THEN RETURN NULL; END IF;
    SELECT a1.* INTO a FROM bloc.realm_broker_account_operation a1 JOIN bloc.realm_identity_provider p
      ON (p.realm_id,p.id,p.version)=(a1.realm_id,a1.provider_id,a1.provider_version) WHERE a1.realm_id=r AND a1.session_id=s.id
      AND a1.user_id=s.user_id AND a1.browser_digest=browser AND a1.operation=op AND a1.id=broker_account_authorize.id AND a1.expires_at>clock_timestamp();
    IF a.id IS NULL OR a.proof_id IS NOT NULL THEN RETURN NULL; END IF;
    f:=bloc.mfa_take_proof(r,digest,browser,'broker:'||a.id::text);
    IF f.id IS NULL OR NOT EXISTS(SELECT FROM bloc.realm_primary_proof q WHERE q.id=f.primary_proof_id
        AND q.provider_id IS DISTINCT FROM a.provider_id AND q.observed_at>=a.created_at) THEN RETURN NULL; END IF;
    UPDATE bloc.realm_broker_account_operation SET proof_id=f.primary_proof_id,policy_version=f.policy_version,factor_epoch=f.factor_epoch,
        proof_expires_at=least(a.expires_at,f.expires_at) WHERE realm_broker_account_operation.id=a.id RETURNING * INTO a;
    RETURN a;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_account_authorize(uuid,bytea,bytea,bytea,uuid,text) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.broker_start_context(r uuid,p uuid,v bigint,browser bytea,csrf bytea,requested_state bytea,nonce bytea,envelope bytea,
    interaction uuid,interaction_browser bytea,session bytea,response_issuer boolean,parent_id uuid,account_op text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session; a bloc.realm_broker_account_operation; outcome text; op text;
BEGIN
    IF session IS NULL THEN
        IF account_op IS NOT NULL THEN RETURN 'invalid'; END IF;
        RETURN bloc.broker_start_scoped(r,p,v,browser,csrf,requested_state,nonce,envelope,interaction,interaction_browser,NULL,response_issuer,parent_id);
    END IF;
    IF interaction IS NOT NULL OR parent_id IS NOT NULL OR account_op IS NULL THEN RETURN 'invalid'; END IF;
    s:=bloc.realm_session(r,session,false); IF s.id IS NULL THEN RETURN 'invalid'; END IF;
    IF starts_with(account_op,'link:') THEN
        SELECT x.* INTO a FROM bloc.realm_broker_account_operation x WHERE x.realm_id=r AND x.session_id=s.id AND x.provider_id=p AND account_op='link:'||x.id::text;
        IF a.id IS NULL THEN RETURN 'invalid'; END IF;
        a:=bloc.broker_account_authorize(r,session,browser,csrf,a.id,'link'); IF a.id IS NULL THEN RETURN 'invalid'; END IF;
    ELSIF starts_with(account_op,'reauth:') THEN
        op:=substr(account_op,8);
        IF NOT bloc.mfa_account_operation(r,s.user_id,op) OR NOT EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=s.user_id AND provider_id=p) THEN RETURN 'invalid'; END IF;
        IF starts_with(op,'broker:') AND NOT EXISTS(SELECT FROM bloc.realm_broker_account_operation x WHERE op='broker:'||x.id::text AND x.realm_id=r AND x.session_id=s.id
            AND x.browser_digest=browser AND x.provider_id<>p AND x.proof_id IS NULL AND x.expires_at>clock_timestamp()) THEN RETURN 'invalid'; END IF;
    ELSE RETURN 'invalid'; END IF;
    outcome:=bloc.broker_start(r,p,v,browser,csrf,requested_state,nonce,envelope,NULL,NULL,session,response_issuer);
    IF outcome<>'ok' THEN RETURN outcome; END IF;
    UPDATE bloc.realm_broker_attempt SET account_operation_id=a.id,reauth_operation=op,require_fresh=true,
        expires_at=least(expires_at,a.proof_expires_at) WHERE state_digest=requested_state;
    RETURN 'ok_fresh';
END $$;

CREATE FUNCTION bloc.broker_account_finish(r uuid,id uuid,browser bytea,csrf bytea,digest bytea,bearer bytea,new_csrf bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt; s bloc.realm_user_session; intent bloc.realm_broker_account_operation; e bloc.realm_external_identity;
    policy bloc.realm_authentication_settings; epoch bigint; version bigint; proof uuid; need_factor boolean; checked timestamptz;
BEGIN
    checked:=bloc.realm_lock(); a:=bloc.broker_live(r,id,browser); s:=bloc.realm_session(r,digest,false);
    IF s.id IS NULL OR a.stage IS DISTINCT FROM 'awaiting_decision' OR a.initiating_session_id IS DISTINCT FROM s.id
        OR NOT coalesce(bloc.realm_form_valid(r,'account',browser,csrf,digest,NULL),false) THEN RETURN 'stale'; END IF;
    SELECT * INTO STRICT policy FROM bloc.realm_authentication_settings WHERE realm_id=r;
    SELECT factor_epoch INTO STRICT epoch FROM bloc.realm_user_mfa_state WHERE realm_id=r AND user_id=s.user_id;
    IF a.account_operation_id IS NOT NULL THEN
        SELECT x.* INTO intent FROM bloc.realm_broker_account_operation x WHERE x.realm_id=r AND x.id=a.account_operation_id AND x.session_id=s.id
          AND x.provider_id=a.provider_id AND x.browser_digest=browser AND x.operation='link' AND x.policy_version=policy.version
          AND x.factor_epoch=epoch AND x.proof_expires_at>checked AND bloc.realm_primary_live(r,s.user_id,x.proof_id);
        IF intent.id IS NULL THEN RETURN 'stale'; END IF;
        e:=bloc.broker_resolve_identity(a,s.user_id); IF e.id IS NULL THEN RETURN 'conflict'; END IF;
        DELETE FROM bloc.realm_broker_account_operation WHERE realm_broker_account_operation.id=intent.id;
        RETURN 'linked';
    END IF;
    IF a.reauth_operation IS NULL OR NOT bloc.mfa_account_operation(r,s.user_id,a.reauth_operation) OR a.upstream_auth_time IS NULL
        OR a.upstream_auth_time<date_trunc('second',a.created_at) THEN RETURN 'stale'; END IF;
    SELECT * INTO e FROM bloc.realm_external_identity l WHERE l.realm_id=r AND l.user_id=s.user_id AND l.provider_id=a.provider_id AND l.subject=a.subject;
    IF e.id IS NULL THEN RETURN 'conflict'; END IF;
    SELECT u.version INTO STRICT version FROM bloc.realm_user u WHERE u.realm_id=r AND u.id=s.user_id;
    SELECT policy.mfa_mode<>'disabled' AND EXISTS(SELECT FROM bloc.realm_user_factor f WHERE f.realm_id=r AND f.user_id=s.user_id AND f.revoked_at IS NULL) INTO need_factor;
    IF NOT bloc.mfa_flow_capacity(r,s.user_id,true) THEN RETURN 'capacity'; END IF;
    INSERT INTO bloc.realm_primary_proof(realm_id,user_id,kind,observed_at,provider_id,link_id,provider_generation,upstream_auth_time)
        SELECT r,s.user_id,'broker',checked,p.id,e.id,p.revocation_generation,a.upstream_auth_time FROM bloc.realm_identity_provider p
        WHERE p.id=a.provider_id AND p.realm_id=r AND p.enabled RETURNING realm_primary_proof.id INTO STRICT proof;
    INSERT INTO bloc.realm_mfa_flow(realm_id,user_id,bearer_digest,browser_digest,purpose,operation,primary_proof_id,factor_epoch,
        policy_version,user_version,session_id,csrf_token,created_at,expires_at,proof_verified_at)
        VALUES(r,s.user_id,bearer,browser,'reauthenticate',a.reauth_operation,proof,epoch,policy.version,version,s.id,new_csrf,
        checked,least(s.expires_at,checked+make_interval(secs=>least(300,policy.mfa_flow_ttl_seconds))),CASE WHEN NOT need_factor THEN checked END);
    DELETE FROM bloc.realm_broker_attempt WHERE realm_broker_attempt.id=a.id;
    RETURN CASE WHEN need_factor THEN 'mfa' ELSE 'reauthenticated' END;
END $$;

CREATE FUNCTION bloc.broker_unlink(r uuid,p uuid,id uuid,digest bytea,browser bytea,csrf bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_account_operation;
BEGIN
    a:=bloc.broker_account_authorize(r,digest,browser,csrf,id,'unlink');
    IF a.id IS NULL OR a.provider_id<>p THEN RETURN 'stale'; END IF;
    IF NOT EXISTS(SELECT FROM bloc.broker_account_links(r,digest) k WHERE k.provider=p::text AND k.alternative) THEN RETURN 'last'; END IF;
    DELETE FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=a.user_id AND provider_id=p AND realm_external_identity.id=a.link_id;
    IF NOT FOUND THEN RETURN 'stale'; END IF;
    INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id)
        VALUES(1,'broker_identity_unlink','success',r,a.user_id,r,a.user_id);
    DELETE FROM bloc.realm_broker_account_operation WHERE realm_broker_account_operation.id=a.id;
    RETURN CASE WHEN (bloc.realm_session(r,digest,false)).id IS NULL THEN 'ended' ELSE 'ok' END;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_account_intent(uuid,bytea,bytea,bytea,uuid,text),bloc.broker_account_links(uuid,bytea),
    bloc.broker_start_context(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid,text),
    bloc.broker_unlink(uuid,uuid,uuid,bytea,bytea,bytea),bloc.broker_account_finish(uuid,uuid,bytea,bytea,bytea,bytea,bytea)
FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_account_intent(uuid,bytea,bytea,bytea,uuid,text),bloc.broker_account_links(uuid,bytea),
    bloc.broker_start_context(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid,text),
    bloc.broker_unlink(uuid,uuid,uuid,bytea,bytea,bytea),bloc.broker_account_finish(uuid,uuid,bytea,bytea,bytea,bytea,bytea) TO bloc_runtime;

CREATE FUNCTION bloc.broker_intent_details(r uuid,digest bytea,browser bytea,action text)
RETURNS TABLE(provider text,label text,operation text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;
BEGIN
    s:=bloc.realm_session(r,digest,false); IF s.id IS NULL THEN RETURN; END IF;
    RETURN QUERY SELECT p.id::text,p.display_name,a.operation FROM bloc.realm_broker_account_operation a JOIN bloc.realm_identity_provider p
      ON (p.realm_id,p.id,p.version)=(a.realm_id,a.provider_id,a.provider_version)
      WHERE a.realm_id=r AND a.user_id=s.user_id AND a.session_id=s.id AND a.browser_digest=browser AND a.expires_at>clock_timestamp() AND action='broker:'||a.id::text;
END $$;
CREATE FUNCTION bloc.broker_account_target(r uuid,id uuid,browser bytea,digest bytea)
RETURNS TABLE(operation text,email text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt; s bloc.realm_user_session;
BEGIN
    a:=bloc.broker_live(r,id,browser); s:=bloc.realm_session(r,digest,false);
    IF s.id IS NULL OR a.initiating_session_id IS DISTINCT FROM s.id OR a.stage IS DISTINCT FROM 'awaiting_decision' THEN RETURN; END IF;
    RETURN QUERY SELECT CASE WHEN a.reauth_operation IS NOT NULL THEN 'reauth' ELSE 'confirm' END,u.email
        FROM bloc.realm_user u WHERE u.realm_id=r AND u.id=s.user_id AND (a.reauth_operation IS NOT NULL OR a.account_operation_id IS NOT NULL);
END $$;
REVOKE ALL ON FUNCTION bloc.broker_intent_details(uuid,bytea,bytea,text),bloc.broker_account_target(uuid,uuid,bytea,bytea)
FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_intent_details(uuid,bytea,bytea,text),bloc.broker_account_target(uuid,uuid,bytea,bytea) TO bloc_runtime;

CREATE OR REPLACE FUNCTION bloc.maintain_access() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE total integer; affected integer;
BEGIN
    total:=bloc.maintain_access_before_broker();
    DELETE FROM bloc.realm_broker_attempt WHERE id IN (
        SELECT id FROM bloc.realm_broker_attempt WHERE expires_at<=clock_timestamp() ORDER BY expires_at,id LIMIT 100
    );
    GET DIAGNOSTICS affected=ROW_COUNT; total:=total+affected;
    DELETE FROM bloc.realm_broker_account_operation WHERE id IN (
        SELECT id FROM bloc.realm_broker_account_operation WHERE expires_at<=clock_timestamp() ORDER BY expires_at,id LIMIT 100
    );
    GET DIAGNOSTICS affected=ROW_COUNT; total:=total+affected;
    DELETE FROM bloc.realm_primary_proof WHERE id IN (
        SELECT q.id FROM bloc.realm_primary_proof q
        WHERE NOT EXISTS(SELECT FROM bloc.realm_user_session s WHERE s.primary_proof_id=q.id)
          AND NOT EXISTS(SELECT FROM bloc.realm_mfa_flow f WHERE f.primary_proof_id=q.id)
          AND NOT EXISTS(SELECT FROM bloc.realm_broker_attempt a WHERE a.owner_proof_id=q.id)
          AND NOT EXISTS(SELECT FROM bloc.realm_broker_account_operation a WHERE a.proof_id=q.id)
        ORDER BY q.observed_at,q.id LIMIT 100
    );
    GET DIAGNOSTICS affected=ROW_COUNT; RETURN total+affected;
END $$;

CREATE FUNCTION bloc.broker_cancel_intent(r uuid,id uuid,provider uuid,digest bytea,browser bytea,csrf bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;
BEGIN
    s:=bloc.realm_session(r,digest,false);
    IF s.id IS NULL OR NOT coalesce(bloc.realm_form_valid(r,'account',browser,csrf,digest,NULL),false) THEN RETURN false; END IF;
    DELETE FROM bloc.realm_broker_account_operation a WHERE a.realm_id=r AND a.id=broker_cancel_intent.id AND a.provider_id=provider AND a.session_id=s.id AND a.browser_digest=browser;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_cancel_intent(uuid,uuid,uuid,bytea,bytea,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_cancel_intent(uuid,uuid,uuid,bytea,bytea,bytea) TO bloc_runtime;

CREATE OR REPLACE FUNCTION bloc.broker_cancel(r uuid,attempt uuid,browser bytea,csrf bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' OR NOT EXISTS(SELECT FROM bloc.realm_form_state f WHERE f.browser_digest=browser AND f.csrf_token=csrf) THEN RETURN false; END IF;
    IF a.account_operation_id IS NOT NULL THEN DELETE FROM bloc.realm_broker_account_operation WHERE id=a.account_operation_id; END IF;
    DELETE FROM bloc.realm_broker_attempt WHERE id=a.id;
    RETURN true;
END $$;

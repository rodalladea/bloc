-- An independently verified administrator grants replacement of one exact link.
CREATE TABLE bloc.broker_recovery_grant (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id uuid NOT NULL, user_id uuid NOT NULL, old_link uuid NOT NULL,
    provider_id uuid NOT NULL, provider_version bigint NOT NULL,
    issued_by uuid NOT NULL REFERENCES bloc.installation_administrator(id),
    admin_version bigint NOT NULL, user_version bigint NOT NULL,
    policy_version bigint NOT NULL, factor_epoch bigint NOT NULL,
    digest bytea NOT NULL UNIQUE CHECK(octet_length(digest)=32),
    browser_digest bytea REFERENCES bloc.realm_form_state(browser_digest) ON DELETE CASCADE,
    subject text COLLATE "C", created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
    UNIQUE(realm_id,user_id), UNIQUE(realm_id,id),
    FOREIGN KEY(realm_id,user_id,old_link) REFERENCES bloc.realm_external_identity(realm_id,user_id,id) ON DELETE CASCADE,
    FOREIGN KEY(realm_id,provider_id) REFERENCES bloc.realm_identity_provider(realm_id,id)
);
REVOKE ALL ON bloc.broker_recovery_grant FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE INDEX broker_recovery_expiry ON bloc.broker_recovery_grant(expires_at);
ALTER TABLE bloc.realm_broker_attempt DROP CONSTRAINT realm_broker_attempt_purpose_check,
    ADD CHECK(purpose IN ('sign_in','link','recovery')),
    ADD COLUMN recovery_grant_id uuid,
    ADD FOREIGN KEY(realm_id,recovery_grant_id) REFERENCES bloc.broker_recovery_grant(realm_id,id) ON DELETE CASCADE,
    ADD CHECK((purpose='recovery')=(recovery_grant_id IS NOT NULL));
CREATE UNIQUE INDEX broker_recovery_attempt ON bloc.realm_broker_attempt(recovery_grant_id) WHERE recovery_grant_id IS NOT NULL;

-- Recovery proof deliberately has no link and cannot satisfy realm_primary_live.
ALTER TABLE bloc.realm_primary_proof DROP CONSTRAINT realm_primary_proof_kind_check,
    ADD CHECK(kind IN ('password','broker','broker_recovery'));
DO $$ DECLARE old_check text;
BEGIN
    SELECT pg_get_expr(conbin,conrelid) INTO STRICT old_check FROM pg_constraint
        WHERE conrelid='bloc.realm_primary_proof'::regclass AND conname='realm_primary_proof_check';
    ALTER TABLE bloc.realm_primary_proof DROP CONSTRAINT realm_primary_proof_check;
    EXECUTE 'ALTER TABLE bloc.realm_primary_proof ADD CHECK ('||old_check||' OR
        (kind=''broker_recovery'' AND num_nonnulls(credential_version,password_verified_at,link_id,interaction_id)=0
            AND num_nonnulls(provider_id,provider_generation,upstream_auth_time)=3))';
END $$;

CREATE FUNCTION bloc.broker_recovery_live(r uuid,grant_id uuid) RETURNS bloc.broker_recovery_grant
LANGUAGE sql STABLE SET search_path=pg_catalog,bloc,pg_temp AS $$
    SELECT g FROM bloc.broker_recovery_grant g
    JOIN bloc.installation_administrator ad ON (ad.id,ad.credential_version)=(g.issued_by,g.admin_version)
    JOIN bloc.realm t ON t.id=g.realm_id AND t.status='active'
    JOIN bloc.realm_user u ON (u.realm_id,u.id,u.version)=(r,g.user_id,g.user_version) AND u.status='active'
    JOIN bloc.realm_user_mfa_state m ON (m.realm_id,m.user_id,m.factor_epoch)=(r,g.user_id,g.factor_epoch)
    JOIN bloc.realm_authentication_settings p ON (p.realm_id,p.version)=(r,g.policy_version)
        AND p.mfa_mode<>'disabled' AND p.mfa_admin_recovery_enabled
    JOIN bloc.realm_identity_provider q ON (q.realm_id,q.id,q.version)=(r,g.provider_id,g.provider_version) AND q.enabled
    WHERE g.id=grant_id AND g.realm_id=r AND g.expires_at>clock_timestamp()
      AND NOT EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=g.user_id AND id<>g.old_link)
      AND NOT EXISTS(SELECT FROM bloc.realm_user_credential WHERE realm_id=r AND user_id=g.user_id);
$$;

CREATE FUNCTION bloc.broker_recovery_issue(r uuid,u uuid,q uuid,session bytea,browser bytea,token bytea,expected bigint,
    admin_version bigint,confirmed boolean,digest bytea) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; aid uuid; g bloc.broker_recovery_grant; deadlines timestamptz[];
BEGIN
    checked:=bloc.realm_lock(); aid:=bloc.directory_authority(session);
    IF token IS NULL OR bloc.form_state(browser,session,NULL) IS DISTINCT FROM token THEN RETURN 'csrf'; END IF;
    IF NOT confirmed OR NOT EXISTS(SELECT FROM bloc.installation_administrator WHERE id=aid AND credential_version=admin_version) THEN RETURN 'invalid'; END IF;
    SELECT coalesce(array_agg(t),ARRAY[]::timestamptz[]) INTO deadlines FROM bloc.realm_mfa_recovery_issue_bucket b,
        LATERAL unnest(b.issued_at) t WHERE b.realm_id=r AND b.user_id=u AND t>checked-interval '1 hour';
    IF cardinality(deadlines)>=3 THEN RETURN 'limited'; END IF;
    SELECT e.id,pr.version,p.version,m.factor_epoch,checked+make_interval(secs=>p.mfa_admin_recovery_ttl_seconds)
      INTO g.old_link,g.provider_version,g.policy_version,g.factor_epoch,g.expires_at
    FROM bloc.realm_external_identity e JOIN bloc.realm t ON t.id=e.realm_id AND t.status='active'
    JOIN bloc.realm_user a ON (a.realm_id,a.id,a.version)=(r,u,expected) AND a.status='active'
    JOIN bloc.realm_user_mfa_state m ON (m.realm_id,m.user_id)=(r,u)
    JOIN bloc.realm_authentication_settings p ON p.realm_id=r AND p.mfa_admin_recovery_enabled AND p.mfa_mode<>'disabled'
    JOIN bloc.realm_identity_provider pr ON (pr.realm_id,pr.id)=(r,q) AND pr.enabled
    WHERE (e.realm_id,e.user_id)=(r,u) AND e.provider_id<>q
      AND NOT EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=u AND id<>e.id)
      AND NOT EXISTS(SELECT FROM bloc.realm_user_credential WHERE realm_id=r AND user_id=u);
    IF g.old_link IS NULL THEN RETURN 'stale'; END IF;
    DELETE FROM bloc.broker_recovery_grant WHERE realm_id=r AND user_id=u;
    INSERT INTO bloc.broker_recovery_grant(realm_id,user_id,old_link,provider_id,provider_version,issued_by,admin_version,
        user_version,policy_version,factor_epoch,digest,created_at,expires_at) VALUES(r,u,g.old_link,q,g.provider_version,aid,
        admin_version,expected,g.policy_version,g.factor_epoch,digest,checked,g.expires_at);
    INSERT INTO bloc.realm_mfa_recovery_issue_bucket VALUES(r,u,array_append(deadlines,checked),checked+interval '1 hour')
        ON CONFLICT(realm_id,user_id) DO UPDATE SET issued_at=excluded.issued_at,expires_at=excluded.expires_at;
    INSERT INTO bloc.security_audit_event(installation_id,administrator_id,action,outcome,realm_id,realm_user_id)
        VALUES(1,aid,'realm_mfa_assisted_issue','success',r,u);
    RETURN to_char(g.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"');
END $$;

CREATE FUNCTION bloc.broker_recovery_exchange(r uuid,browser bytea,token bytea,code bytea)
RETURNS TABLE(grant_id text,provider text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE g bloc.broker_recovery_grant;
BEGIN
    PERFORM bloc.realm_lock();
    IF NOT coalesce(bloc.realm_form_valid(r,'anonymous',browser,token,NULL,NULL),false) THEN RETURN; END IF;
    g:=bloc.broker_recovery_live(r,(SELECT id FROM bloc.broker_recovery_grant WHERE realm_id=r AND digest=code));
    IF g.id IS NULL OR g.browser_digest IS NOT NULL THEN RETURN; END IF;
    UPDATE bloc.broker_recovery_grant SET browser_digest=browser WHERE id=g.id;
    RETURN QUERY SELECT g.id::text,g.provider_id::text;
END $$;

ALTER FUNCTION bloc.broker_start_context(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid,text) RENAME TO broker_start_before_recovery;
REVOKE ALL ON FUNCTION bloc.broker_start_before_recovery(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid,text) FROM PUBLIC,bloc_runtime,bloc_maintenance,bloc_operator;
CREATE FUNCTION bloc.broker_start_context(r uuid,p uuid,v bigint,browser bytea,csrf bytea,requested_state bytea,nonce bytea,envelope bytea,
    interaction uuid,interaction_browser bytea,session bytea,response_issuer boolean,parent_id uuid,account_op text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE g bloc.broker_recovery_grant; result text;
BEGIN
    IF account_op IS NULL OR NOT starts_with(account_op,'recovery:') THEN
        RETURN bloc.broker_start_before_recovery(r,p,v,browser,csrf,requested_state,nonce,envelope,interaction,interaction_browser,
            session,response_issuer,parent_id,account_op);
    END IF;
    PERFORM bloc.realm_lock();
    g:=bloc.broker_recovery_live(r,substring(account_op FROM 10)::uuid);
    IF g.id IS NULL OR g.browser_digest IS DISTINCT FROM browser OR g.provider_id<>p OR g.provider_version<>v
        OR num_nonnulls(session,parent_id,interaction,interaction_browser)>0 OR g.subject IS NOT NULL
        OR EXISTS(SELECT FROM bloc.realm_broker_attempt WHERE recovery_grant_id=g.id) THEN RETURN 'invalid'; END IF;
    result:=bloc.broker_start(r,p,v,browser,csrf,requested_state,nonce,envelope,NULL,NULL,NULL,response_issuer);
    IF result<>'ok' THEN RETURN result; END IF;
    UPDATE bloc.realm_broker_attempt SET purpose='recovery',recovery_grant_id=g.id,require_fresh=true,expires_at=least(expires_at,g.expires_at)
      WHERE state_digest=requested_state;
    RETURN 'ok_fresh';
END $$;

ALTER FUNCTION bloc.broker_owner_view(uuid,uuid,bytea) RENAME TO broker_owner_before_recovery;
REVOKE ALL ON FUNCTION bloc.broker_owner_before_recovery(uuid,uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.broker_owner_view(r uuid,attempt uuid,browser bytea) RETURNS TABLE(label text,disposition text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt; g bloc.broker_recovery_grant;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.purpose IS DISTINCT FROM 'recovery' THEN RETURN QUERY SELECT * FROM bloc.broker_owner_before_recovery(r,attempt,browser); RETURN; END IF;
    g:=bloc.broker_recovery_live(r,a.recovery_grant_id);
    IF a.stage='awaiting_decision' AND g.id IS NOT NULL AND g.browser_digest=browser THEN
        RETURN QUERY SELECT p.display_name,'replacement'::text FROM bloc.realm_identity_provider p WHERE p.realm_id=r AND p.id=a.provider_id;
    END IF;
END $$;

CREATE FUNCTION bloc.broker_recovery_confirm(r uuid,id uuid,browser bytea,csrf bytea,bearer bytea,new_csrf bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE g bloc.broker_recovery_grant; a bloc.realm_broker_attempt; checked timestamptz;
BEGIN
    checked:=bloc.realm_lock(); a:=bloc.broker_live(r,id,browser); g:=bloc.broker_recovery_live(r,a.recovery_grant_id);
    IF g.id IS NULL OR g.subject IS NOT NULL OR g.browser_digest IS DISTINCT FROM browser OR a.purpose<>'recovery'
       OR a.stage<>'awaiting_decision' OR a.provider_id<>g.provider_id OR a.upstream_auth_time IS NULL
       OR a.upstream_auth_time<date_trunc('second',a.created_at) OR NOT coalesce(bloc.realm_form_valid(r,'anonymous',browser,csrf,NULL,NULL),false)
       OR EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=r AND provider_id=g.provider_id AND subject=a.subject)
       OR NOT bloc.mfa_flow_capacity(r,g.user_id,true) THEN RETURN false; END IF;
    INSERT INTO bloc.realm_primary_proof(id,realm_id,user_id,kind,observed_at,provider_id,provider_generation,upstream_auth_time)
      SELECT g.id,r,g.user_id,'broker_recovery',checked,g.provider_id,p.revocation_generation,a.upstream_auth_time
      FROM bloc.realm_identity_provider p WHERE p.id=g.provider_id AND p.realm_id=r;
    UPDATE bloc.broker_recovery_grant SET subject=a.subject WHERE broker_recovery_grant.id=g.id;
    INSERT INTO bloc.realm_mfa_flow(realm_id,user_id,bearer_digest,browser_digest,purpose,primary_proof_id,
        factor_epoch,policy_version,user_version,csrf_token,created_at,expires_at)
      SELECT r,g.user_id,bearer,browser,'recovery',g.id,g.factor_epoch,g.policy_version,g.user_version,new_csrf,checked,
        least(g.expires_at,checked+make_interval(secs=>p.mfa_flow_ttl_seconds)) FROM bloc.realm_authentication_settings p WHERE p.realm_id=r;
    DELETE FROM bloc.realm_broker_attempt WHERE realm_broker_attempt.id=a.id;
    RETURN true;
END $$;

CREATE FUNCTION bloc.broker_recovery_flow(f bloc.realm_mfa_flow) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,bloc,pg_temp AS $$
    SELECT EXISTS(SELECT FROM bloc.broker_recovery_live(f.realm_id,f.primary_proof_id) g WHERE g.id IS NOT NULL
        AND g.user_id=f.user_id AND g.browser_digest=f.browser_digest AND g.subject IS NOT NULL
        AND (f.purpose='recovery' OR (f.purpose IN ('totp_enrollment','webauthn_registration') AND EXISTS(
            SELECT FROM bloc.realm_mfa_flow parent WHERE parent.id=f.parent_id AND parent.purpose='recovery'
              AND parent.primary_proof_id=g.id AND parent.consumed_at IS NULL AND parent.expires_at>clock_timestamp()))));
$$;

CREATE OR REPLACE FUNCTION bloc.mfa_flow_snapshot_pre_recovery(r uuid,bearer bytea,browser bytea,token bytea) RETURNS TABLE(status text,authority bloc.realm_mfa_flow,now_seconds bigint,installation_id text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE f bloc.realm_mfa_flow;checked timestamptz;
BEGIN
 checked:=bloc.realm_lock();now_seconds:=floor(extract(epoch FROM checked))::bigint;SELECT security_id::text INTO installation_id FROM bloc.installation WHERE id=1;
 SELECT * INTO f FROM bloc.realm_mfa_flow WHERE realm_id=r AND bearer_digest=bearer;
 IF f.id IS NULL THEN status:='expired';RETURN NEXT;RETURN;END IF;
 IF f.browser_digest IS DISTINCT FROM browser OR (token IS NOT NULL AND f.csrf_token IS DISTINCT FROM token) THEN status:='csrf';RETURN NEXT;RETURN;END IF;
 IF f.consumed_at IS NOT NULL THEN status:='consumed';RETURN NEXT;RETURN;END IF;
 IF f.expires_at<=checked THEN status:='expired';RETURN NEXT;RETURN;END IF;
 IF NOT EXISTS(SELECT FROM bloc.realm_user u JOIN bloc.realm t ON t.id=u.realm_id JOIN bloc.realm_user_mfa_state m ON m.realm_id=u.realm_id AND m.user_id=u.id JOIN bloc.realm_authentication_settings p ON p.realm_id=u.realm_id WHERE u.realm_id=r AND u.id=f.user_id AND u.status='active' AND t.status='active' AND (bloc.realm_primary_live(r,f.user_id,f.primary_proof_id) OR bloc.broker_recovery_flow(f)) AND m.factor_epoch=f.factor_epoch AND p.version=f.policy_version AND u.version=f.user_version)
 OR (f.parent_id IS NOT NULL AND NOT EXISTS(SELECT FROM bloc.realm_mfa_flow parent WHERE parent.id=f.parent_id AND parent.consumed_at IS NULL AND parent.expires_at>checked AND parent.factor_epoch=f.factor_epoch AND parent.policy_version=f.policy_version AND parent.primary_proof_id=f.primary_proof_id)) THEN status:='stale';RETURN NEXT;RETURN;END IF;
 IF f.purpose='handoff' AND NOT EXISTS(SELECT FROM bloc.realm_mfa_recovery_generation g WHERE g.id=f.recovery_generation_id AND g.realm_id=r AND g.user_id=f.user_id AND g.invalidated_at IS NULL AND g.acknowledged_at IS NULL) THEN status:='stale';RETURN NEXT;RETURN;END IF;
 IF f.session_id IS NOT NULL AND NOT EXISTS(SELECT FROM bloc.realm_user_session s WHERE s.id=f.session_id AND (bloc.realm_session(r,s.session_digest,false)).id IS NOT NULL) THEN status:='stale';RETURN NEXT;RETURN;END IF;
 status:='ok';authority:=f;RETURN NEXT;
END $$;
ALTER FUNCTION bloc.mfa_complete_enrollment(bloc.realm_mfa_flow,text,uuid,uuid,bytea[],uuid,bytea,uuid,bytea,bytea,bytea,bytea,bytea,text) RENAME TO mfa_complete_before_broker_recovery;
CREATE FUNCTION bloc.mfa_complete_enrollment(f bloc.realm_mfa_flow,method text,factor uuid,generation_id uuid,digests bytea[],handoff_id uuid,handoff_envelope bytea,key_id uuid,new_bearer bytea,new_csrf bytea,new_session bytea,new_browser bytea,new_token bytea,device text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE g bloc.broker_recovery_grant; checked timestamptz;
BEGIN
    IF NOT EXISTS(SELECT FROM bloc.realm_primary_proof WHERE id=f.primary_proof_id AND kind='broker_recovery') THEN
        RETURN bloc.mfa_complete_before_broker_recovery(f,method,factor,generation_id,digests,handoff_id,handoff_envelope,key_id,new_bearer,new_csrf,new_session,new_browser,new_token,device);
    END IF;
    checked:=bloc.realm_lock(); g:=bloc.broker_recovery_live(f.realm_id,f.primary_proof_id);
    -- Any refusal rolls back the factor inserted by the cryptographic confirmation.
    IF NOT bloc.broker_recovery_flow(f) OR g.id IS NULL OR NOT EXISTS(
        SELECT FROM bloc.realm_user_factor a JOIN bloc.realm_authentication_settings p ON p.realm_id=a.realm_id
        WHERE (a.realm_id,a.user_id,a.id,a.kind)=(g.realm_id,g.user_id,factor,method) AND a.revoked_at IS NULL AND method=ANY(p.mfa_allowed_methods))
      OR EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=g.realm_id AND provider_id=g.provider_id AND subject=g.subject)
    THEN RAISE EXCEPTION 'replacement unavailable' USING ERRCODE='40001'; END IF;
    DELETE FROM bloc.realm_external_identity WHERE realm_id=g.realm_id AND user_id=g.user_id AND id=g.old_link;
    INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES(g.realm_id,g.user_id,g.provider_id,g.subject);
    UPDATE bloc.realm_user_factor SET revoked_at=checked WHERE realm_id=g.realm_id AND user_id=g.user_id AND id<>factor AND revoked_at IS NULL;
    UPDATE bloc.realm_user_mfa_state SET factor_epoch=factor_epoch+1,preferred_factor_id=factor,updated_at=checked
        WHERE realm_id=g.realm_id AND user_id=g.user_id;
    PERFORM bloc.realm_invalidate(g.realm_id,g.user_id);
    UPDATE bloc.realm_mfa_recovery_generation SET invalidated_at=coalesce(invalidated_at,checked) WHERE realm_id=g.realm_id AND user_id=g.user_id;
    INSERT INTO bloc.security_audit_event(installation_id,administrator_id,action,outcome,realm_id,realm_user_id,mfa_factor_id)
      VALUES(1,g.issued_by,'realm_mfa_assisted_consume','success',g.realm_id,g.user_id,factor);
    RETURN 'recovered';
END $$;

REVOKE ALL ON FUNCTION bloc.broker_recovery_live(uuid,uuid),bloc.broker_recovery_issue(uuid,uuid,uuid,bytea,bytea,bytea,bigint,bigint,boolean,bytea),
    bloc.broker_recovery_exchange(uuid,bytea,bytea,bytea),bloc.broker_recovery_confirm(uuid,uuid,bytea,bytea,bytea,bytea),bloc.broker_recovery_flow(bloc.realm_mfa_flow),
    bloc.broker_owner_view(uuid,uuid,bytea),bloc.broker_start_context(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid,text),
    bloc.mfa_complete_enrollment(bloc.realm_mfa_flow,text,uuid,uuid,bytea[],uuid,bytea,uuid,bytea,bytea,bytea,bytea,bytea,text)
    FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_recovery_issue(uuid,uuid,uuid,bytea,bytea,bytea,bigint,bigint,boolean,bytea),
    bloc.broker_recovery_exchange(uuid,bytea,bytea,bytea),bloc.broker_recovery_confirm(uuid,uuid,bytea,bytea,bytea,bytea),
    bloc.broker_owner_view(uuid,uuid,bytea),bloc.broker_start_context(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean,uuid,text)
    TO bloc_runtime;

CREATE FUNCTION bloc.broker_recovery_choices(r uuid,u uuid,admin bytea) RETURNS SETOF bloc.realm_identity_provider
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    PERFORM bloc.directory_authority(admin);
    RETURN QUERY SELECT p.* FROM bloc.realm_identity_provider p WHERE p.realm_id=r AND p.enabled
      AND EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=u)
      AND NOT EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=r AND user_id=u AND provider_id=p.id)
      ORDER BY p.display_name,p.id;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_recovery_choices(uuid,uuid,bytea) FROM PUBLIC,bloc_operator,bloc_runtime,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_recovery_choices(uuid,uuid,bytea) TO bloc_runtime;

ALTER FUNCTION bloc.maintain_access() RENAME TO maintain_before_broker_recovery;
REVOKE ALL ON FUNCTION bloc.maintain_before_broker_recovery() FROM PUBLIC,bloc_operator,bloc_runtime,bloc_maintenance;
CREATE FUNCTION bloc.maintain_access() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE n integer;
BEGIN
    PERFORM bloc.realm_lock();
    DELETE FROM bloc.broker_recovery_grant WHERE id IN(SELECT id FROM bloc.broker_recovery_grant
        WHERE expires_at<=clock_timestamp() ORDER BY expires_at,id LIMIT 100);
    GET DIAGNOSTICS n=ROW_COUNT;
    RETURN n+bloc.maintain_before_broker_recovery();
END $$;
REVOKE ALL ON FUNCTION bloc.maintain_access() FROM PUBLIC,bloc_operator,bloc_runtime,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.maintain_access() TO bloc_maintenance;

-- An unclaimed grant, like a claimed grant, expires on installation restore.
CREATE FUNCTION bloc.broker_recovery_restore() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN DELETE FROM bloc.broker_recovery_grant; RETURN NEW; END $$;
CREATE TRIGGER broker_recovery_restore AFTER INSERT ON bloc.security_audit_event FOR EACH ROW
    WHEN (NEW.action='restore' AND NEW.outcome='success') EXECUTE FUNCTION bloc.broker_recovery_restore();
REVOKE ALL ON FUNCTION bloc.broker_recovery_restore() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

-- A return may have been sent upstream before a linked user was suspended.
CREATE FUNCTION bloc.broker_user_suspended() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    DELETE FROM bloc.broker_recovery_grant WHERE realm_id=NEW.realm_id AND user_id=NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER broker_user_suspended BEFORE UPDATE OF status ON bloc.realm_user FOR EACH ROW
    WHEN (OLD.status<>NEW.status AND NEW.status='suspended') EXECUTE FUNCTION bloc.broker_user_suspended();
REVOKE ALL ON FUNCTION bloc.broker_user_suspended() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

ALTER FUNCTION bloc.broker_live(uuid,uuid,bytea) RENAME TO broker_live_before_recovery;
CREATE FUNCTION bloc.broker_live(r uuid,attempt uuid,browser bytea) RETURNS bloc.realm_broker_attempt
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live_before_recovery(r,attempt,browser);
    IF a.purpose='recovery' AND (bloc.broker_recovery_live(r,a.recovery_grant_id)).id IS NULL THEN RETURN NULL; END IF;
    IF a.subject IS NOT NULL AND EXISTS(SELECT FROM bloc.realm_external_identity e JOIN bloc.realm_user u ON (u.realm_id,u.id)=(e.realm_id,e.user_id)
        WHERE (e.realm_id,e.provider_id,e.subject)=(r,a.provider_id,a.subject) AND (u.status<>'active' OR u.authentication_changed_at>=a.created_at))
    THEN RETURN NULL; END IF;
    RETURN a;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_live(uuid,uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.broker_recovery_suspend_realm() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    DELETE FROM bloc.broker_recovery_grant WHERE realm_id=NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER broker_recovery_suspend_realm AFTER UPDATE OF status ON bloc.realm FOR EACH ROW
    WHEN (OLD.status<>NEW.status AND NEW.status='suspended') EXECUTE FUNCTION bloc.broker_recovery_suspend_realm();
REVOKE ALL ON FUNCTION bloc.broker_recovery_suspend_realm() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

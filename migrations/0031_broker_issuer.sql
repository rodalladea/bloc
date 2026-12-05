CREATE FUNCTION bloc.realm_completed_authentication(s bloc.realm_user_session)
RETURNS timestamptz LANGUAGE sql STABLE SET search_path=pg_catalog,bloc,pg_temp AS $$
    SELECT greatest(q.observed_at,s.mfa_verified_at) FROM bloc.realm_primary_proof q
    WHERE (q.realm_id,q.user_id,q.id)=(s.realm_id,s.user_id,s.primary_proof_id);
$$;
REVOKE ALL ON FUNCTION bloc.realm_completed_authentication(bloc.realm_user_session) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE OR REPLACE FUNCTION bloc.oidc_auth_age(r uuid,digest bytea) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; s bloc.realm_user_session; q bloc.realm_primary_proof; authenticated_at timestamptz;
BEGIN
    checked:=bloc.realm_lock();
    s:=bloc.realm_session(r,digest,false); IF s.id IS NULL THEN RETURN NULL; END IF;
    SELECT * INTO STRICT q FROM bloc.realm_primary_proof WHERE id=s.primary_proof_id;
    authenticated_at:=CASE WHEN q.kind='password' THEN greatest(q.password_verified_at,s.mfa_verified_at) ELSE q.upstream_auth_time END;
    RETURN floor(extract(epoch FROM checked-authenticated_at))::bigint;
END $$;

CREATE OR REPLACE FUNCTION bloc.oidc_resume_login(r uuid, interaction uuid, browser bytea, session bytea, csrf bytea, code bytea)
RETURNS TABLE(outcome text, callback text, original_state text, app_name text, realm_name text, user_email text, scopes text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; i bloc.oidc_interaction; c bloc.oidc_client; s bloc.realm_user_session; g bloc.oidc_consent; epoch bigint; q bloc.realm_primary_proof;
BEGIN
 checked:=bloc.realm_lock();
 IF octet_length(browser) IS DISTINCT FROM 32 OR session IS NULL OR octet_length(csrf) IS DISTINCT FROM 32 OR octet_length(code) IS DISTINCT FROM 32 THEN RETURN; END IF;
 SELECT * INTO i FROM bloc.oidc_interaction WHERE realm_id=r AND id=interaction FOR UPDATE;
 IF i.id IS NULL OR i.status<>'pending' OR i.session_id IS NOT NULL OR i.browser_digest IS DISTINCT FROM browser OR i.expires_at<=checked OR i.authentication_after IS NULL THEN RETURN; END IF;
 s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL THEN RETURN; END IF;
 SELECT * INTO STRICT q FROM bloc.realm_primary_proof WHERE id=s.primary_proof_id;
 IF q.observed_at<i.authentication_after OR
    (q.kind='broker' AND (q.interaction_id IS DISTINCT FROM i.id OR
        (i.broker_fresh_primary AND (q.upstream_auth_time IS NULL OR q.upstream_auth_time<date_trunc('second',i.authentication_after)))))
 THEN RETURN; END IF;
 SELECT * INTO c FROM bloc.oidc_client WHERE realm_id=r AND client_id=i.client_id;
 IF c.client_id IS NULL OR NOT c.enabled OR c.policy_version<>i.policy_version OR NOT(i.redirect_uri=ANY(c.redirect_uris)) OR NOT(i.requested_scopes <@ c.allowed_scopes) THEN RETURN; END IF;
 SELECT * INTO g FROM bloc.oidc_consent WHERE realm_id=r AND client_id=i.client_id AND user_id=s.user_id;
 epoch:=CASE WHEN c.approval_mode='user' THEN coalesce(g.revocation_epoch,0) ELSE NULL END;
 IF i.force_consent OR (c.approval_mode='user' AND NOT (i.requested_scopes <@ coalesce(g.approved_scopes,ARRAY[]::text[]))) THEN
  UPDATE bloc.oidc_interaction SET session_id=s.id,csrf_digest=csrf,consent_epoch=coalesce(g.revocation_epoch,0) WHERE id=i.id;
  RETURN QUERY SELECT 'consent'::text,i.redirect_uri,i.state,c.display_name,realm.name,account.email,i.requested_scopes
  FROM bloc.realm realm JOIN bloc.realm_user account ON account.realm_id=realm.id
  WHERE realm.id=r AND account.id=s.user_id;
  RETURN;
 END IF;
 UPDATE bloc.oidc_interaction SET session_id=s.id,consent_epoch=epoch,status='finalized' WHERE id=i.id;
 INSERT INTO bloc.oidc_authorization_code(code_digest,interaction_id,created_at,expires_at) VALUES(code,i.id,checked,checked+interval '60 seconds');
 RETURN QUERY SELECT 'issued'::text,i.redirect_uri,i.state,NULL::text,NULL::text,NULL::text,i.requested_scopes;
END $$;

CREATE OR REPLACE FUNCTION bloc.oidc_exchange_snapshot(r uuid, c uuid, secret bytea, code bytea, callback text, challenge text)
RETURNS TABLE(outcome text, kid text, generation bigint, public_key text, subject text, requested_nonce text, authentication_time bigint, now_seconds bigint, session_end bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; client bloc.oidc_client; a bloc.oidc_authorization_code; i bloc.oidc_interaction; s bloc.realm_user_session; g bloc.oidc_consent; k bloc.oidc_signing_key; authority bloc.oidc_signing_authority; subject_id uuid; end_at timestamptz; p bloc.realm_authentication_settings;
BEGIN
 checked:=bloc.realm_lock();
 SELECT * INTO client FROM bloc.oidc_client WHERE realm_id=r AND client_id=c;
 IF client.client_id IS NULL OR octet_length(secret) IS DISTINCT FROM 32 OR client.secret_digest IS DISTINCT FROM secret THEN
  RETURN QUERY SELECT 'invalid_client',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN;
 END IF;
 SELECT * INTO a FROM bloc.oidc_authorization_code WHERE code_digest=code FOR UPDATE;
 IF a.code_digest IS NULL OR a.redeemed_at IS NOT NULL OR a.expires_at<=checked THEN
  RETURN QUERY SELECT 'invalid_grant',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN;
 END IF;
 SELECT * INTO i FROM bloc.oidc_interaction WHERE id=a.interaction_id AND realm_id=r AND client_id=c;
 IF i.id IS NULL OR i.status<>'finalized' OR NOT client.enabled OR client.policy_version<>i.policy_version OR i.redirect_uri IS DISTINCT FROM callback OR NOT(callback=ANY(client.redirect_uris)) OR i.code_challenge IS DISTINCT FROM challenge OR NOT(i.requested_scopes <@ client.allowed_scopes) THEN
  RETURN QUERY SELECT 'invalid_grant',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN;
 END IF;
 SELECT * INTO s FROM bloc.realm_user_session WHERE realm_id=r AND id=i.session_id;
 IF s.id IS NULL THEN RETURN QUERY SELECT 'invalid_grant',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN; END IF;
 s:=bloc.realm_session(r,s.session_digest,false);
 IF s.id IS NULL THEN RETURN QUERY SELECT 'invalid_grant',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN; END IF;
 IF client.approval_mode='user' THEN
  SELECT * INTO g FROM bloc.oidc_consent WHERE realm_id=r AND user_id=s.user_id AND client_id=c;
  IF g.user_id IS NULL OR g.revocation_epoch IS DISTINCT FROM i.consent_epoch OR NOT(i.requested_scopes <@ g.approved_scopes) THEN RETURN QUERY SELECT 'invalid_grant',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN; END IF;
 END IF;
 SELECT * INTO authority FROM bloc.oidc_signing_authority WHERE realm_id=r;
 SELECT * INTO k FROM bloc.oidc_signing_key WHERE realm_id=r AND bloc.oidc_signing_key.kid=authority.active_kid AND status='active';
 IF authority.realm_id IS NULL OR NOT authority.issuance_enabled OR k.kid IS NULL THEN RETURN QUERY SELECT 'unavailable',NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::bigint; RETURN; END IF;
 SELECT * INTO p FROM bloc.realm_authentication_settings WHERE realm_id=r;
 end_at:=least(s.expires_at,s.created_at+make_interval(secs=>p.session_absolute_seconds),s.last_activity_at+make_interval(secs=>p.session_idle_seconds));
 INSERT INTO bloc.oidc_subject(realm_id,user_id,sector_host) VALUES(r,s.user_id,client.sector_host)
 ON CONFLICT(realm_id,user_id,sector_host) DO UPDATE SET sector_host=EXCLUDED.sector_host RETURNING sub INTO subject_id;
 RETURN QUERY SELECT 'ok',k.kid,authority.generation,k.public_jwk::text,subject_id::text,i.nonce,
  floor(extract(epoch FROM bloc.realm_completed_authentication(s)))::bigint,
  floor(extract(epoch FROM checked))::bigint,floor(extract(epoch FROM end_at))::bigint;
END $$;

-- Recheck the exact registered application before exposing an error return.
CREATE FUNCTION bloc.broker_expired_application(r uuid,p uuid,requested_state bytea,browser bytea)
RETURNS TABLE(label text,callback text,original_state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz;
BEGIN
    checked:=bloc.realm_lock();
    RETURN QUERY SELECT c.display_name,i.redirect_uri,i.state FROM bloc.realm_broker_attempt a
    JOIN bloc.oidc_interaction i ON (i.realm_id,i.id)=(a.realm_id,a.interaction_id)
    JOIN bloc.oidc_client c ON (c.realm_id,c.client_id,c.policy_version)=(i.realm_id,i.client_id,i.policy_version)
    JOIN bloc.realm t ON t.id=a.realm_id AND t.status='active'
    WHERE a.realm_id=r AND a.provider_id=p AND a.state_digest=requested_state AND a.browser_digest=browser AND i.status='pending'
      AND i.expires_at<=checked AND c.enabled AND i.redirect_uri=ANY(c.redirect_uris);
END $$;
CREATE FUNCTION bloc.broker_form_callback(r uuid,attempt uuid,bearer bytea,browser bytea) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE interaction uuid; a bloc.realm_broker_attempt; f record;
BEGIN
    IF attempt IS NOT NULL AND bearer IS NULL THEN
        a:=bloc.broker_live(r,attempt,browser); interaction:=a.interaction_id;
    ELSIF attempt IS NULL AND bearer IS NOT NULL THEN
        SELECT * INTO f FROM bloc.mfa_flow_snapshot(r,bearer,browser,NULL);
        IF f.status<>'ok' THEN RETURN NULL; END IF;
        SELECT q.interaction_id INTO interaction FROM bloc.realm_primary_proof q WHERE q.id=(f.authority).primary_proof_id AND q.kind='broker';
    ELSE RETURN NULL; END IF;
    RETURN (SELECT bloc.oidc_browser_callback(r,i.browser_digest) FROM bloc.oidc_interaction i WHERE i.realm_id=r AND i.id=interaction);
END $$;
REVOKE ALL ON FUNCTION bloc.broker_expired_application(uuid,uuid,bytea,bytea),bloc.broker_form_callback(uuid,uuid,bytea,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_expired_application(uuid,uuid,bytea,bytea),bloc.broker_form_callback(uuid,uuid,bytea,bytea) TO bloc_runtime;

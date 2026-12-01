ALTER TABLE bloc.oidc_interaction ADD COLUMN authentication_after timestamptz;
ALTER TABLE bloc.oidc_interaction ADD COLUMN force_consent boolean NOT NULL DEFAULT false;
CREATE FUNCTION bloc.oidc_begin_login(r uuid, c uuid, callback text, scopes text[], challenge text, requested_state text, requested_nonce text, browser bytea, forced_consent boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; client bloc.oidc_client;
BEGIN
 checked:=bloc.realm_lock();
 SELECT * INTO client FROM bloc.oidc_client WHERE realm_id=r AND client_id=c AND enabled
  AND callback=ANY(redirect_uris) AND scopes <@ allowed_scopes AND 'openid'=ANY(scopes);
 IF client.client_id IS NULL OR octet_length(browser) IS DISTINCT FROM 32
  OR NOT EXISTS(SELECT FROM bloc.realm WHERE id=r AND status='active') THEN RETURN false; END IF;
 DELETE FROM bloc.oidc_interaction WHERE id IN (SELECT id FROM bloc.oidc_interaction WHERE status='pending' AND expires_at<=checked LIMIT 1000);
 IF (SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending' AND expires_at>checked AND browser_digest=browser)>=5
 OR (SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending' AND expires_at>checked AND realm_id=r)>=1000
 OR (SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending' AND expires_at>checked)>=10000
 THEN RAISE EXCEPTION 'capacity' USING ERRCODE='54000'; END IF;
 INSERT INTO bloc.oidc_interaction(realm_id,client_id,policy_version,browser_digest,redirect_uri,requested_scopes,code_challenge,state,nonce,status,created_at,expires_at,authentication_after,force_consent)
 VALUES(r,c,client.policy_version,browser,callback,scopes,challenge,requested_state,requested_nonce,'pending',checked,checked+interval '15 minutes',checked,forced_consent);
 RETURN true;
END $$;
CREATE FUNCTION bloc.oidc_pending_for_browser(r uuid, browser bytea, session bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE s bloc.realm_user_session;
BEGIN
 PERFORM bloc.realm_lock();
 IF octet_length(browser) IS DISTINCT FROM 32 OR session IS NULL THEN RETURN NULL; END IF;
 s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL THEN RETURN NULL; END IF;
 RETURN (SELECT i.id::text FROM bloc.oidc_interaction i
  WHERE i.realm_id=r AND i.browser_digest=browser AND i.status='pending' AND i.session_id IS NULL
  AND i.authentication_after IS NOT NULL AND s.password_verified_at>=i.authentication_after
  ORDER BY i.created_at DESC,i.id LIMIT 1);
END $$;
CREATE FUNCTION bloc.oidc_resume_login(r uuid, interaction uuid, browser bytea, session bytea, csrf bytea, code bytea)
RETURNS TABLE(outcome text, callback text, original_state text, app_name text, realm_name text, user_email text, scopes text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; i bloc.oidc_interaction; c bloc.oidc_client; s bloc.realm_user_session; g bloc.oidc_consent; epoch bigint;
BEGIN
 checked:=bloc.realm_lock();
 IF octet_length(browser) IS DISTINCT FROM 32 OR session IS NULL OR octet_length(csrf) IS DISTINCT FROM 32 OR octet_length(code) IS DISTINCT FROM 32 THEN RETURN; END IF;
 SELECT * INTO i FROM bloc.oidc_interaction WHERE realm_id=r AND id=interaction FOR UPDATE;
 IF i.id IS NULL OR i.status<>'pending' OR i.session_id IS NOT NULL OR i.browser_digest IS DISTINCT FROM browser OR i.expires_at<=checked OR i.authentication_after IS NULL THEN RETURN; END IF;
 s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL OR s.password_verified_at<i.authentication_after THEN RETURN; END IF;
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
REVOKE ALL ON FUNCTION bloc.oidc_begin_login(uuid,uuid,text,text[],text,text,text,bytea,boolean),bloc.oidc_pending_for_browser(uuid,bytea,bytea),bloc.oidc_resume_login(uuid,uuid,bytea,bytea,bytea,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_begin_login(uuid,uuid,text,text[],text,text,text,bytea,boolean),bloc.oidc_pending_for_browser(uuid,bytea,bytea),bloc.oidc_resume_login(uuid,uuid,bytea,bytea,bytea,bytea) TO bloc_runtime;

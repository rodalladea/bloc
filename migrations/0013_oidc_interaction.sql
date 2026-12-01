ALTER TABLE bloc.realm_user_session ADD CONSTRAINT realm_session_owned_id UNIQUE(realm_id,id);
CREATE TABLE bloc.oidc_interaction (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 realm_id uuid NOT NULL,
 client_id uuid NOT NULL,
 policy_version bigint NOT NULL,
 browser_digest bytea NOT NULL CHECK(octet_length(browser_digest)=32),
 csrf_digest bytea CHECK(csrf_digest IS NULL OR octet_length(csrf_digest)=32),
 redirect_uri text NOT NULL,
 requested_scopes text[] NOT NULL,
 code_challenge text NOT NULL,
 state text,
 nonce text,
 session_id uuid,
 consent_epoch bigint,
 status text NOT NULL CHECK(status IN ('pending','finalized','closed')),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 FOREIGN KEY(realm_id,client_id) REFERENCES bloc.oidc_client(realm_id,client_id),
 FOREIGN KEY(realm_id,session_id) REFERENCES bloc.realm_user_session(realm_id,id) ON DELETE CASCADE,
 CHECK(expires_at<=created_at+interval '15 minutes')
);
CREATE INDEX oidc_interaction_expiry ON bloc.oidc_interaction(expires_at);
CREATE TABLE bloc.oidc_authorization_code (
 code_digest bytea PRIMARY KEY CHECK(octet_length(code_digest)=32),
 interaction_id uuid NOT NULL UNIQUE REFERENCES bloc.oidc_interaction(id) ON DELETE CASCADE,
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 redeemed_at timestamptz,
 CHECK(expires_at<=created_at+interval '60 seconds')
);
CREATE INDEX oidc_authorization_code_expiry ON bloc.oidc_authorization_code(expires_at);
REVOKE ALL ON TABLE bloc.oidc_interaction,bloc.oidc_authorization_code FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.oidc_issue_existing(r uuid, c uuid, callback text, scopes text[], challenge text, requested_state text, requested_nonce text, session bytea, browser bytea, code bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; client bloc.oidc_client; current_session bloc.realm_user_session; interaction uuid; grant_row bloc.oidc_consent; epoch bigint;
BEGIN
 checked:=bloc.realm_lock();
 SELECT * INTO client FROM bloc.oidc_client
 WHERE realm_id=r AND client_id=c AND enabled
   AND callback=ANY(redirect_uris) AND scopes <@ allowed_scopes AND 'openid'=ANY(scopes);
 IF client.client_id IS NULL OR session IS NULL OR octet_length(browser) IS DISTINCT FROM 32 OR octet_length(code) IS DISTINCT FROM 32 THEN RETURN false; END IF;
 current_session:=bloc.realm_session(r,session,false);
 IF current_session.id IS NULL THEN RETURN false; END IF;
 IF client.approval_mode='user' THEN
  SELECT * INTO grant_row FROM bloc.oidc_consent WHERE realm_id=r AND client_id=c AND user_id=current_session.user_id;
  IF grant_row.user_id IS NULL OR NOT(scopes <@ grant_row.approved_scopes) THEN RETURN false; END IF;
  epoch:=grant_row.revocation_epoch;
 END IF;
 INSERT INTO bloc.oidc_interaction(realm_id,client_id,policy_version,browser_digest,redirect_uri,requested_scopes,code_challenge,state,nonce,session_id,consent_epoch,status,created_at,expires_at)
 VALUES(r,c,client.policy_version,browser,callback,scopes,challenge,requested_state,requested_nonce,current_session.id,epoch,'finalized',checked,checked+interval '15 minutes')
 RETURNING id INTO interaction;
 INSERT INTO bloc.oidc_authorization_code(code_digest,interaction_id,created_at,expires_at)
 VALUES(code,interaction,checked,checked+interval '60 seconds');
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_issue_existing(uuid,uuid,text,text[],text,text,text,bytea,bytea,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_issue_existing(uuid,uuid,text,text[],text,text,text,bytea,bytea,bytea) TO bloc_runtime;
CREATE FUNCTION bloc.oidc_begin_consent(r uuid, c uuid, callback text, scopes text[], challenge text, requested_state text, requested_nonce text, session bytea, browser bytea, csrf bytea, forced boolean)
RETURNS TABLE(interaction_id text, app_name text, realm_name text, user_email text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; client bloc.oidc_client; current_session bloc.realm_user_session; existing bloc.oidc_consent;
BEGIN
 checked:=bloc.realm_lock();
 SELECT * INTO client FROM bloc.oidc_client
 WHERE realm_id=r AND client_id=c AND enabled AND callback=ANY(redirect_uris)
 AND scopes <@ allowed_scopes AND 'openid'=ANY(scopes);
 IF client.client_id IS NULL OR session IS NULL OR octet_length(browser) IS DISTINCT FROM 32 OR octet_length(csrf) IS DISTINCT FROM 32 THEN RETURN; END IF;
 current_session:=bloc.realm_session(r,session,false);
 IF current_session.id IS NULL THEN RETURN; END IF;
 SELECT * INTO existing FROM bloc.oidc_consent WHERE realm_id=r AND client_id=c AND user_id=current_session.user_id;
 IF NOT forced AND (client.approval_mode<>'user' OR scopes <@ coalesce(existing.approved_scopes,ARRAY[]::text[])) THEN RETURN; END IF;
 DELETE FROM bloc.oidc_interaction WHERE id IN (SELECT id FROM bloc.oidc_interaction WHERE status='pending' AND expires_at<=checked LIMIT 1000);
 IF (SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending' AND expires_at>checked AND browser_digest=browser)>=5
 OR (SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending' AND expires_at>checked AND realm_id=r)>=1000
 OR (SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending' AND expires_at>checked)>=10000
 THEN RAISE EXCEPTION 'capacity' USING ERRCODE='54000'; END IF;
 RETURN QUERY
 WITH created AS (
   INSERT INTO bloc.oidc_interaction(realm_id,client_id,policy_version,browser_digest,csrf_digest,redirect_uri,requested_scopes,code_challenge,state,nonce,session_id,consent_epoch,status,created_at,expires_at)
   VALUES(r,c,client.policy_version,browser,csrf,callback,scopes,challenge,requested_state,requested_nonce,current_session.id,coalesce(existing.revocation_epoch,0),'pending',checked,checked+interval '15 minutes')
   RETURNING id
 )
 SELECT created.id::text, client.display_name, realm.name, account.email
 FROM created CROSS JOIN bloc.realm realm CROSS JOIN bloc.realm_user account
 WHERE realm.id=r AND account.realm_id=r AND account.id=current_session.user_id;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_begin_consent(uuid,uuid,text,text[],text,text,text,bytea,bytea,bytea,boolean) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_begin_consent(uuid,uuid,text,text[],text,text,text,bytea,bytea,bytea,boolean) TO bloc_runtime;
DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action IN (''oidc_consent''))';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action IN (''oidc_consent'') AND realm_id IS NOT NULL AND realm_user_id IS NOT NULL))';
END $$;
CREATE FUNCTION bloc.oidc_finalize_consent(r uuid, interaction uuid, session bytea, browser bytea, csrf bytea, decision text, code bytea)
RETURNS TABLE(outcome text, redirect_uri text, original_state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; i bloc.oidc_interaction; c bloc.oidc_client; s bloc.realm_user_session; g bloc.oidc_consent;
BEGIN
 checked:=bloc.realm_lock();
 IF decision IS NULL OR decision NOT IN ('allow','decline') OR session IS NULL OR octet_length(browser) IS DISTINCT FROM 32 OR octet_length(csrf) IS DISTINCT FROM 32 OR octet_length(code) IS DISTINCT FROM 32 THEN RETURN; END IF;
 SELECT * INTO i FROM bloc.oidc_interaction WHERE id=interaction AND realm_id=r FOR UPDATE;
 IF i.id IS NULL OR i.status<>'pending' OR i.expires_at<=checked OR i.browser_digest IS DISTINCT FROM browser OR i.csrf_digest IS DISTINCT FROM csrf THEN RETURN; END IF;
 s:=bloc.realm_session(r,session,false);
 IF s.id IS NULL OR s.id<>i.session_id THEN RETURN; END IF;
 SELECT * INTO c FROM bloc.oidc_client WHERE realm_id=r AND client_id=i.client_id;
 IF c.client_id IS NULL OR NOT c.enabled OR c.policy_version<>i.policy_version OR NOT(i.redirect_uri=ANY(c.redirect_uris)) OR NOT(i.requested_scopes <@ c.allowed_scopes) THEN RETURN; END IF;
 SELECT * INTO g FROM bloc.oidc_consent WHERE realm_id=r AND client_id=i.client_id AND user_id=s.user_id;
 IF coalesce(g.revocation_epoch,0)<>i.consent_epoch THEN RETURN; END IF;
 IF decision='decline' THEN
  UPDATE bloc.oidc_interaction SET status='closed' WHERE id=i.id;
  RETURN QUERY SELECT 'declined'::text,i.redirect_uri,i.state; RETURN;
 END IF;
 IF c.approval_mode='user' THEN
  INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch,updated_at)
  VALUES(r,s.user_id,i.client_id,i.requested_scopes,i.consent_epoch,checked)
  ON CONFLICT(realm_id,user_id,client_id) DO UPDATE SET approved_scopes=ARRAY(SELECT DISTINCT x FROM unnest(bloc.oidc_consent.approved_scopes||EXCLUDED.approved_scopes) x ORDER BY x),updated_at=checked;
 END IF;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id)
 VALUES(1,'oidc_consent','success',r,s.user_id,r,s.user_id);
 UPDATE bloc.oidc_interaction SET status='finalized' WHERE id=i.id;
 INSERT INTO bloc.oidc_authorization_code(code_digest,interaction_id,created_at,expires_at)
 VALUES(code,i.id,checked,checked+interval '60 seconds');
 RETURN QUERY SELECT 'allowed'::text,i.redirect_uri,i.state;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_finalize_consent(uuid,uuid,bytea,bytea,bytea,text,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_finalize_consent(uuid,uuid,bytea,bytea,bytea,text,bytea) TO bloc_runtime;

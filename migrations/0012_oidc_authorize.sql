CREATE FUNCTION bloc.oidc_authorization_client(r uuid, c uuid, callback text)
RETURNS TABLE(allowed_scopes text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
 PERFORM bloc.realm_lock();
 RETURN QUERY
 SELECT client.allowed_scopes
 FROM bloc.oidc_client client
 JOIN bloc.realm realm ON realm.id=client.realm_id
 WHERE client.realm_id=r AND client.client_id=c AND client.enabled
   AND realm.status='active' AND callback=ANY(client.redirect_uris);
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_authorization_client(uuid,uuid,text) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_authorization_client(uuid,uuid,text) TO bloc_runtime;
CREATE FUNCTION bloc.oidc_silent_prerequisite(r uuid, c uuid, callback text, scopes text[], session bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE client bloc.oidc_client; current_session bloc.realm_user_session; grant_scopes text[];
BEGIN
 PERFORM bloc.realm_lock();
 SELECT * INTO client FROM bloc.oidc_client
 WHERE realm_id=r AND client_id=c AND enabled AND callback=ANY(redirect_uris);
 IF client.client_id IS NULL OR NOT (scopes <@ client.allowed_scopes)
    OR NOT EXISTS(SELECT FROM bloc.realm WHERE id=r AND status='active')
 THEN RETURN 'invalid_client'; END IF;
 IF session IS NULL THEN RETURN 'login_required'; END IF;
 current_session:=bloc.realm_session(r,session,false);
 IF current_session.id IS NULL THEN RETURN 'login_required'; END IF;
 IF client.approval_mode='user' THEN
  SELECT approved_scopes INTO grant_scopes FROM bloc.oidc_consent
   WHERE realm_id=r AND user_id=current_session.user_id AND client_id=c;
  IF grant_scopes IS NULL OR NOT (scopes <@ grant_scopes) THEN RETURN 'consent_required'; END IF;
 END IF;
 RETURN 'ready';
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_silent_prerequisite(uuid,uuid,text,text[],bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_silent_prerequisite(uuid,uuid,text,text[],bytea) TO bloc_runtime;

CREATE FUNCTION bloc.oidc_cancel_login(r uuid, browser bytea)
RETURNS TABLE(callback text, original_state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; i bloc.oidc_interaction; c bloc.oidc_client;
BEGIN
 checked:=bloc.realm_lock();
 IF octet_length(browser) IS DISTINCT FROM 32 THEN RETURN; END IF;
 SELECT * INTO i FROM bloc.oidc_interaction
 WHERE realm_id=r AND browser_digest=browser AND status='pending' AND session_id IS NULL AND authentication_after IS NOT NULL
 ORDER BY created_at DESC,id LIMIT 1 FOR UPDATE;
 IF i.id IS NULL THEN RETURN; END IF;
 UPDATE bloc.oidc_interaction SET status='closed' WHERE id=i.id;
 SELECT * INTO c FROM bloc.oidc_client WHERE realm_id=r AND client_id=i.client_id;
 IF i.expires_at<=checked OR c.client_id IS NULL OR NOT c.enabled OR c.policy_version<>i.policy_version OR NOT(i.redirect_uri=ANY(c.redirect_uris)) OR NOT EXISTS(SELECT FROM bloc.realm WHERE id=r AND status='active') THEN RETURN; END IF;
 RETURN QUERY SELECT i.redirect_uri,i.state;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_cancel_login(uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_cancel_login(uuid,bytea) TO bloc_runtime;

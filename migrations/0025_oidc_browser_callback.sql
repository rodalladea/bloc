CREATE FUNCTION bloc.oidc_browser_callback(r uuid, browser bytea) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz;
BEGIN
 checked:=bloc.realm_lock();
 IF octet_length(browser) IS DISTINCT FROM 32 THEN RETURN NULL; END IF;
 RETURN (SELECT i.redirect_uri FROM bloc.oidc_interaction i
 JOIN bloc.oidc_client c ON c.realm_id=i.realm_id AND c.client_id=i.client_id
 JOIN bloc.realm realm ON realm.id=i.realm_id
 WHERE i.realm_id=r AND i.browser_digest=browser AND i.status='pending' AND i.session_id IS NULL
 AND i.authentication_after IS NOT NULL AND i.expires_at>checked AND c.enabled AND realm.status='active'
 AND c.policy_version=i.policy_version AND i.redirect_uri=ANY(c.redirect_uris)
 ORDER BY i.created_at DESC,i.id LIMIT 1);
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_browser_callback(uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_browser_callback(uuid,bytea) TO bloc_runtime;

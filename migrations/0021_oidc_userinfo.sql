CREATE FUNCTION bloc.oidc_userinfo(r uuid, bearer bytea)
RETURNS TABLE(subject text, display_name text, email text, scopes text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; t bloc.oidc_access_token; i bloc.oidc_interaction; c bloc.oidc_client; s bloc.realm_user_session; g bloc.oidc_consent;
BEGIN
 checked:=bloc.realm_lock();
 IF octet_length(bearer) IS DISTINCT FROM 32 THEN RETURN; END IF;
 SELECT * INTO t FROM bloc.oidc_access_token WHERE token_digest=bearer AND expires_at>checked;
 IF t.token_digest IS NULL THEN RETURN; END IF;
 SELECT * INTO i FROM bloc.oidc_interaction WHERE id=t.interaction_id AND realm_id=r AND status='finalized';
 IF i.id IS NULL THEN RETURN; END IF;
 SELECT * INTO c FROM bloc.oidc_client WHERE realm_id=r AND client_id=i.client_id;
 IF c.client_id IS NULL OR NOT c.enabled OR c.policy_version<>i.policy_version OR NOT(i.requested_scopes <@ c.allowed_scopes) THEN RETURN; END IF;
 SELECT * INTO s FROM bloc.realm_user_session WHERE realm_id=r AND id=i.session_id;
 IF s.id IS NULL THEN RETURN; END IF;
 s:=bloc.realm_session(r,s.session_digest,false); IF s.id IS NULL THEN RETURN; END IF;
 IF c.approval_mode='user' THEN
  SELECT * INTO g FROM bloc.oidc_consent WHERE realm_id=r AND user_id=s.user_id AND client_id=c.client_id;
  IF g.user_id IS NULL OR g.revocation_epoch IS DISTINCT FROM i.consent_epoch OR NOT(i.requested_scopes <@ g.approved_scopes) THEN RETURN; END IF;
 END IF;
 RETURN QUERY SELECT t.sub::text,u.display_name,u.email,i.requested_scopes FROM bloc.realm_user u WHERE u.realm_id=r AND u.id=s.user_id;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_userinfo(uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_userinfo(uuid,bytea) TO bloc_runtime;

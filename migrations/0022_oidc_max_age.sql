CREATE FUNCTION bloc.oidc_auth_age(r uuid, digest bytea)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; s bloc.realm_user_session;
BEGIN
 checked:=bloc.realm_lock();
 IF octet_length(digest) IS DISTINCT FROM 32 THEN RETURN NULL; END IF;
 s:=bloc.realm_session(r,digest,false);
 IF s.id IS NULL THEN RETURN NULL; END IF;
 RETURN floor(extract(epoch FROM checked-greatest(s.password_verified_at,coalesce(s.mfa_verified_at,s.password_verified_at))))::bigint;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_auth_age(uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_auth_age(uuid,bytea) TO bloc_runtime;

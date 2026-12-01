CREATE TABLE bloc.oidc_signing_key (
 realm_id uuid NOT NULL REFERENCES bloc.realm,
 kid text NOT NULL CHECK(octet_length(kid) BETWEEN 1 AND 128 AND kid ~ '^[A-Za-z0-9._~-]+$'),
 private_fingerprint bytea NOT NULL CHECK(octet_length(private_fingerprint)=32),
 public_jwk jsonb NOT NULL CHECK(
  jsonb_typeof(public_jwk)='object'
  AND public_jwk->>'kty'='RSA' AND public_jwk->>'alg'='RS256'
  AND public_jwk->>'use'='sig' AND public_jwk->>'kid'=kid
  AND jsonb_typeof(public_jwk->'n')='string' AND jsonb_typeof(public_jwk->'e')='string'
  AND NOT(public_jwk ?| ARRAY['d','p','q','dp','dq','qi','oth','k'])
  AND octet_length(public_jwk::text)<=8192
 ),
 status text NOT NULL CHECK(status IN ('staged','active','verify_only','compromised')),
 published_at timestamptz NOT NULL,
 last_token_expiry timestamptz,
 retired_at timestamptz,
 PRIMARY KEY(realm_id,kid)
);
CREATE UNIQUE INDEX oidc_one_active_key ON bloc.oidc_signing_key(realm_id) WHERE status='active';
CREATE TABLE bloc.oidc_signing_authority (
 realm_id uuid PRIMARY KEY REFERENCES bloc.realm,
 active_kid text NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 issuance_enabled boolean NOT NULL DEFAULT false,
 FOREIGN KEY(realm_id,active_kid) REFERENCES bloc.oidc_signing_key(realm_id,kid)
);
REVOKE ALL ON TABLE bloc.oidc_signing_key,bloc.oidc_signing_authority FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.oidc_public_keys(r uuid) RETURNS TABLE(public_key text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
 PERFORM bloc.realm_lock();
 RETURN QUERY SELECT jsonb_build_object('kty','RSA','kid',k.kid,'alg','RS256','use','sig','n',k.public_jwk->>'n','e',k.public_jwk->>'e')::text
 FROM bloc.oidc_signing_key k JOIN bloc.realm realm ON realm.id=k.realm_id
 WHERE k.realm_id=r AND realm.status='active'
 AND (k.status IN ('staged','active') OR
  (k.status='verify_only' AND coalesce(k.last_token_expiry,k.published_at)+interval '60 seconds'>clock_timestamp()))
 ORDER BY k.published_at,k.kid;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_public_keys(uuid) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_public_keys(uuid) TO bloc_runtime;

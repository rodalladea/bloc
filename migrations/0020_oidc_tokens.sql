CREATE TABLE bloc.oidc_subject (
 realm_id uuid NOT NULL, user_id uuid NOT NULL, sector_host text NOT NULL,
 sub uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
 PRIMARY KEY(realm_id,user_id,sector_host),
 FOREIGN KEY(realm_id,user_id) REFERENCES bloc.realm_user(realm_id,id)
);
CREATE TABLE bloc.oidc_access_token (
 token_digest bytea PRIMARY KEY CHECK(octet_length(token_digest)=32),
 interaction_id uuid NOT NULL REFERENCES bloc.oidc_interaction(id) ON DELETE CASCADE,
 sub uuid NOT NULL REFERENCES bloc.oidc_subject(sub),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '300 seconds')
);
CREATE INDEX oidc_access_token_expiry ON bloc.oidc_access_token(expires_at);
REVOKE ALL ON bloc.oidc_subject,bloc.oidc_access_token FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.oidc_exchange_snapshot(r uuid, c uuid, secret bytea, code bytea, callback text, challenge text)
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
  floor(extract(epoch FROM greatest(s.password_verified_at,coalesce(s.mfa_verified_at,s.password_verified_at))))::bigint,
  floor(extract(epoch FROM checked))::bigint,floor(extract(epoch FROM end_at))::bigint;
END $$;
CREATE FUNCTION bloc.oidc_exchange_commit(r uuid, c uuid, secret bytea, code bytea, callback text, challenge text, selected_kid text, selected_generation bigint, selected_sub uuid, issued bigint, expires bigint, bearer bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE x record; interaction uuid; checked timestamptz;
BEGIN
 SELECT * INTO x FROM bloc.oidc_exchange_snapshot(r,c,secret,code,callback,challenge);
 checked:=clock_timestamp();
 IF x.outcome IS DISTINCT FROM 'ok' OR x.kid IS DISTINCT FROM selected_kid OR x.generation IS DISTINCT FROM selected_generation OR x.subject IS DISTINCT FROM selected_sub::text OR octet_length(bearer) IS DISTINCT FROM 32 OR issued>x.now_seconds OR issued<x.now_seconds-5 OR expires<>least(issued+300,x.session_end) OR expires<=x.now_seconds THEN RETURN false; END IF;
 UPDATE bloc.oidc_authorization_code SET redeemed_at=checked WHERE code_digest=code AND redeemed_at IS NULL AND expires_at>checked RETURNING interaction_id INTO interaction;
 IF interaction IS NULL THEN RETURN false; END IF;
 INSERT INTO bloc.oidc_access_token(token_digest,interaction_id,sub,issued_at,expires_at) VALUES(bearer,interaction,selected_sub,to_timestamp(issued),to_timestamp(expires));
 UPDATE bloc.oidc_signing_key SET last_token_expiry=greatest(coalesce(last_token_expiry,to_timestamp(expires)),to_timestamp(expires)) WHERE realm_id=r AND kid=selected_kid;
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_exchange_snapshot(uuid,uuid,bytea,bytea,text,text),bloc.oidc_exchange_commit(uuid,uuid,bytea,bytea,text,text,text,bigint,uuid,bigint,bigint,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_exchange_snapshot(uuid,uuid,bytea,bytea,text,text),bloc.oidc_exchange_commit(uuid,uuid,bytea,bytea,text,text,text,bigint,uuid,bigint,bigint,bytea) TO bloc_runtime;

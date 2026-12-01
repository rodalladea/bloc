DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action IN (''oidc_signing_initialize'',''oidc_signing_stage'',''oidc_signing_activate''))';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action IN (''oidc_signing_initialize'',''oidc_signing_stage'',''oidc_signing_activate'') AND realm_id IS NOT NULL AND realm_user_id IS NULL))';
END $$;
CREATE FUNCTION bloc.oidc_signing_change(r uuid, op text, key_id text, material jsonb, expected bigint, confirmed boolean, fingerprint bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; authority bloc.oidc_signing_authority; next_key bloc.oidc_signing_key;
BEGIN
 checked:=bloc.realm_lock();
 IF r IS NULL OR key_id IS NULL OR material IS NULL OR expected IS NULL OR confirmed IS NULL OR octet_length(fingerprint) IS DISTINCT FROM 32 OR NOT EXISTS(SELECT FROM bloc.realm WHERE id=r) THEN RETURN 'invalid'; END IF;
 SELECT * INTO authority FROM bloc.oidc_signing_authority WHERE realm_id=r FOR UPDATE;
 IF op='initialize' THEN
  IF authority.realm_id IS NOT NULL OR expected<>0 OR NOT confirmed OR EXISTS(SELECT FROM bloc.oidc_signing_key WHERE realm_id=r) THEN RETURN 'conflict'; END IF;
  INSERT INTO bloc.oidc_signing_key(realm_id,kid,public_jwk,private_fingerprint,status,published_at) VALUES(r,key_id,material,fingerprint,'active',checked);
  INSERT INTO bloc.oidc_signing_authority(realm_id,active_kid,generation,issuance_enabled) VALUES(r,key_id,1,true);
 ELSIF op='stage' THEN
  IF authority.realm_id IS NULL OR expected<>authority.generation OR EXISTS(SELECT FROM bloc.oidc_signing_key WHERE realm_id=r AND kid=key_id) THEN RETURN 'conflict'; END IF;
  INSERT INTO bloc.oidc_signing_key(realm_id,kid,public_jwk,private_fingerprint,status,published_at) VALUES(r,key_id,material,fingerprint,'staged',checked);
 ELSIF op='activate' THEN
  SELECT * INTO next_key FROM bloc.oidc_signing_key WHERE realm_id=r AND kid=key_id FOR UPDATE;
  IF authority.realm_id IS NULL OR NOT authority.issuance_enabled OR NOT EXISTS(SELECT FROM bloc.oidc_signing_key WHERE realm_id=r AND kid=authority.active_kid AND status='active') OR expected<>authority.generation OR NOT confirmed OR next_key.status IS DISTINCT FROM 'staged' OR next_key.published_at>checked-interval '120 seconds' OR next_key.public_jwk IS DISTINCT FROM material OR next_key.private_fingerprint IS DISTINCT FROM fingerprint THEN RETURN 'conflict'; END IF;
  UPDATE bloc.oidc_signing_key SET status='verify_only',retired_at=checked WHERE realm_id=r AND kid=authority.active_kid;
  UPDATE bloc.oidc_signing_key SET status='active' WHERE realm_id=r AND kid=key_id;
  UPDATE bloc.oidc_signing_authority SET active_kid=key_id,generation=generation+1 WHERE realm_id=r;
 ELSE RETURN 'invalid'; END IF;
 INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id) VALUES(1,'oidc_signing_'||op,'success',r);
 RETURN 'ok';
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_signing_change(uuid,text,text,jsonb,bigint,boolean,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_signing_change(uuid,text,text,jsonb,bigint,boolean,bytea) TO bloc_operator;

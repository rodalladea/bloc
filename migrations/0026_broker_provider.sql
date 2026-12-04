CREATE TABLE bloc.realm_identity_provider (
    realm_id uuid NOT NULL REFERENCES bloc.realm(id),
    id uuid NOT NULL,
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 2048),
    client_id text NOT NULL CHECK (octet_length(client_id) BETWEEN 1 AND 512),
    binding_revision bigint CHECK (binding_revision > 0),
    enabled boolean NOT NULL DEFAULT false,
    ever_enabled boolean NOT NULL DEFAULT false,
    first_login_mode text NOT NULL DEFAULT 'existing_only'
      CHECK (first_login_mode IN ('existing_only', 'create_on_first_login')),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    PRIMARY KEY (realm_id, id),
    UNIQUE (realm_id, issuer),
    CHECK (NOT enabled OR (ever_enabled AND binding_revision IS NOT NULL))
);
REVOKE ALL ON bloc.realm_identity_provider FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
 WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action=''broker_provider_change'')';
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
 WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
 ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
 EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||
   ' OR (action=''broker_provider_change'' AND realm_id IS NOT NULL AND realm_user_id IS NULL))';
END $$;

CREATE FUNCTION bloc.broker_admin_providers(admin_digest bytea, r uuid, p uuid)
RETURNS SETOF bloc.realm_identity_provider
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    PERFORM bloc.directory_authority(admin_digest);
    RETURN QUERY SELECT v.* FROM bloc.realm_identity_provider v
     WHERE v.realm_id=r AND (p IS NULL OR v.id=p)
     ORDER BY v.display_name COLLATE "C", v.id;
END $$;

CREATE FUNCTION bloc.broker_provider_change(admin_digest bytea, r uuid, p uuid, expected bigint,
    operation text, label text, issuer_url text, client text, revision bigint, mode text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE aid uuid; previous bloc.realm_identity_provider;
BEGIN
    aid:=bloc.directory_authority(admin_digest);
    IF NOT EXISTS (SELECT FROM bloc.realm WHERE id=r) THEN RETURN 'missing'; END IF;
    IF operation='create' THEN
        IF expected IS NOT NULL THEN RETURN 'invalid'; END IF;
        INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id)
        VALUES(r,p,label,issuer_url,client) ON CONFLICT DO NOTHING;
        IF NOT FOUND THEN RETURN 'duplicate'; END IF;
    ELSE
        SELECT * INTO previous FROM bloc.realm_identity_provider WHERE realm_id=r AND id=p FOR UPDATE;
        IF NOT FOUND THEN RETURN 'missing'; END IF;
        IF expected IS DISTINCT FROM previous.version THEN RETURN 'stale'; END IF;
        IF operation='disable' THEN
            UPDATE bloc.realm_identity_provider SET enabled=false,version=version+1 WHERE realm_id=r AND id=p;
        ELSIF operation IN ('save','enable') THEN
            IF previous.ever_enabled AND (issuer_url IS DISTINCT FROM previous.issuer OR client IS DISTINCT FROM previous.client_id)
            THEN RETURN 'pinned'; END IF;
            IF (operation='enable' OR previous.enabled) AND revision IS NULL THEN RETURN 'binding'; END IF;
            IF EXISTS(SELECT FROM bloc.realm_identity_provider v WHERE v.realm_id=r AND v.issuer=issuer_url AND v.id<>p)
            THEN RETURN 'duplicate'; END IF;
            UPDATE bloc.realm_identity_provider SET display_name=label,issuer=issuer_url,client_id=client,
                binding_revision=revision,first_login_mode=mode,enabled=(enabled OR operation='enable'),
                ever_enabled=(ever_enabled OR operation='enable'),version=version+1
            WHERE realm_id=r AND id=p;
        ELSE RETURN 'invalid'; END IF;
    END IF;
    INSERT INTO bloc.security_audit_event(installation_id,administrator_id,action,outcome,realm_id)
        VALUES(1,aid,'broker_provider_change','success',r);
    RETURN 'ok';
END $$;

CREATE FUNCTION bloc.broker_choices(r uuid, p uuid) RETURNS SETOF bloc.realm_identity_provider
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    PERFORM bloc.realm_lock();
    RETURN QUERY SELECT v.* FROM bloc.realm_identity_provider v JOIN bloc.realm t ON t.id=v.realm_id
    WHERE v.realm_id=r AND v.enabled AND t.status='active' AND (p IS NULL OR p=v.id)
    ORDER BY v.display_name COLLATE "C",v.id;
END $$;

REVOKE ALL ON FUNCTION bloc.broker_admin_providers(bytea,uuid,uuid),
    bloc.broker_provider_change(bytea,uuid,uuid,bigint,text,text,text,text,bigint,text),
    bloc.broker_choices(uuid,uuid) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_admin_providers(bytea,uuid,uuid),
    bloc.broker_provider_change(bytea,uuid,uuid,bigint,text,text,text,text,bigint,text),
    bloc.broker_choices(uuid,uuid) TO bloc_runtime;

CREATE TABLE bloc.realm_external_identity (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    provider_id uuid NOT NULL,
    subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 255),
    linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (realm_id, provider_id, subject),
    UNIQUE (realm_id, user_id, provider_id),
    UNIQUE (realm_id, user_id, id),
    FOREIGN KEY (realm_id, user_id) REFERENCES bloc.realm_user(realm_id, id),
    FOREIGN KEY (realm_id, provider_id) REFERENCES bloc.realm_identity_provider(realm_id, id)
);
REVOKE ALL ON bloc.realm_external_identity FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

-- A broker-owned account cannot become eligible for ordinary first activation
-- when a provider is disabled or its last historical link is replaced.
ALTER TABLE bloc.realm_user ADD COLUMN ever_broker_linked boolean NOT NULL DEFAULT false;

CREATE FUNCTION bloc.broker_first_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    UPDATE bloc.realm_user SET ever_broker_linked=true
    WHERE realm_id=NEW.realm_id AND id=NEW.user_id AND NOT ever_broker_linked;
    DELETE FROM bloc.realm_user_access_link
    WHERE realm_id=NEW.realm_id AND user_id=NEW.user_id AND purpose='activation';
    RETURN NEW;
END $$;
CREATE TRIGGER broker_first_link AFTER INSERT ON bloc.realm_external_identity
FOR EACH ROW EXECUTE FUNCTION bloc.broker_first_link();
REVOKE ALL ON FUNCTION bloc.broker_first_link() FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

ALTER FUNCTION bloc.realm_issue_link(uuid,uuid,text,bytea,bytea,bytea,bigint,boolean,bytea) RENAME TO realm_issue_link_before_broker;
REVOKE ALL ON FUNCTION bloc.realm_issue_link_before_broker(uuid,uuid,text,bytea,bytea,bytea,bigint,boolean,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
CREATE FUNCTION bloc.realm_issue_link(r uuid,u uuid,p text,digest bytea,browser bytea,token bytea,expected bigint,confirmed boolean,link bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    PERFORM bloc.directory_authority(digest);
    IF p='activation' AND EXISTS(SELECT FROM bloc.realm_user WHERE realm_id=r AND id=u AND ever_broker_linked)
    THEN RETURN 'stale'; END IF;
    RETURN bloc.realm_issue_link_before_broker(r,u,p,digest,browser,token,expected,confirmed,link);
END $$;
REVOKE ALL ON FUNCTION bloc.realm_issue_link(uuid,uuid,text,bytea,bytea,bytea,bigint,boolean,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.realm_issue_link(uuid,uuid,text,bytea,bytea,bytea,bigint,boolean,bytea) TO bloc_runtime;

DO $$ DECLARE expression text; events constant text := '(''broker_user_admit'',''broker_identity_link'',''broker_identity_unlink'',''broker_primary_sign_in'')'; BEGIN
    SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
    WHERE conrelid='bloc.security_audit_event'::regclass AND conname='security_audit_event_action_check';
    ALTER TABLE bloc.security_audit_event DROP CONSTRAINT security_audit_event_action_check;
    EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT security_audit_event_action_check CHECK ('||expression||' OR action IN '||events||')';
    SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
    WHERE conrelid='bloc.security_audit_event'::regclass AND conname='directory_target';
    ALTER TABLE bloc.security_audit_event DROP CONSTRAINT directory_target;
    EXECUTE 'ALTER TABLE bloc.security_audit_event ADD CONSTRAINT directory_target CHECK ('||expression||' OR (action IN '||events||' AND realm_id IS NOT NULL AND realm_user_id IS NOT NULL))';
END $$;

-- Only guarded flows that have verified the attempt and, when supplied, the
-- independent owner may call this operation. All callers hold the installation lock.
CREATE FUNCTION bloc.broker_resolve_identity(a bloc.realm_broker_attempt, confirmed_owner uuid)
RETURNS bloc.realm_external_identity
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE identity bloc.realm_external_identity; owner uuid; event text;
BEGIN
    IF a.id IS NULL OR a.stage<>'awaiting_decision' THEN RETURN NULL; END IF;
    SELECT e.* INTO identity FROM bloc.realm_external_identity e
    WHERE e.realm_id=a.realm_id AND e.provider_id=a.provider_id AND e.subject=a.subject;
    IF FOUND THEN
        IF (confirmed_owner IS NOT NULL AND identity.user_id<>confirmed_owner)
        OR NOT EXISTS(SELECT FROM bloc.realm_user WHERE realm_id=a.realm_id AND id=identity.user_id AND status='active')
        THEN RETURN NULL; END IF;
        RETURN identity;
    END IF;
    IF confirmed_owner IS NOT NULL THEN
        IF NOT EXISTS(SELECT FROM bloc.realm_user WHERE realm_id=a.realm_id AND id=confirmed_owner AND status='active')
        OR EXISTS(SELECT FROM bloc.realm_external_identity WHERE realm_id=a.realm_id AND user_id=confirmed_owner AND provider_id=a.provider_id)
        THEN RETURN NULL; END IF;
        owner:=confirmed_owner; event:='broker_identity_link';
    ELSE
        IF a.purpose<>'sign_in' OR a.verified_email IS NULL OR NOT EXISTS(
            SELECT FROM bloc.realm_identity_provider WHERE realm_id=a.realm_id AND id=a.provider_id
            AND version=a.provider_version AND enabled AND first_login_mode='create_on_first_login'
        ) THEN RETURN NULL; END IF;
        INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at)
        VALUES(gen_random_uuid(),a.realm_id,a.verified_email,clock_timestamp(),clock_timestamp())
        ON CONFLICT(realm_id,email) DO NOTHING RETURNING id INTO owner;
        IF owner IS NULL THEN RETURN NULL; END IF;
        event:='broker_user_admit';
    END IF;
    INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject)
    VALUES(a.realm_id,owner,a.provider_id,a.subject) RETURNING * INTO identity;
    INSERT INTO bloc.security_audit_event(installation_id,action,outcome,realm_id,realm_user_id,actor_realm_id,actor_user_id)
    VALUES(1,event,'success',a.realm_id,owner,CASE WHEN confirmed_owner IS NOT NULL THEN a.realm_id END,confirmed_owner);
    RETURN identity;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_resolve_identity(bloc.realm_broker_attempt,uuid) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

CREATE FUNCTION bloc.broker_owner_view(r uuid,attempt uuid,browser bytea)
RETURNS TABLE(label text, disposition text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' THEN RETURN; END IF;
    RETURN QUERY SELECT p.display_name,
        CASE WHEN a.purpose='link' THEN 'confirm'
        WHEN EXISTS(SELECT FROM bloc.realm_external_identity e WHERE e.realm_id=r AND e.provider_id=p.id AND e.subject=a.subject)
            OR (p.first_login_mode='create_on_first_login' AND a.verified_email IS NOT NULL
                AND NOT EXISTS(SELECT FROM bloc.realm_user WHERE realm_id=r AND email=a.verified_email)) THEN 'continue'
        ELSE 'prove' END
    FROM bloc.realm_identity_provider p WHERE p.realm_id=r AND p.id=a.provider_id;
END $$;
REVOKE ALL ON FUNCTION bloc.broker_owner_view(uuid,uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_owner_view(uuid,uuid,bytea) TO bloc_runtime;

CREATE FUNCTION bloc.realm_access_method(r uuid,u uuid,digest bytea) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
BEGIN
    PERFORM bloc.directory_authority(digest);
    RETURN (SELECT CASE WHEN c.user_id IS NOT NULL THEN 'password'
        WHEN a.ever_broker_linked THEN 'broker' ELSE 'activation' END
        FROM bloc.realm_user a LEFT JOIN bloc.realm_user_credential c ON (c.realm_id,c.user_id)=(a.realm_id,a.id)
        WHERE a.realm_id=r AND a.id=u);
END $$;
REVOKE ALL ON FUNCTION bloc.realm_access_method(uuid,uuid,bytea) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.realm_access_method(uuid,uuid,bytea) TO bloc_runtime;

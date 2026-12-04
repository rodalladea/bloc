ALTER TABLE bloc.oidc_interaction ADD CONSTRAINT oidc_interaction_realm_id UNIQUE(realm_id,id);

ALTER TABLE bloc.oidc_interaction ADD COLUMN broker_fresh_primary boolean NOT NULL DEFAULT false;

CREATE TABLE bloc.realm_broker_attempt (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id uuid NOT NULL, provider_id uuid NOT NULL,
    provider_version bigint NOT NULL,
    purpose text NOT NULL CHECK(purpose IN ('sign_in','link')),
    stage text NOT NULL DEFAULT 'awaiting_provider' CHECK(stage IN ('awaiting_provider','exchanging','awaiting_decision')),
    state_digest bytea NOT NULL UNIQUE CHECK(octet_length(state_digest)=32),
    browser_digest bytea NOT NULL REFERENCES bloc.realm_form_state(browser_digest) ON DELETE CASCADE,
    nonce_digest bytea NOT NULL CHECK(octet_length(nonce_digest)=32),
    verifier_envelope bytea,
    interaction_id uuid, initiating_session_id uuid,
    require_iss boolean, require_fresh boolean NOT NULL,
    subject text COLLATE "C", verified_email text, upstream_auth_time timestamptz,
    created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
    FOREIGN KEY(realm_id,provider_id) REFERENCES bloc.realm_identity_provider(realm_id,id),
    FOREIGN KEY(realm_id,interaction_id) REFERENCES bloc.oidc_interaction(realm_id,id) ON DELETE CASCADE,
    FOREIGN KEY(realm_id,initiating_session_id) REFERENCES bloc.realm_user_session(realm_id,id) ON DELETE CASCADE,
    CHECK((purpose='link')=(initiating_session_id IS NOT NULL)),
    CHECK(purpose='sign_in' OR interaction_id IS NULL),
    CHECK((stage='awaiting_provider')=(verifier_envelope IS NOT NULL)),
    CHECK(require_iss IS NOT NULL OR stage='awaiting_provider'),
    CHECK((stage='awaiting_decision')=(subject IS NOT NULL)),
    CHECK(expires_at<=created_at+interval '10 minutes')
);
CREATE INDEX broker_expiry ON bloc.realm_broker_attempt(expires_at,id);
CREATE INDEX broker_realm ON bloc.realm_broker_attempt(realm_id,expires_at);
CREATE INDEX broker_browser ON bloc.realm_broker_attempt(browser_digest,expires_at);
REVOKE ALL ON bloc.realm_broker_attempt FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;

-- Used inside other guarded operations with the installation lock held.
CREATE FUNCTION bloc.broker_live(r uuid, attempt uuid, browser bytea) RETURNS bloc.realm_broker_attempt
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; a bloc.realm_broker_attempt;
BEGIN
    checked:=bloc.realm_lock();
    SELECT b.* INTO a FROM bloc.realm_broker_attempt b
      JOIN bloc.realm_identity_provider p ON (p.realm_id,p.id,p.version)=(b.realm_id,b.provider_id,b.provider_version)
      JOIN bloc.realm t ON t.id=b.realm_id
      JOIN bloc.realm_form_state f ON (f.realm_id,f.browser_digest)=(b.realm_id,b.browser_digest)
      WHERE b.realm_id=r AND b.id=attempt AND b.browser_digest=browser AND t.status='active' AND p.enabled
        AND b.expires_at>checked AND f.expires_at>checked;
    IF a.interaction_id IS NOT NULL AND NOT EXISTS(SELECT FROM bloc.oidc_interaction i WHERE i.realm_id=r AND i.id=a.interaction_id AND i.status='pending' AND i.session_id IS NULL AND i.expires_at>checked)
    THEN RETURN NULL; END IF;
    IF a.initiating_session_id IS NOT NULL AND (bloc.realm_session(r,(SELECT session_digest FROM bloc.realm_user_session WHERE realm_id=r AND id=a.initiating_session_id),false)).id IS NULL
    THEN RETURN NULL; END IF;
    RETURN a;
END $$;

CREATE FUNCTION bloc.broker_start(r uuid,p uuid,v bigint, browser bytea, csrf bytea, requested_state bytea, nonce bytea,
    envelope bytea, interaction uuid, interaction_browser bytea, session bytea, response_issuer boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; deadline timestamptz; source_form bloc.realm_form_state; i bloc.oidc_interaction; s bloc.realm_user_session;
BEGIN
    checked:=bloc.realm_lock();
    IF NOT EXISTS(SELECT FROM bloc.realm_identity_provider bp JOIN bloc.realm t ON t.id=bp.realm_id
      WHERE bp.realm_id=r AND bp.id=p AND bp.version=v AND bp.enabled AND t.status='active') THEN RETURN 'invalid'; END IF;
    IF session IS NOT NULL THEN s:=bloc.realm_session(r,session,false); IF s.id IS NULL OR interaction IS NOT NULL THEN RETURN 'invalid'; END IF; END IF;
    SELECT * INTO source_form FROM bloc.realm_form_state f WHERE f.realm_id=r AND f.browser_digest=browser AND f.csrf_token=csrf
      AND f.purpose=CASE WHEN s.id IS NULL THEN 'anonymous' ELSE 'account' END AND f.session_id IS NOT DISTINCT FROM s.id AND f.expires_at>checked;
    IF NOT FOUND THEN RETURN 'invalid'; END IF;
    deadline:=least(checked+interval '10 minutes',source_form.expires_at,s.expires_at);
    IF interaction IS NOT NULL THEN
        SELECT * INTO i FROM bloc.oidc_interaction WHERE realm_id=r AND id=interaction AND browser_digest=interaction_browser
          AND status='pending' AND session_id IS NULL AND expires_at>checked;
        IF NOT FOUND THEN RETURN 'invalid'; END IF;
        deadline:=least(deadline,i.expires_at);
    END IF;
    DELETE FROM bloc.realm_broker_attempt WHERE id IN(SELECT id FROM bloc.realm_broker_attempt WHERE expires_at<=checked ORDER BY expires_at,id LIMIT 100);
    IF (SELECT count(*) FROM bloc.realm_broker_attempt WHERE browser_digest=browser AND expires_at>checked)>=5 THEN RETURN 'throttled'; END IF;
    IF (SELECT count(*) FROM bloc.realm_broker_attempt WHERE realm_id=r)>=1000 OR (SELECT count(*) FROM bloc.realm_broker_attempt)>=10000 THEN RETURN 'capacity'; END IF;
    INSERT INTO bloc.realm_broker_attempt(realm_id,provider_id,provider_version,purpose,state_digest,browser_digest,nonce_digest,verifier_envelope,
        interaction_id,initiating_session_id,require_iss,require_fresh,created_at,expires_at)
    VALUES(r,p,v,CASE WHEN s.id IS NULL THEN 'sign_in' ELSE 'link' END,requested_state,browser,nonce,envelope,interaction,s.id,response_issuer,coalesce(i.broker_fresh_primary,false),checked,deadline);
    RETURN CASE WHEN i.broker_fresh_primary THEN 'ok_fresh' ELSE 'ok' END;
END $$;

-- A NULL issuer requirement reserves capacity before discovery. Only a live,
-- browser-bound reservation can become a callback after discovery completes.
CREATE FUNCTION bloc.broker_discovered(r uuid,p uuid,requested_state bytea,browser bytea,response_issuer boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    PERFORM bloc.realm_lock();
    a:=bloc.broker_live(r,(SELECT id FROM bloc.realm_broker_attempt WHERE realm_id=r AND provider_id=p AND state_digest=requested_state),browser);
    IF a.id IS NULL OR a.stage<>'awaiting_provider' OR a.require_iss IS NOT NULL THEN RETURN false; END IF;
    IF response_issuer IS NULL THEN
        DELETE FROM bloc.realm_broker_attempt WHERE id=a.id;
        RETURN false;
    END IF;
    UPDATE bloc.realm_broker_attempt SET require_iss=response_issuer WHERE id=a.id;
    RETURN true;
END $$;

CREATE FUNCTION bloc.broker_claim(r uuid,p uuid,requested_state bytea,browser bytea)
RETURNS TABLE(attempt_id text, provider_version bigint, nonce_digest bytea,envelope bytea,require_iss boolean, require_fresh boolean,started bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    PERFORM bloc.realm_lock();
    a:=bloc.broker_live(r,(SELECT id FROM bloc.realm_broker_attempt WHERE realm_id=r AND provider_id=p AND state_digest=requested_state),browser);
    IF a.id IS NULL OR a.stage<>'awaiting_provider' OR a.require_iss IS NULL THEN RETURN; END IF;
    UPDATE bloc.realm_broker_attempt SET stage='exchanging',verifier_envelope=NULL WHERE id=a.id;
    RETURN QUERY SELECT a.id::text,a.provider_version,a.nonce_digest,a.verifier_envelope,a.require_iss,a.require_fresh,floor(extract(epoch FROM a.created_at))::bigint;
END $$;

CREATE FUNCTION bloc.broker_verified(r uuid,attempt uuid,browser bytea,sub text,email text,upstream_time bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.id IS NULL OR a.stage<>'exchanging' OR sub IS NULL OR octet_length(sub) NOT BETWEEN 1 AND 255 THEN RETURN false; END IF;
    UPDATE bloc.realm_broker_attempt SET stage='awaiting_decision', subject=sub,verified_email=email,
      upstream_auth_time=to_timestamp(upstream_time) WHERE id=a.id;
    RETURN true;
END $$;

CREATE FUNCTION bloc.broker_decision(r uuid,attempt uuid,browser bytea) RETURNS TABLE(provider_name text,purpose text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' THEN RETURN; END IF;
    RETURN QUERY SELECT p.display_name,a.purpose FROM bloc.realm_identity_provider p WHERE p.realm_id=r AND p.id=a.provider_id;
END $$;
CREATE FUNCTION bloc.broker_cancel(r uuid,attempt uuid,browser bytea,csrf bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE a bloc.realm_broker_attempt;
BEGIN
    a:=bloc.broker_live(r,attempt,browser);
    IF a.id IS NULL OR a.stage<>'awaiting_decision' OR NOT EXISTS(SELECT FROM bloc.realm_form_state f WHERE f.browser_digest=browser AND f.csrf_token=csrf) THEN RETURN false; END IF;
    DELETE FROM bloc.realm_broker_attempt WHERE id=a.id;
    RETURN true;
END $$;

CREATE FUNCTION bloc.broker_interaction(r uuid,browser bytea,fresh boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE result text;
BEGIN
    PERFORM bloc.realm_lock();
    UPDATE bloc.oidc_interaction SET broker_fresh_primary=(broker_fresh_primary OR fresh)
        WHERE realm_id=r AND browser_digest=browser AND status='pending' AND expires_at>clock_timestamp() RETURNING id::text INTO result;
    RETURN result;
END $$;

REVOKE ALL ON FUNCTION bloc.broker_live(uuid,uuid,bytea),bloc.broker_start(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean),
    bloc.broker_discovered(uuid,uuid,bytea,bytea,boolean),bloc.broker_claim(uuid,uuid,bytea,bytea),bloc.broker_verified(uuid,uuid,bytea,text,text,bigint),bloc.broker_decision(uuid,uuid,bytea),bloc.broker_cancel(uuid,uuid,bytea,bytea),bloc.broker_interaction(uuid,bytea,boolean)
FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.broker_start(uuid,uuid,bigint,bytea,bytea,bytea,bytea,bytea,uuid,bytea,bytea,boolean),
    bloc.broker_discovered(uuid,uuid,bytea,bytea,boolean),bloc.broker_claim(uuid,uuid,bytea,bytea),bloc.broker_verified(uuid,uuid,bytea,text,text,bigint),bloc.broker_decision(uuid,uuid,bytea),bloc.broker_cancel(uuid,uuid,bytea,bytea),bloc.broker_interaction(uuid,bytea,boolean)
TO bloc_runtime;

DO $$ DECLARE expression text; BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint WHERE conrelid='bloc.realm_admission_bucket'::regclass AND conname='realm_admission_bucket_scope_check';
 ALTER TABLE bloc.realm_admission_bucket DROP CONSTRAINT realm_admission_bucket_scope_check;
 EXECUTE 'ALTER TABLE bloc.realm_admission_bucket ADD CONSTRAINT realm_admission_bucket_scope_check CHECK ('||expression||' OR scope IN (''oidc_authorize'',''oidc_token'',''oidc_userinfo''))';
END $$;
CREATE FUNCTION bloc.oidc_reserve(requested_scope text, subject bytea, budget integer)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bloc,pg_temp AS $$
DECLARE checked timestamptz; events timestamptz[]; n integer;
BEGIN
 IF requested_scope IS NULL OR requested_scope NOT IN ('oidc_authorize','oidc_token','oidc_userinfo')
    OR octet_length(subject) IS DISTINCT FROM 32 OR budget IS NULL OR budget NOT BETWEEN 1 AND 30 THEN RAISE EXCEPTION 'invalid reservation'; END IF;
 checked:=bloc.realm_lock();
 DELETE FROM bloc.realm_admission_bucket WHERE (scope,subject_digest) IN
  (SELECT scope,subject_digest FROM bloc.realm_admission_bucket WHERE expires_at<=checked LIMIT 1000);
 SELECT coalesce(array_agg(e ORDER BY e),ARRAY[]::timestamptz[]) INTO events
 FROM bloc.realm_admission_bucket b CROSS JOIN LATERAL unnest(b.admitted_at) e
 WHERE b.scope=requested_scope AND b.subject_digest=subject AND e>checked-interval '60 seconds';
 n:=cardinality(events);
 IF n>=budget THEN RETURN greatest(ceil(extract(epoch FROM events[n-budget+1]+interval '60 seconds'-checked))::integer,1); END IF;
 IF NOT EXISTS(SELECT FROM bloc.realm_admission_bucket WHERE scope=requested_scope AND subject_digest=subject)
    AND (SELECT count(*) FROM bloc.realm_admission_bucket)>=10000 THEN RETURN -1; END IF;
 INSERT INTO bloc.realm_admission_bucket VALUES(requested_scope,subject,events||checked,checked+interval '2 minutes')
 ON CONFLICT(scope,subject_digest) DO UPDATE SET admitted_at=EXCLUDED.admitted_at,expires_at=EXCLUDED.expires_at;
 RETURN 0;
END $$;
REVOKE ALL ON FUNCTION bloc.oidc_reserve(text,bytea,integer) FROM PUBLIC,bloc_runtime,bloc_operator,bloc_maintenance;
GRANT EXECUTE ON FUNCTION bloc.oidc_reserve(text,bytea,integer) TO bloc_runtime;

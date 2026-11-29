check!(directory_c34, f, b, {
    let lower = database_time(&f).await;
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    edit(
        &mut b,
        &realm_path(),
        &[("name", "Renamed"), ("version", "1")],
    )
    .await;
    edit(
        &mut b,
        &user_path(),
        &[("email", "Bob@example.com"), ("version", "1")],
    )
    .await;
    for (v, s) in [("2", "suspended"), ("3", "active")] {
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("status", s), ("version", v)],
        )
        .await;
        edit(
            &mut b,
            &format!("{}/status", user_path()),
            &[("status", s), ("version", v)],
        )
        .await;
    }
    let rows:Vec<(String,String,Option<String>,bool)>=sqlx::query_as("SELECT action,realm_id::text,realm_user_id::text,administrator_id IS NOT NULL AND request_id IS NOT NULL AND occurred_at<=clock_timestamp() FROM bloc.security_audit_event WHERE action LIKE 'realm%' ORDER BY occurred_at").fetch_all(&f.admin).await.unwrap();
    assert_eq!(rows.len(), 8);
    let mut actual = rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>();
    actual.sort();
    assert_eq!(
        actual,
        vec![
            "realm_create",
            "realm_reactivate",
            "realm_suspend",
            "realm_update",
            "realm_user_create",
            "realm_user_reactivate",
            "realm_user_suspend",
            "realm_user_update"
        ]
    );
    let valid:bool=sqlx::query_scalar("SELECT bool_and(administrator_id=(SELECT id FROM bloc.installation_administrator) AND (extract(epoch FROM occurred_at)*1000000)::bigint BETWEEN $1 AND (extract(epoch FROM clock_timestamp())*1000000)::bigint AND request_id::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') FROM bloc.security_audit_event WHERE action LIKE 'realm%'").bind(lower).fetch_one(&f.admin).await.unwrap();
    assert!(valid);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(DISTINCT request_id) FROM bloc.security_audit_event WHERE action LIKE 'realm%'").fetch_one(&f.admin).await.unwrap(),8);
    for (action, t, u, valid) in rows {
        assert_eq!(t, REALM);
        assert!(valid);
        assert_eq!(
            u,
            if action.starts_with("realm_user_") {
                Some(USER.into())
            } else {
                None
            }
        );
    }
    assert_eq!(
        edit(
            &mut b,
            &realm_path(),
            &[("name", "Renamed"), ("version", "4")]
        )
        .await
        .0,
        303
    );
    assert_eq!(events(&f).await, 8);
    let csrf = b.token("/admin/realms/new").await;
    assert_eq!(
        b.request(
            "POST",
            "/admin/realms",
            &[("csrf", &csrf), ("creation_id", REALM), ("name", "Replace")]
        )
        .await
        .0,
        409
    );
    assert_eq!(
        user(&mut b, REALM, USER, "Replace@example.com", "").await.0,
        409
    );
    assert_eq!(
        edit(&mut b, &realm_path(), &[("name", ""), ("version", "4")])
            .await
            .0,
        422
    );
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("status", "suspended"), ("version", "1")]
        )
        .await
        .0,
        409
    );
    assert_eq!(
        edit(&mut b, &user_path(), &[("email", "bad"), ("version", "4")])
            .await
            .0,
        422
    );
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", user_path()),
            &[("status", "active"), ("version", "4")]
        )
        .await
        .0,
        303
    );
    assert_eq!(
        edit(
            &mut b,
            &user_path(),
            &[("email", "Bob@example.com"), ("version", "4")]
        )
        .await
        .0,
        303
    );
    assert_eq!(events(&f).await, 8);
});
check!(directory_c35, f, b, {
    create_realm(&mut b, REALM, "Secret name").await;
    user(&mut b, REALM, USER, "Secret@example.com", "Secret display").await;
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(e)::text FROM bloc.security_audit_event e")
            .fetch_all(&f.admin)
            .await
            .unwrap();
    for row in rows {
        for value in [
            "Secret",
            "email",
            "display_name",
            "session_digest",
            "source_ip",
            "password",
            "token",
        ] {
            assert!(!row.contains(value));
        }
    }
    let _ = b.request("POST", &realm_path(), &[]).await;
    assert_eq!(
        b.request("POST", &user_path(), &[("csrf", "invalid")])
            .await
            .0,
        403
    );
    let actions:Vec<String>=sqlx::query_scalar("SELECT DISTINCT action FROM bloc.administrator_denial_aggregate WHERE action LIKE 'realm%' ORDER BY action").fetch_all(&f.admin).await.unwrap();
    assert_eq!(actions, vec!["realm_management", "realm_user_management"]);
});
check!(directory_c36, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    sqlx::query("UPDATE bloc.security_audit_event SET occurred_at=clock_timestamp()-interval '91 days' WHERE action LIKE 'realm%'").execute(&f.admin).await.unwrap();
    let maintenance = bloc::storage::Storage::connect(&f.url("maintenance_user"), &f.ca)
        .await
        .unwrap();
    assert_eq!(maintenance.maintain_access().await.unwrap(), 2);
    sqlx::query("INSERT INTO bloc.security_audit_event(installation_id,administrator_id,action,outcome,realm_id,realm_user_id,occurred_at) SELECT 1,(SELECT id FROM bloc.installation_administrator),CASE WHEN n%2=0 THEN 'realm_user_update' ELSE 'realm_update' END,'success',$1::text::uuid,CASE WHEN n%2=0 THEN $2::text::uuid ELSE NULL END,clock_timestamp()-interval '91 days' FROM generate_series(1,1001)n").bind(REALM).bind(USER).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.administrator_denial_aggregate(minute,action,reason,count) SELECT clock_timestamp()-interval '8 days'-n*interval '1 minute','realm_management','malformed',1 FROM generate_series(1,1001)n").execute(&f.admin).await.unwrap();
    assert_eq!(maintenance.maintain_access().await.unwrap(), 2000);
    let successes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bloc.security_audit_event WHERE action LIKE 'realm%'",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(successes, 1);
    let denials:i64=sqlx::query_scalar("SELECT count(*) FROM bloc.administrator_denial_aggregate WHERE minute<clock_timestamp()-interval '7 days'").fetch_one(&f.admin).await.unwrap();
    assert_eq!(denials, 1);
    assert_eq!(maintenance.maintain_access().await.unwrap(), 2);
    let nulls:bool=sqlx::query_scalar("SELECT bool_and(realm_id IS NULL AND realm_user_id IS NULL) FROM bloc.security_audit_event").fetch_one(&f.admin).await.unwrap();
    assert!(nulls);
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 200);
    let csrf = b.token("/admin?installation=1").await;
    assert_eq!(
        b.request("POST", "/admin/logout", &[("csrf", &csrf)])
            .await
            .0,
        303
    );
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 303);
    b.login().await;
    let csrf = b.token("/admin/password").await;
    let (status, _, headers) = b
        .request(
            "POST",
            "/admin/password",
            &[
                ("csrf", &csrf),
                ("current_password", "a synthetic password"),
                ("password", "a replacement synthetic password"),
                ("password_confirmation", "a replacement synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303);
    assert_eq!(headers["location"], "/admin/login");
    let csrf = b.token("/admin/login").await;
    assert_eq!(
        b.request(
            "POST",
            "/admin/login",
            &[
                ("csrf", &csrf),
                ("email", "Owner@example.test"),
                ("password", "a replacement synthetic password")
            ]
        )
        .await
        .0,
        303
    );
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 200);
    let csrf = b.token("/admin?installation=1").await;
    assert_eq!(
        b.request("POST", "/admin/logout", &[("csrf", &csrf)])
            .await
            .0,
        303
    );
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 303);
});
check!(directory_c37, f, _b, {
    for role in [
        "runtime_user",
        "operator_user",
        "maintenance_user",
        "public_user",
    ] {
        let pool = f.pool(role).await;
        for table in ["realm", "realm_user"] {
            let query = format!("SELECT * FROM bloc.{table}");
            assert!(
                sqlx::query(sqlx::AssertSqlSafe(query))
                    .fetch_all(&pool)
                    .await
                    .is_err()
            );
        }
        if role != "runtime_user" {
            assert!(
                sqlx::query("SELECT * FROM bloc.directory_realms($1,NULL,NULL,NULL)")
                    .bind(&[0u8; 32][..])
                    .fetch_all(&pool)
                    .await
                    .is_err()
            );
        }
    }
    let pool = f.pool("runtime_user").await;
    let session = sec::digest(&_b.cookies["__Host-bloc-admin"]);
    let outcome: String = sqlx::query_scalar(
        "SELECT bloc.directory_mutate($1,'realm_create',$2::text::uuid,NULL,0,'Acme',NULL,NULL)",
    )
    .bind(session.as_slice())
    .bind(REALM)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(outcome, "ok");
    for expected in [None, Some(0), Some(-1)] {
        let outcome:String=sqlx::query_scalar("SELECT bloc.directory_mutate($1,'realm_update',$2::text::uuid,NULL,$3,'Wrong',NULL,NULL)").bind(session.as_slice()).bind(REALM).bind(expected).fetch_one(&pool).await.unwrap();
        assert_eq!(outcome, "stale");
    }
    for query in [
        "SELECT * FROM bloc.directory_realms($1,NULL,NULL,NULL)",
        "SELECT * FROM bloc.directory_users($1,NULL,NULL,NULL,NULL)",
    ] {
        let e = sqlx::query(query)
            .bind(&[0u8; 32][..])
            .fetch_all(&pool)
            .await
            .unwrap_err();
        assert_eq!(
            e.as_database_error().unwrap().code().as_deref(),
            Some("28000")
        );
    }
    for role in [
        "runtime_user",
        "operator_user",
        "maintenance_user",
        "public_user",
    ] {
        let pool = f.pool(role).await;
        for query in [
            "INSERT INTO bloc.realm(id,name,created_at,updated_at) VALUES(gen_random_uuid(),'Wrong',clock_timestamp(),clock_timestamp())",
            "UPDATE bloc.realm SET name='Wrong'",
            "DELETE FROM bloc.realm",
            "INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES(gen_random_uuid(),gen_random_uuid(),'Wrong@example.com',clock_timestamp(),clock_timestamp())",
            "UPDATE bloc.realm_user SET realm_id=gen_random_uuid()",
            "DELETE FROM bloc.realm_user",
        ] {
            let e = sqlx::query(query).execute(&pool).await.unwrap_err();
            assert_eq!(
                e.as_database_error().unwrap().code().as_deref(),
                Some("42501")
            );
        }
        for signature in [
            "bloc.directory_realms(bytea,uuid,bigint,uuid)",
            "bloc.directory_users(bytea,uuid,uuid,bigint,uuid)",
            "bloc.directory_mutate(bytea,text,uuid,uuid,bigint,text,text,text)",
            "bloc.directory_authority(bytea)",
        ] {
            let allowed: bool =
                sqlx::query_scalar("SELECT has_function_privilege($1::name,$2,'EXECUTE')")
                    .bind(role)
                    .bind(signature)
                    .fetch_one(&f.admin)
                    .await
                    .unwrap();
            assert_eq!(
                allowed,
                role == "runtime_user" && !signature.starts_with("bloc.directory_authority")
            );
        }
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM public._sqlx_migrations")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    let expected = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
        .count() as i64;
    assert_eq!(n, expected);
    sqlx::query("DELETE FROM public._sqlx_migrations WHERE version=4")
        .execute(&f.admin)
        .await
        .unwrap();
    assert!(f.runtime.compatible().await.is_err());
    let app = Browser::new(&f).await;
    assert_eq!(
        app.app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        503
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public._sqlx_migrations")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, expected - 1);
    // Rebuild a coherent legacy database through its original checksum migrations, then upgrade.
    sqlx::raw_sql("DROP SCHEMA bloc CASCADE; DROP TABLE public._sqlx_migrations")
        .execute(&f.admin)
        .await
        .unwrap();
    let old = sqlx_core::migrate::Migrator {
        migrations: vec![
            sqlx_core::migrate::Migration::new(
                1,
                "setup".into(),
                sqlx_core::migrate::MigrationType::Simple,
                sqlx::SqlStr::from_static(include_str!("../../migrations/0001_setup.sql")),
                false,
            ),
            sqlx_core::migrate::Migration::new(
                2,
                "access".into(),
                sqlx_core::migrate::MigrationType::Simple,
                sqlx::SqlStr::from_static(include_str!("../../migrations/0002_access.sql")),
                false,
            ),
        ]
        .into(),
        ..sqlx_core::migrate::Migrator::DEFAULT
    };
    let migrator = f.pool("migrator_user").await;
    old.run(&migrator).await.unwrap();
    assert!(f.runtime.compatible().await.is_err());
    let operator = f.pool("operator_user").await;
    sqlx::query("SELECT bloc.issue_setup_code($1)")
        .bind(&[1u8; 32][..])
        .execute(&operator)
        .await
        .unwrap();
    sqlx::query("SELECT bloc.claim_owner($1,$2,$3)")
        .bind(&[1u8; 32][..])
        .bind(common::EMAIL)
        .bind(common::HASH)
        .execute(&pool)
        .await
        .unwrap();
    f.migrator.migrate().await.unwrap();
    f.runtime.compatible().await.unwrap();
    let nulls:bool=sqlx::query_scalar("SELECT bool_and(realm_id IS NULL AND realm_user_id IS NULL) FROM bloc.security_audit_event").fetch_one(&f.admin).await.unwrap();
    assert!(nulls);
    assert_eq!(f.count("installation_administrator").await, 1);
});
#[tokio::test]
#[ignore = "TLS fixture"]
async fn directory_realm_upgrade() {
    let f = Fixture::new("realm_upgrade").await;
    sqlx::raw_sql("DROP SCHEMA bloc CASCADE; DROP TABLE public._sqlx_migrations")
        .execute(&f.admin)
        .await
        .unwrap();
    let old = sqlx_core::migrate::Migrator {
        migrations: [
            (1, "setup", include_str!("../../migrations/0001_setup.sql")),
            (
                2,
                "access",
                include_str!("../../migrations/0002_access.sql"),
            ),
            (
                3,
                "directory",
                include_str!("../../migrations/0003_directory.sql"),
            ),
        ]
        .into_iter()
        .map(|(version, description, sql)| {
            sqlx_core::migrate::Migration::new(
                version,
                description.into(),
                sqlx_core::migrate::MigrationType::Simple,
                sqlx::SqlStr::from_static(sql),
                false,
            )
        })
        .collect::<Vec<_>>()
        .into(),
        ..sqlx_core::migrate::Migrator::DEFAULT
    };
    old.run(&f.pool("migrator_user").await).await.unwrap();
    sqlx::raw_sql("INSERT INTO bloc.tenant(id,name,status,version,created_at,updated_at) VALUES('00000000-0000-4000-8000-000000000001','Acme','suspended',7,'2026-10-20Z','2026-10-21Z');
        INSERT INTO bloc.tenant_user(id,tenant_id,email,display_name,version,created_at,updated_at) VALUES('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000001','user@example.test','Synthetic user',3,'2026-10-20Z','2026-10-21Z');
        INSERT INTO bloc.security_audit_event(installation_id,action,outcome,tenant_id,tenant_user_id) VALUES(1,'tenant_user_create','success','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002');")
        .execute(&f.admin).await.unwrap();
    let before: String = sqlx::query_scalar("SELECT row_to_json(t)::text FROM bloc.tenant t")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    let user_before: String =
        sqlx::query_scalar("SELECT row_to_json(u)::text FROM bloc.tenant_user u")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert!(f.runtime.compatible().await.is_err());
    f.migrator.migrate().await.unwrap();
    f.runtime.compatible().await.unwrap();
    let after: String = sqlx::query_scalar("SELECT row_to_json(t)::text FROM bloc.realm t")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    let user_after: String =
        sqlx::query_scalar("SELECT row_to_json(u)::text FROM bloc.realm_user u")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(before, after);
    assert_eq!(user_before.replace("tenant_id", "realm_id"), user_after);
    let targets: (String,String,String) = sqlx::query_as("SELECT action,realm_id::text,realm_user_id::text FROM bloc.security_audit_event WHERE action='tenant_user_create'").fetch_one(&f.admin).await.unwrap();
    assert_eq!(
        targets,
        (
            "tenant_user_create".into(),
            "00000000-0000-4000-8000-000000000001".into(),
            "00000000-0000-4000-8000-000000000002".into()
        )
    );
}

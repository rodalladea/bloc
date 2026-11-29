#[tokio::test]
#[ignore = "TLS fixture"]
async fn security_audit_atomicity() {
    let (f, s) = seeded("accessauditall").await;
    f.operator.issue_recovery_code(&[8; 32]).await.unwrap();
    let snapshot: String = authority_snapshot(&f).await;
    f.fail_audit(true).await;
    assert!(
        f.runtime
            .replace_password(&[8; 32], 0, "recovery must roll back", true)
            .await
            .is_err()
    );
    assert_eq!(authority_snapshot(&f).await, snapshot);
    assert!(
        f.runtime
            .replace_password(&s, 1, "must roll back", false)
            .await
            .is_err()
    );
    assert_eq!(authority_snapshot(&f).await, snapshot);
    assert!(
        f.runtime
            .authenticate(&[20; 32], 1, &[21; 32], &[22; 32], None)
            .await
            .is_err()
    );
    assert!(f.runtime.sign_out(&s).await.is_err());
    assert!(f.operator.invalidate_access().await.is_err());
    assert!(f.operator.issue_recovery_code(&[8; 32]).await.is_err());
    assert_eq!(authority_snapshot(&f).await, snapshot);
    assert!(f.runtime.authorize(&s).await.unwrap().is_some());
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 1);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.administrator_session")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let fresh = Fixture::new("accessauditfreshall").await;
    fresh.operator.issue_setup_code(&[1; 32]).await.unwrap();
    let original = authority_snapshot(&fresh).await;
    fresh.fail_audit(true).await;
    assert!(fresh.operator.issue_setup_code(&[2; 32]).await.is_err());
    assert_eq!(authority_snapshot(&fresh).await, original);
    assert!(
        fresh
            .runtime
            .claim_owner(&[1; 32], common::EMAIL, common::HASH)
            .await
            .is_err()
    );
    assert_eq!(authority_snapshot(&fresh).await, original);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn capability_roles_extended() {
    let (f, s) = seeded("accessextroles").await;
    assert!(f.runtime.issue_recovery_code(&[7; 32]).await.is_err());
    assert!(f.runtime.invalidate_access().await.is_err());
    assert!(f.runtime.maintain_access().await.is_err());
    assert!(
        f.operator
            .authenticate(&[8; 32], 1, &[9; 32], &[10; 32], None)
            .await
            .is_err()
    );
    assert!(
        f.operator
            .replace_password(&s, 1, "unauthorized", false)
            .await
            .is_err()
    );
    let maintenance = bloc::storage::Storage::connect(&f.url("maintenance_user"), &f.ca)
        .await
        .unwrap();
    assert!(maintenance.maintain_access().await.is_ok());
    assert!(maintenance.issue_setup_code(&[9; 32]).await.is_err());
    let violations:i64=sqlx::query_scalar("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='bloc' AND (NOT p.prosecdef OR NOT ('search_path=pg_catalog, bloc, pg_temp'=ANY(p.proconfig)) OR has_function_privilege('public_user',p.oid,'EXECUTE'))").fetch_one(&f.admin).await.unwrap();
    assert_eq!(violations, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn maintenance_retention() {
    let (f, _) = seeded("accessretention").await;
    sqlx::query("INSERT INTO bloc.security_audit_event(installation_id,action,outcome,occurred_at) SELECT 1,'sign_in','success',clock_timestamp()-interval '91 days' FROM generate_series(1,1001)").execute(&f.admin).await.unwrap();
    f.runtime.deny("sign_in", "credentials").await.unwrap();
    sqlx::query(
        "UPDATE bloc.administrator_denial_aggregate SET minute=clock_timestamp()-interval '8 days'",
    )
    .execute(&f.admin)
    .await
    .unwrap();
    let maintenance = bloc::storage::Storage::connect(&f.url("maintenance_user"), &f.ca)
        .await
        .unwrap();
    assert_eq!(maintenance.maintain_access().await.unwrap(), 1001);
    let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM bloc.security_audit_event WHERE occurred_at<clock_timestamp()-interval '90 days'").fetch_one(&f.admin).await.unwrap();
    assert_eq!(remaining, 1);
    assert_eq!(maintenance.maintain_access().await.unwrap(), 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn audit_data_bounds() {
    let (f, _) = seeded("accessauditdata").await;
    f.runtime.deny("sign_in", "credentials").await.unwrap();
    sqlx::query("UPDATE bloc.administrator_denial_aggregate SET count=9223372036854775807")
        .execute(&f.admin)
        .await
        .unwrap();
    f.runtime.deny("sign_in", "credentials").await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count FROM bloc.administrator_denial_aggregate")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, i64::MAX);
    assert!(
        f.runtime
            .deny("submitted@example.test", "credentials")
            .await
            .is_err()
    );
    let columns:Vec<String>=sqlx::query_scalar("SELECT column_name::text FROM information_schema.columns WHERE table_schema='bloc' AND table_name='administrator_denial_aggregate' ORDER BY ordinal_position").fetch_all(&f.admin).await.unwrap();
    assert_eq!(columns, ["minute", "action", "reason", "count"]);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn authorization_matrix() {
    let f = Fixture::new("accessauthmatrix").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    for (method, path) in [
        ("GET", "/admin"),
        ("GET", "/admin/password"),
        ("POST", "/admin/password"),
        ("POST", "/admin/logout"),
    ] {
        let (s, html, headers) = b.request(method, path, &[]).await;
        assert_eq!(s, 303);
        assert!(!html.contains("Installation administrator"));
        assert!(
            headers["location"]
                .to_str()
                .unwrap()
                .starts_with("/admin/login")
        );
    }
    for (name, mutation) in [
        (
            "expired",
            "UPDATE bloc.administrator_session SET last_activity_at=clock_timestamp()-interval '30 minutes'",
        ),
        (
            "revoked",
            "UPDATE bloc.administrator_session SET revoked_at=clock_timestamp()",
        ),
        (
            "obsolete",
            "UPDATE bloc.installation_administrator SET credential_version=2",
        ),
        (
            "missing",
            "DELETE FROM bloc.administrator_form_state; DELETE FROM bloc.administrator_session",
        ),
    ] {
        let (fixture, _) = seeded(&format!("accessmatrix{name}")).await;
        sqlx::raw_sql(mutation)
            .execute(&fixture.admin)
            .await
            .unwrap();
        let mut browser = Browser::with_storage(fixture.runtime.clone()).await;
        browser
            .cookies
            .insert("__Host-bloc-admin".into(), sec::encode(&[3; 32]));
        browser
            .cookies
            .insert("__Host-bloc-csrf".into(), sec::encode(&[4; 32]));
        let authority = authority_snapshot(&fixture).await;
        for (method, path) in [
            ("GET", "/admin"),
            ("GET", "/admin/password"),
            ("POST", "/admin/password"),
            ("POST", "/admin/logout"),
        ] {
            for enhanced in [false, true] {
                let headers = if enhanced {
                    vec![("hx-request", Some("true"))]
                } else {
                    vec![]
                };
                let (status, html, h) = custom(
                    &browser,
                    method,
                    path,
                    "csrf=bad&current_password=sentinel&password=sentinel",
                    &headers,
                    "127.0.0.1:1",
                )
                .await;
                assert_eq!(
                    status,
                    if enhanced { 401 } else { 303 },
                    "{name} {method} {path} enhanced={enhanced}: {html}"
                );
                assert!(
                    h[if enhanced { "hx-redirect" } else { "location" }]
                        .to_str()
                        .unwrap()
                        .starts_with("/admin/login")
                );
                for secret in [
                    "Installation administrator",
                    common::EMAIL,
                    "name=\"current_password\"",
                ] {
                    assert!(!html.contains(secret));
                }
            }
        }
        assert_eq!(authority_snapshot(&fixture).await, authority);
    }
}

async fn authority_snapshot(f: &Fixture) -> String {
    sqlx::query_scalar("SELECT jsonb_build_object('owner',(SELECT jsonb_agg(to_jsonb(a)) FROM bloc.installation_administrator a),'installation',(SELECT jsonb_agg(to_jsonb(i)) FROM bloc.installation i),'codes',(SELECT jsonb_agg(to_jsonb(c)) FROM bloc.operator_code c),'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_digest) FROM bloc.administrator_session s),'forms',(SELECT jsonb_agg(to_jsonb(b) ORDER BY browser_digest) FROM bloc.administrator_form_state b),'audit',(SELECT count(*) FROM bloc.security_audit_event))::text").fetch_one(&f.admin).await.unwrap()
}

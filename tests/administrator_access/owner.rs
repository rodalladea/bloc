#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_page() {
    let f = Fixture::new("accesspage").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let (s, html, _) = b.request("GET", "/admin/setup", &[]).await;
    assert_eq!(s, 200);
    assert!(html.contains("bloc admin setup-code"));
    assert!(!html.contains("value=\"AAAAAAAA"));
    assert_eq!(f.count("installation_administrator").await, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_success() {
    let f = Fixture::new("accesssetup").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    assert_eq!(f.count("installation_administrator").await, 1);
    assert!(!b.cookies.contains_key("__Host-bloc-admin"));
    let (email,consumed):(String,bool)=sqlx::query_as("SELECT email,consumed_at IS NOT NULL FROM bloc.installation_administrator,bloc.operator_code").fetch_one(&f.admin).await.unwrap();
    assert_eq!(email, "Owner@example.test");
    assert!(consumed);
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bloc.security_audit_event WHERE action='setup' AND outcome='success'",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(audit, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_code_refusal() {
    let f = Fixture::new("accesscode").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let csrf = b.token("/admin/setup").await;
    let (s, html, _) = b
        .request(
            "POST",
            "/admin/setup",
            &[
                ("csrf", &csrf),
                ("code", &sec::encode(&[9; 32])),
                ("email", "Owner@example.test"),
                ("password", "a synthetic password"),
                ("password_confirmation", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(s, 400);
    assert!(html.contains("This code cannot be used."));
    assert_eq!(f.count("installation_administrator").await, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_closed() {
    let f = Fixture::new("accessclosed").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    for method in ["GET", "POST"] {
        let (s, html, _) = b.request(method, "/admin/setup", &[]).await;
        assert_eq!(s, 409);
        assert!(html.contains("Setup is complete"));
    }
    assert_eq!(f.count("installation_administrator").await, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn password_change_success() {
    let f = Fixture::new("accesspassword").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let old = b.cookies.clone();
    let mut second = Browser::with_storage(f.runtime.clone()).await;
    second.login().await;
    f.operator.issue_recovery_code(&[81; 32]).await.unwrap();
    let csrf = b.token("/admin/password").await;
    let (s, html, headers) = b
        .request(
            "POST",
            "/admin/password",
            &[
                ("csrf", &csrf),
                ("current_password", "a synthetic password"),
                ("password", "the replacement password"),
                ("password_confirmation", "the replacement password"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{html}");
    assert_eq!(headers["location"], "/admin/login");
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM bloc.administrator_session WHERE revoked_at IS NULL"
        )
        .fetch_one(&f.admin)
        .await
        .unwrap(),
        0
    );
    assert!(!f.runtime.code_usable("recovery", &[81; 32]).await.unwrap());
    assert_eq!(
        second.request("GET", "/admin?installation=1", &[]).await.0,
        303
    );
    let owner = f.runtime.owner().await.unwrap().unwrap();
    assert_eq!(owner.version, 2);
    assert!(
        PasswordWorker::new()
            .verify("the replacement password".into(), owner.phc)
            .await
            .unwrap()
    );
    b.cookies = old;
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 303);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn password_change_refusal() {
    let f = Fixture::new("accesspwrefuse").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let before = f.runtime.owner().await.unwrap().unwrap();
    let csrf = b.token("/admin/password").await;
    let (s, html, _) = b
        .request(
            "POST",
            "/admin/password",
            &[
                ("csrf", &csrf),
                ("current_password", "wrong"),
                ("password", "the replacement password"),
                ("password_confirmation", "the replacement password"),
            ],
        )
        .await;
    assert_eq!(s, 400);
    assert!(html.contains("Password change was refused."));
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 1);
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().phc, before.phc);
    b.login().await;
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn recovery_success() {
    let f = Fixture::new("accessrecovery").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let old = b.cookies.clone();
    let before: (String, String, String, String) = sqlx::query_as(
        "SELECT id::text,password_hash,email,created_at::text FROM bloc.installation_administrator",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    let mut second = Browser::with_storage(f.runtime.clone()).await;
    second.login().await;
    let code = sec::encode(&[2; 32]);
    f.operator
        .issue_recovery_code(&sec::digest(&code))
        .await
        .unwrap();
    let mut recover = Browser::with_storage(f.runtime.clone()).await;
    let csrf = recover.token("/admin/recovery").await;
    let (s, html, headers) = recover
        .request(
            "POST",
            "/admin/recovery",
            &[
                ("csrf", &csrf),
                ("code", &code),
                ("password", "the replacement password"),
                ("password_confirmation", "the replacement password"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{html}");
    assert_eq!(headers["location"], "/admin/login");
    let after: (String, String, String, String) = sqlx::query_as(
        "SELECT id::text,password_hash,email,created_at::text FROM bloc.installation_administrator",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(before.0, after.0);
    assert_eq!(before.2, after.2);
    assert_eq!(before.3, after.3);
    assert_ne!(before.1, after.1);
    assert!(
        PasswordWorker::new()
            .verify("the replacement password".into(), after.1)
            .await
            .unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM bloc.administrator_session WHERE revoked_at IS NULL"
        )
        .fetch_one(&f.admin)
        .await
        .unwrap(),
        0
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM bloc.security_audit_event WHERE action='recovery' AND outcome='success'").fetch_one(&f.admin).await.unwrap(),1);
    assert_eq!(
        second.request("GET", "/admin?installation=1", &[]).await.0,
        303
    );
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 2);
    b.cookies = old;
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 303);
    assert!(
        !f.runtime
            .code_usable("recovery", &sec::digest(&code))
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn restore_invalidation() {
    let f = Fixture::new("accessrestore").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let before = f.runtime.owner().await.unwrap().unwrap();
    f.operator.invalidate_access().await.unwrap();
    let after = f.runtime.owner().await.unwrap().unwrap();
    assert_eq!(after.phc, before.phc);
    assert_eq!(after.version, before.version + 1);
    assert!(after.recovery_required);
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 303);
    let csrf = b.token("/admin/login").await;
    assert_eq!(
        b.request(
            "POST",
            "/admin/login",
            &[
                ("csrf", &csrf),
                ("email", "Owner@example.test"),
                ("password", "a synthetic password")
            ]
        )
        .await
        .0,
        401
    );
    f.operator.issue_recovery_code(&[91; 32]).await.unwrap();
    assert!(
        f.runtime
            .replace_password(&[91; 32], 0, common::HASH, true)
            .await
            .unwrap()
    );
    assert!(!f.runtime.owner().await.unwrap().unwrap().recovery_required);
    let fresh = Fixture::new("accessrestoreempty").await;
    fresh.operator.issue_setup_code(&[1; 32]).await.unwrap();
    fresh.operator.invalidate_access().await.unwrap();
    assert!(!fresh.runtime.code_usable("setup", &[1; 32]).await.unwrap());
    fresh.operator.issue_setup_code(&[2; 32]).await.unwrap();
    assert!(fresh.runtime.code_usable("setup", &[2; 32]).await.unwrap());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn login_recovery_race() {
    let (f, _) = seeded("accessloginrace").await;
    f.operator.issue_recovery_code(&[8; 32]).await.unwrap();
    assert!(
        f.runtime
            .replace_password(&[8; 32], 0, common::HASH, true)
            .await
            .unwrap()
    );
    assert!(
        !f.runtime
            .authenticate(&[9; 32], 1, &[10; 32], &[11; 32], None)
            .await
            .unwrap()
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bloc.administrator_session WHERE session_digest=$1",
    )
    .bind(vec![9u8; 32])
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn credential_change_race() {
    let (f, s) = seeded("accesschangepwrace").await;
    f.operator.issue_recovery_code(&[8; 32]).await.unwrap();
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        f.runtime.replace_password(&s, 1, "first", false),
        other.replace_password(&[8; 32], 0, "second", true)
    );
    assert_eq!([a.unwrap(), b.unwrap()].iter().filter(|&&v| v).count(), 1);
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 2);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn credential_atomicity() {
    let (f, s) = seeded("accessatomic").await;
    f.operator.issue_recovery_code(&[8; 32]).await.unwrap();
    f.fail_audit(true).await;
    assert!(
        f.runtime
            .replace_password(&[8; 32], 0, "new", true)
            .await
            .is_err()
    );
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 1);
    assert!(f.runtime.code_usable("recovery", &[8; 32]).await.unwrap());
    assert!(f.runtime.authorize(&s).await.unwrap().is_some());
    f.fail_audit(false).await;
    assert!(
        f.runtime
            .replace_password(&[8; 32], 0, "new", true)
            .await
            .unwrap()
    );
    assert!(
        !f.runtime
            .replace_password(&[8; 32], 0, "other", true)
            .await
            .unwrap()
    );
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().phc, "new");
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn recovery_issue() {
    let fresh = Fixture::new("accessrecovernoowner").await;
    assert!(
        fresh
            .operator
            .issue_recovery_code(&[99; 32])
            .await
            .unwrap()
            .is_none()
    );
    let (f, s) = seeded("accessrecoverissue").await;
    let before = f.runtime.owner().await.unwrap().unwrap();
    assert!(
        f.operator
            .issue_recovery_code(&[8; 32])
            .await
            .unwrap()
            .is_some()
    );
    assert!(f.runtime.authorize(&s).await.unwrap().is_some());
    let after = f.runtime.owner().await.unwrap().unwrap();
    assert_eq!(after.phc, before.phc);
    assert_eq!(after.version, before.version);
    let bound:(String,i64)=sqlx::query_as("SELECT administrator_id::text,credential_version FROM bloc.operator_code WHERE purpose='recovery'").fetch_one(&f.admin).await.unwrap();
    let owner: String = sqlx::query_scalar("SELECT id::text FROM bloc.installation_administrator")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(bound, (owner, before.version));
    sqlx::query(
        "UPDATE bloc.installation_administrator SET credential_version=credential_version+1",
    )
    .execute(&f.admin)
    .await
    .unwrap();
    assert!(!f.runtime.code_usable("recovery", &[8; 32]).await.unwrap());
    assert!(
        f.operator
            .issue_recovery_code(&[9; 32])
            .await
            .unwrap()
            .is_some()
    );
    assert!(f.runtime.code_usable("recovery", &[9; 32]).await.unwrap());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn recovery_refusal() {
    let (f, s) = seeded("accessrecoverrefuse").await;
    let before = f.runtime.owner().await.unwrap().unwrap();
    f.operator.issue_recovery_code(&[8; 32]).await.unwrap();
    f.operator.issue_recovery_code(&[9; 32]).await.unwrap();
    for code in [[8; 32], [1; 32], [99; 32]] {
        assert!(
            !f.runtime
                .replace_password(&code, 0, "new", true)
                .await
                .unwrap()
        );
    }
    sqlx::query("UPDATE bloc.operator_code SET issued_at=statement_timestamp()-interval '15 minutes',expires_at=statement_timestamp() WHERE purpose='recovery'").execute(&f.admin).await.unwrap();
    assert!(
        !f.runtime
            .replace_password(&[9; 32], 0, "new", true)
            .await
            .unwrap()
    );
    assert!(f.runtime.authorize(&s).await.unwrap().is_some());
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 1);
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().phc, before.phc);
    assert!(
        f.operator
            .issue_recovery_code(&[10; 32])
            .await
            .unwrap()
            .is_some()
    );
    assert!(f.runtime.authorize(&s).await.unwrap().is_some());
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().phc, before.phc);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_abandonment() {
    let f = Fixture::new("accessabandon").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.token("/admin/setup").await;
    f.operator.issue_setup_code(&[8; 32]).await.unwrap();
    assert_eq!(f.count("installation_administrator").await, 0);
    b.setup(&f).await;
    assert_eq!(f.count("installation_administrator").await, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_http_race() {
    let f = Fixture::new("accesshttprace").await;
    let mut a = Browser::with_storage(f.runtime.clone()).await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let code = sec::encode(&[1; 32]);
    f.operator
        .issue_setup_code(&sec::digest(&code))
        .await
        .unwrap();
    let ac = a.token("/admin/setup").await;
    let bc = b.token("/admin/setup").await;
    let fields = |csrf| {
        vec![
            ("csrf", csrf),
            ("code", code.as_str()),
            ("email", "Owner@example.test"),
            ("password", "a synthetic password"),
            ("password_confirmation", "a synthetic password"),
        ]
    };
    let af = fields(ac.as_str());
    let bf = fields(bc.as_str());
    let (a, b) = tokio::join!(
        a.request("POST", "/admin/setup", &af),
        b.request("POST", "/admin/setup", &bf)
    );
    let mut statuses = [a.0.as_u16(), b.0.as_u16()];
    statuses.sort();
    assert_eq!(statuses, [303, 409]);
    assert_eq!(f.count("installation_administrator").await, 1);
}

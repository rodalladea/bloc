// Each fixture begins at the verified-return boundary. Callback validation is
// exercised separately against a live upstream.
const WORKFORCE: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

async fn workforce_directory(name: &str, mode: &str) -> (Fixture, Browser) {
    let (f, browser) = start(name).await;
    sqlx::query("INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id,enabled,ever_enabled,binding_revision,first_login_mode) VALUES($1::text::uuid,$2::text::uuid,'Workforce','https://workforce.example.test','bloc',true,true,1,$3)")
        .bind(REALM).bind(WORKFORCE).bind(mode).execute(&f.admin).await.unwrap();
    (f, browser)
}

async fn verified_employee(
    f: &Fixture,
    b: &mut Browser,
    subject: &str,
    verified_email: Option<&str>,
) -> (String, String) {
    let csrf = b.token(&format!("/realms/{REALM}/login")).await;
    let browser =
        bloc::request_security::digest(&b.cookies[&format!("__Host-bloc-realm-{REALM}-anonymous")]);
    let id: String = sqlx::query_scalar(
        "INSERT INTO bloc.realm_broker_attempt(realm_id,provider_id,provider_version,purpose,stage,state_digest,browser_digest,nonce_digest,subject,verified_email,require_iss,require_fresh,created_at,expires_at)
         VALUES($1::text::uuid,$2::text::uuid,1,'sign_in','awaiting_decision',sha256(uuid_send(gen_random_uuid())),$3,sha256(uuid_send(gen_random_uuid())),$4,$5,false,false,now(),now()+interval '2 minutes') RETURNING id::text")
        .bind(REALM).bind(WORKFORCE).bind(browser.as_slice()).bind(subject).bind(verified_email)
        .fetch_one(&f.admin).await.unwrap();
    (format!("/realms/{REALM}/broker/continue/{id}"), csrf)
}

async fn ownership_counts(f: &Fixture) -> (i64, i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM bloc.realm_user),(SELECT count(*) FROM bloc.realm_external_identity),(SELECT count(*) FROM bloc.realm_user_credential)")
        .fetch_one(&f.admin).await.unwrap()
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c20() {
    let (f, mut b) = workforce_directory("brokerexisting", "existing_only").await;
    let (path, _) = verified_employee(&f, &mut b, "employee", Some("employee@example.test")).await;
    let (status, html, _) = b.request("GET", &path, &[]).await;
    assert_eq!(status, 200);
    assert!(html.contains("Sign in to an existing account"));
    assert!(html.contains("Cancel"));
    assert_eq!(ownership_counts(&f).await, (0, 0, 0));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c23() {
    let (f, mut b) = workforce_directory("brokeradmission", "create_on_first_login").await;
    let (path, csrf) =
        verified_employee(&f, &mut b, "employee", Some("employee@example.test")).await;
    f.fail_audit(true).await;
    let (status, _, _) = b
        .request("POST", &path, &[("csrf", &csrf), ("action", "continue")])
        .await;
    assert!(status.is_server_error());
    assert_eq!(ownership_counts(&f).await, (0, 0, 0));
    f.fail_audit(false).await;
    let (status, _, _) = b
        .request("POST", &path, &[("csrf", &csrf), ("action", "continue")])
        .await;
    assert!(status.is_redirection());
    assert_eq!(ownership_counts(&f).await, (1, 1, 0));
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bloc.security_audit_event WHERE action='broker_user_admit'",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(events, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c24() {
    let (f, mut b) = workforce_directory("brokeremail", "create_on_first_login").await;
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,status,created_at,updated_at) SELECT gen_random_uuid(),$1::text::uuid,email,status,now(),now() FROM (VALUES ('active@example.test','active'),('suspended@example.test','suspended'),('unactivated@example.test','active')) t(email,status)")
        .bind(REALM).execute(&f.admin).await.unwrap();
    for email in [
        None,
        Some("active@example.test"),
        Some("suspended@example.test"),
        Some("unactivated@example.test"),
    ] {
        let (path, csrf) = verified_employee(&f, &mut b, "new-subject", email).await;
        let (status, html, _) = b
            .request("POST", &path, &[("csrf", &csrf), ("action", "continue")])
            .await;
        assert_eq!(status, 200);
        assert!(html.contains("Sign in to an existing account"));
        assert!(!html.contains("suspended@example.test"));
        assert_eq!(ownership_counts(&f).await, (3, 0, 0));
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c25() {
    let (f, mut a) = workforce_directory("brokerrace", "create_on_first_login").await;
    let mut b = Browser::new(&f).await;
    let (p, t) = verified_employee(&f, &mut a, "same-sub", Some("unique@example.test")).await;
    let (q, u) = verified_employee(&f, &mut b, "same-sub", Some("unique@example.test")).await;
    let first = [("csrf", t.as_str()), ("action", "continue")];
    let second = [("csrf", u.as_str()), ("action", "continue")];
    let (left, right) = tokio::join!(
        a.request("POST", &p, &first),
        b.request("POST", &q, &second)
    );
    assert!(left.0.is_redirection() || right.0.is_redirection());
    assert_eq!(ownership_counts(&f).await, (1, 1, 0));
    let (p, t) = verified_employee(&f, &mut a, "another-sub", Some("unique@example.test")).await;
    let (_, html, _) = a
        .request("POST", &p, &[("csrf", &t), ("action", "continue")])
        .await;
    assert!(html.contains("Sign in to an existing account"));
    assert_eq!(ownership_counts(&f).await, (1, 1, 0));
    let (p, t) =
        verified_employee(&f, &mut a, "contest-left", Some("concurrent@example.test")).await;
    let (q, u) =
        verified_employee(&f, &mut b, "contest-right", Some("concurrent@example.test")).await;
    let left = [("csrf", t.as_str()), ("action", "continue")];
    let right = [("csrf", u.as_str()), ("action", "continue")];
    let (left, right) = tokio::join!(a.request("POST", &p, &left), b.request("POST", &q, &right));
    let (winner, loser) = if left.0.is_redirection() {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(winner.0, 303);
    assert_eq!(loser.0, 200);
    assert!(loser.1.contains("Sign in to an existing account"));
    assert_eq!(ownership_counts(&f).await, (2, 2, 0));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c26() {
    let (f, mut b) = workforce_directory("brokerpolicy", "create_on_first_login").await;
    let (p, t) = verified_employee(&f, &mut b, "employee", Some("employee@example.test")).await;
    sqlx::query("UPDATE bloc.realm_identity_provider SET first_login_mode='existing_only',version=version+1 WHERE realm_id=$1::text::uuid").bind(REALM).execute(&f.admin).await.unwrap();
    let (status, _, _) = b
        .request("POST", &p, &[("csrf", &t), ("action", "continue")])
        .await;
    assert!(status.is_client_error());
    assert_eq!(ownership_counts(&f).await, (0, 0, 0));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c28() {
    let (f, mut b) = workforce_directory("brokerordinary", "create_on_first_login").await;
    for mode in ["disabled", "optional"] {
        sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode=$1 WHERE realm_id=$2::text::uuid").bind(mode).bind(REALM).execute(&f.admin).await.unwrap();
        let (p, t) =
            verified_employee(&f, &mut b, mode, Some(&format!("{mode}@example.test"))).await;
        let (status, _, _) = b
            .request("POST", &p, &[("csrf", &t), ("action", "continue")])
            .await;
        assert!(status.is_redirection());
        let (status, html, _) = b
            .request("GET", &format!("/realms/{REALM}/account/profile"), &[])
            .await;
        assert_eq!(status, 200);
        assert!(html.contains(&format!("{mode}@example.test")));
    }
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM bloc.realm_user_session WHERE password_verified_at IS NULL AND credential_version IS NULL").fetch_one(&f.admin).await.unwrap();
    assert_eq!(count, 2);
    assert_eq!(ownership_counts(&f).await, (2, 2, 0));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c30() {
    let (f, mut b) = workforce_directory("brokerenroll", "create_on_first_login").await;
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required' WHERE realm_id=$1::text::uuid").bind(REALM).execute(&f.admin).await.unwrap();
    let (path, csrf) = verified_employee(&f, &mut b, "new", Some("new@example.test")).await;
    let (status, _, headers) = b
        .request("POST", &path, &[("csrf", &csrf), ("action", "continue")])
        .await;
    assert!(status.is_redirection());
    assert_eq!(headers["location"], format!("/realms/{REALM}/mfa"));
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM bloc.realm_mfa_flow WHERE purpose='initial_enrollment' AND password_verified_at IS NULL),(SELECT count(*) FROM bloc.realm_user_session),(SELECT count(*) FROM bloc.oidc_authorization_code)").fetch_one(&f.admin).await.unwrap();
    assert_eq!(counts, (1, 0, 0));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c22() {
    let (f, mut b) = workforce_directory("brokercancel", "existing_only").await;
    let (p, t) = verified_employee(&f, &mut b, "unknown", None).await;
    let (status, _, headers) = b
        .request("POST", &p, &[("csrf", &t), ("action", "cancel")])
        .await;
    assert_eq!(status, 303);
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    assert!(b.request("GET", &p, &[]).await.0.is_client_error());
    let (p, t) = verified_employee(&f, &mut b, "unknown", None).await;
    let (status, _, _) = b
        .request(
            "POST",
            &p,
            &[
                ("csrf", &t),
                ("action", "password"),
                ("email", "unknown@example.test"),
                ("password", "wrong synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 422);
    assert_eq!(ownership_counts(&f).await, (0, 0, 0));
    sqlx::query(
        "UPDATE bloc.realm_broker_attempt SET expires_at=clock_timestamp()-interval '1 second'",
    )
    .execute(&f.admin)
    .await
    .unwrap();
    assert!(b.request("GET", &p, &[]).await.0.is_client_error());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c27() {
    let (f, mut b) = workforce_directory("brokerreturning", "create_on_first_login").await;
    for email in ["first@example.test", "changed@example.test"] {
        let (p, t) = verified_employee(&f, &mut b, "Employee", Some(email)).await;
        let (status, _, _) = b
            .request("POST", &p, &[("csrf", &t), ("action", "continue")])
            .await;
        assert!(status.is_redirection());
        let (_, html, _) = b
            .request("GET", &format!("/realms/{REALM}/account/profile"), &[])
            .await;
        assert!(html.contains("first@example.test"));
    }
    assert_eq!(ownership_counts(&f).await, (1, 1, 0));
    let (p, t) = verified_employee(&f, &mut b, "employee", Some("first@example.test")).await;
    let (_, html, _) = b
        .request("POST", &p, &[("csrf", &t), ("action", "continue")])
        .await;
    assert!(html.contains("Sign in to an existing account"));
    assert_eq!(ownership_counts(&f).await, (1, 1, 0));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c37() {
    let (f, mut b) = workforce_directory("brokerends", "create_on_first_login").await;
    let (p, t) = verified_employee(&f, &mut b, "employee", Some("employee@example.test")).await;
    assert!(
        b.request("POST", &p, &[("csrf", &t), ("action", "continue")])
            .await
            .0
            .is_redirection()
    );
    let account = format!("/realms/{REALM}/account/profile");
    let token = b.token(&account).await;
    let mut replay = Browser::new(&f).await;
    replay.cookies = b.cookies.clone();
    assert!(
        b.request(
            "POST",
            &format!("/realms/{REALM}/logout"),
            &[("csrf", &token)]
        )
        .await
        .0
        .is_redirection()
    );
    assert!(
        replay
            .request("GET", &account, &[])
            .await
            .0
            .is_redirection()
    );
    let (p, t) = verified_employee(&f, &mut b, "employee", None).await;
    assert!(
        b.request("POST", &p, &[("csrf", &t), ("action", "continue")])
            .await
            .0
            .is_redirection()
    );
    sqlx::query("UPDATE bloc.realm_user_session SET expires_at=clock_timestamp()")
        .execute(&f.admin)
        .await
        .unwrap();
    assert!(b.request("GET", &account, &[]).await.0.is_redirection());
    let (p, t) = verified_employee(&f, &mut b, "employee", None).await;
    assert!(
        b.request("POST", &p, &[("csrf", &t), ("action", "continue")])
            .await
            .0
            .is_redirection()
    );
    let (pending, _) = verified_employee(&f, &mut b, "pending", None).await;
    sqlx::query("SELECT bloc.invalidate_access()")
        .execute(&f.admin)
        .await
        .unwrap();
    assert_ne!(b.request("GET", &account, &[]).await.0, 200);
    assert_ne!(b.request("GET", &pending, &[]).await.0, 200);
}

async fn broker_test_owner(f: &Fixture) {
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic local password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'owner@example.test',now(),now())").bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,now())").bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
}

async fn broker_verify_totp(f: &Fixture, b: &mut Browser) {
    let csrf = b.token(&format!("/realms/{REALM}/mfa")).await;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    let code = totp_rs::Builder::new()
        .with_secret([9u8; 20])
        .build()
        .unwrap()
        .generate(now as u64)
        .to_string();
    let (status, html, headers) = b
        .request(
            "POST",
            &format!("/realms/{REALM}/mfa/verify"),
            &[("csrf", &csrf), ("method", "totp"), ("code", &code)],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/account"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c21() {
    let (f, _) = workforce_directory("brokerconfirm", "existing_only").await;
    broker_test_owner(&f).await;
    let mut b = enrolled_totp_browser(&f, USER).await;
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required'")
        .execute(&f.admin)
        .await
        .unwrap();
    let (a, t) = verified_employee(&f, &mut b, "worker", None).await;
    let (other, _) = verified_employee(&f, &mut b, "unrelated", None).await;
    let (status, html, headers) = b
        .request(
            "POST",
            &a,
            &[
                ("csrf", &t),
                ("action", "password"),
                ("email", "owner@example.test"),
                ("password", "a synthetic local password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/mfa"));
    assert_eq!(ownership_counts(&f).await, (1, 0, 1));
    assert!(
        b.request("POST", &a, &[("csrf", &t), ("action", "confirm")])
            .await
            .0
            .is_client_error()
    );
    broker_verify_totp(&f, &mut b).await;
    let (_, _, headers) = b
        .request("GET", &format!("/realms/{REALM}/account"), &[])
        .await;
    assert_eq!(headers["location"], a);
    let (_, html, _) = b.request("GET", &a, &[]).await;
    assert!(html.contains("Link Workforce to owner@example.test?"));
    assert!(
        b.request("POST", &other, &[("csrf", &t), ("action", "confirm")])
            .await
            .0
            .is_client_error()
    );
    assert_eq!(ownership_counts(&f).await, (1, 0, 1));
    assert_eq!(
        b.request("POST", &a, &[("csrf", &t), ("action", "confirm")])
            .await
            .0,
        303
    );
    assert_eq!(ownership_counts(&f).await, (1, 1, 1));
    assert!(
        b.request("POST", &a, &[("csrf", &t), ("action", "confirm")])
            .await
            .0
            .is_client_error()
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c29() {
    let (f, _) = workforce_directory("brokerchallenge", "existing_only").await;
    broker_test_owner(&f).await;
    let mut b = enrolled_totp_browser(&f, USER).await;
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'employee')").bind(REALM).bind(USER).bind(WORKFORCE).execute(&f.admin).await.unwrap();
    for mode in ["optional", "required"] {
        sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode=$1")
            .bind(mode)
            .execute(&f.admin)
            .await
            .unwrap();
        let (p, t) = verified_employee(&f, &mut b, "employee", None).await;
        let (s, html, headers) = b
            .request("POST", &p, &[("csrf", &t), ("action", "continue")])
            .await;
        assert_eq!(s, 303, "{html}");
        assert_eq!(headers["location"], format!("/realms/{REALM}/mfa"));
        assert_ne!(
            b.request("GET", &format!("/realms/{REALM}/account/profile"), &[])
                .await
                .0,
            200
        );
        let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM bloc.realm_user_session WHERE revoked_at IS NULL),(SELECT count(*) FROM bloc.oidc_authorization_code)").fetch_one(&f.admin).await.unwrap();
        assert_eq!(counts, (0, 0));
        // Each independent policy case starts with an unused factor time step.
        sqlx::query("UPDATE bloc.realm_totp_factor SET last_accepted_step=12345")
            .execute(&f.admin)
            .await
            .unwrap();
        broker_verify_totp(&f, &mut b).await;
        assert_eq!(
            b.request("GET", &format!("/realms/{REALM}/account/profile"), &[])
                .await
                .0,
            200
        );
        let proof:(String,Option<i64>,String)=sqlx::query_as("SELECT q.kind,s.credential_version,s.mfa_method FROM bloc.realm_user_session s JOIN bloc.realm_primary_proof q ON q.id=s.primary_proof_id WHERE s.revoked_at IS NULL").fetch_one(&f.admin).await.unwrap();
        assert_eq!(proof, ("broker".into(), None, "totp".into()));
        let csrf = b.token(&format!("/realms/{REALM}/account/profile")).await;
        assert_eq!(
            b.request(
                "POST",
                &format!("/realms/{REALM}/logout"),
                &[("csrf", &csrf)]
            )
            .await
            .0,
            303
        );
    }
}

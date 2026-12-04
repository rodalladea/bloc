async fn broker_app(b: &mut Browser, callback: &str, mode: &str) -> String {
    let (status, html) = register(b, callback).await;
    assert_eq!(status, 200);
    let client = value(&html, "client-id").to_owned();
    let (status, html) = save(b, &client, "1", callback, true, mode, true).await;
    assert_eq!(status, 303, "{html}");
    client
}
async fn broker_interaction(b: &mut Browser, client: &str, callback: &str, query: &str) -> String {
    let (s, h, headers) = b
        .request(
            "GET",
            &format!("{}{query}", authorization(client, callback, "openid")),
            &[],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    headers["location"]
        .to_str()
        .unwrap()
        .strip_prefix(&format!("/realms/{REALM}/login?interaction="))
        .unwrap()
        .to_string()
}
async fn broker_bound_start(b: &mut BrokerFixture, id: &str) -> url::Url {
    let login = format!("/realms/{REALM}/login?interaction={id}");
    let csrf = b.browser.token(&login).await;
    let (s, h, headers) = b
        .browser
        .request(
            "POST",
            &format!("/realms/{REALM}/broker/{}/start", b.id),
            &[("csrf", &csrf), ("interaction", id)],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    url::Url::parse(headers["location"].to_str().unwrap()).unwrap()
}
async fn broker_return_continue(b: &mut BrokerFixture, auth: &url::Url) -> String {
    let path = b.prepare(auth, "", "synthetic-first");
    let (s, h, headers) = b.browser.request("GET", &path, &[]).await;
    assert_eq!(s, 303, "{h}");
    let decision = headers["location"].to_str().unwrap();
    let csrf = b.browser.token(decision).await;
    let (s, h, headers) = b
        .browser
        .request("POST", decision, &[("csrf", &csrf), ("action", "continue")])
        .await;
    assert_eq!(s, 303, "{h}");
    headers["location"].to_str().unwrap().into()
}
async fn broker_enrolled(b: &mut BrokerFixture) {
    broker_test_owner(&b.f).await;
    let _ = enrolled_totp_browser(&b.f, USER).await;
    let keyring = b.up.dir.join("mfa-keyring");
    b.f.mfa_service_keyring(&b.up.dir).await;
    let cfg =
        b.up.config(&[(&b.id, &b.issuer, 1, "synthetic-first")])
            .with_mfa_keyring(&keyring)
            .unwrap();
    b.browser = Browser::with_config(b.f.runtime.clone(), cfg.clone()).await;
    b.other = Browser::with_config(b.f.runtime.clone(), cfg).await;
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')")
        .bind(REALM).bind(USER).bind(&b.id).execute(&b.f.admin).await.unwrap();
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required'")
        .execute(&b.f.admin)
        .await
        .unwrap();
}
async fn broker_code_count(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
        .fetch_one(&f.admin)
        .await
        .unwrap()
}
fn location(h: &axum::http::HeaderMap) -> &str {
    h["location"].to_str().unwrap()
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c31() {
    let mut b = BrokerFixture::enabled("broker_two_tabs").await;
    broker_enrolled(&mut b).await;
    let ca = "https://app-a.example.test/callback";
    let cb = "https://app-b.example.test/callback";
    let a = broker_app(&mut b.admin, ca, "user").await;
    let c = broker_app(&mut b.admin, cb, "admin").await;
    let ia = broker_interaction(&mut b.browser, &a, ca, "").await;
    let ib = broker_interaction(&mut b.browser, &c, cb, "").await;
    assert_ne!(ia, ib);
    let authorization = broker_bound_start(&mut b, &ia).await;
    assert_eq!(
        broker_return_continue(&mut b, &authorization).await,
        format!("/realms/{REALM}/mfa")
    );
    b.other.cookies = b.browser.cookies.clone();
    broker_verify_totp(&b.f, &mut b.other).await;
    let (_, _, h) = b
        .other
        .request("GET", &format!("/realms/{REALM}/account"), &[])
        .await;
    let path = format!("/realms/{REALM}/oidc/interaction/{ia}");
    assert_eq!(location(&h), path);
    let (s, html, _) = b.other.request("GET", &path, &[]).await;
    assert_eq!(s, 200);
    assert!(html.contains("Allow"));
    assert_eq!(broker_code_count(&b.f).await, 0);
    let token = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let (s, h, headers) = b
        .other
        .request("POST", &path, &[("csrf", token), ("decision", "allow")])
        .await;
    assert_eq!(s, 303, "{h}");
    assert!(location(&headers).starts_with(&format!("{ca}?code=")));
    let untouched: String =
        sqlx::query_scalar("SELECT status FROM bloc.oidc_interaction WHERE id=$1::text::uuid")
            .bind(&ib)
            .fetch_one(&b.f.admin)
            .await
            .unwrap();
    assert_eq!(untouched, "pending");
    assert_eq!(broker_code_count(&b.f).await, 1);
    let auth = broker_bound_start(&mut b, &ib).await;
    let cb_path = b.prepare(&auth, "", "synthetic-first");
    sqlx::query("UPDATE bloc.oidc_interaction SET created_at=now()-interval '20 minutes',expires_at=now()-interval '10 minutes' WHERE id=$1::text::uuid").bind(&ib).execute(&b.f.admin).await.unwrap();
    let (status,page,_)=b.browser.request("GET",&cb_path,&[]).await;
    assert!(status.is_client_error());
    assert!(page.contains(cb) && page.contains("error=login_required"));
    assert!(!page.contains(ca) && !page.contains("code="));
    assert_eq!(broker_code_count(&b.f).await, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c32() {
    let mut b = BrokerFixture::enabled("broker_fresh").await;
    broker_enrolled(&mut b).await;
    let callback = "https://fresh.example.test/cb";
    let app = broker_app(&mut b.admin, callback, "admin").await;
    for mode in ["missing_auth_time", "stale_auth_time", "future_auth_time", ""] {
        let id = broker_interaction(&mut b.browser, &app, callback, "&max_age=0").await;
        let auth = broker_bound_start(&mut b, &id).await;
        assert!(auth.query_pairs().any(|(k, v)| k == "max_age" && v == "0"));
        assert!(
            auth.query_pairs()
                .any(|(k, v)| k == "prompt" && v == "login")
        );
        if !mode.is_empty() {
            let cb = b.prepare(&auth, mode, "synthetic-first");
            assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 400);
            assert_eq!(broker_code_count(&b.f).await, 0);
            continue;
        }
        assert_eq!(
            broker_return_continue(&mut b, &auth).await,
            format!("/realms/{REALM}/mfa")
        );
        assert_eq!(broker_code_count(&b.f).await, 0);
        broker_verify_totp(&b.f, &mut b.browser).await;
        let (s, h, headers) = b
            .browser
            .request(
                "GET",
                &format!("/realms/{REALM}/oidc/interaction/{id}"),
                &[],
            )
            .await;
        assert_eq!(s, 303, "{h}");
        assert!(location(&headers).starts_with(&format!("{callback}?code=")));
        assert_eq!(broker_code_count(&b.f).await, 1);
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_upgrade_report() {
    use std::sync::{Arc, Mutex};
    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Capture(Default::default());
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let fixture = Fixture::new("broker_upgrade_report").await;
    let mut connection = fixture.admin.acquire().await.unwrap();
    sqlx::raw_sql("SET session_replication_role = replica")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql(
        "INSERT INTO bloc.realm_mfa_flow(realm_id,user_id,bearer_digest,browser_digest,purpose,credential_version,factor_epoch,policy_version,user_version,password_verified_at,csrf_token,created_at,expires_at,primary_proof_id) VALUES(gen_random_uuid(),gen_random_uuid(),decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),'login',1,1,1,1,clock_timestamp(),decode(repeat('03',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 minute',gen_random_uuid()); \
         INSERT INTO bloc.realm_mfa_recovery_form(realm_id,user_id,link_digest,browser_digest,csrf_token,credential_version,user_version,policy_version,factor_epoch,created_at,expires_at) VALUES(gen_random_uuid(),gen_random_uuid(),decode(repeat('04',32),'hex'),decode(repeat('05',32),'hex'),decode(repeat('06',32),'hex'),1,1,1,1,clock_timestamp(),clock_timestamp()+interval '1 minute'); \
         INSERT INTO bloc.realm_mfa_recovery_link(realm_id,user_id,token_digest,issued_by,credential_version,user_version,factor_epoch,issued_at,expires_at) VALUES(gen_random_uuid(),gen_random_uuid(),decode(repeat('07',32),'hex'),gen_random_uuid(),1,1,1,clock_timestamp(),clock_timestamp()+interval '1 minute')",
    )
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::raw_sql("SET session_replication_role = origin")
        .execute(&mut *connection)
        .await
        .unwrap();
    let migration = include_str!("../../migrations/0029_realm_primary_proof.sql");
    let cleanup = migration
        .split_once("-- Temporary pre-upgrade evidence has no source/purpose binding in the new model.\n")
        .unwrap()
        .1
        .split_once("\nALTER TABLE bloc.realm_mfa_flow ALTER COLUMN primary_proof_id")
        .unwrap()
        .0;
    sqlx::raw_sql(cleanup)
        .execute(&mut *connection)
        .await
        .unwrap();
    let output = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(
        output.contains(
            "closed pre-upgrade realm MFA authority: flows=1, recovery_forms=1, recovery_links=1"
        ),
        "{output}"
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c33() {
    let mut b = BrokerFixture::enabled("broker_silent").await;
    let callback = "https://silent.example.test/cb";
    let client = broker_app(&mut b.admin, callback, "user").await;
    let query = format!("{}&prompt=none", authorization(&client, callback, "openid"));
    let count = b.up.observations("discovery").len();
    for error in ["login_required", "consent_required"] {
        let (s, _, h) = b.browser.request("GET", &query, &[]).await;
        assert!(s.is_redirection());
        let url = url::Url::parse(location(&h)).unwrap();
        assert_eq!(url.as_str().split('?').next(), Some(callback));
        assert!(url.query_pairs().any(|(k, v)| k == "error" && v == error));
        assert_eq!(b.up.observations("discovery").len(), count);
        if error == "login_required" {
            b.browser = realm_password_browser(&b.f).await;
        }
    }
    assert_eq!(broker_code_count(&b.f).await, 0);
}

async fn directory_status(b: &mut Browser, path: &str, status: &str, version: &str) {
    let token = b.token(path).await;
    let (s, h, _) = b
        .request(
            "POST",
            &format!("{path}/status"),
            &[("csrf", &token), ("status", status), ("version", version)],
        )
        .await;
    assert_eq!(s, 303, "{h}");
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c35() {
    let mut f = account_fixture("brokeroffline").await;
    let alt = WORKFORCE;
    let issuer = format!("{}/alternate", f.up.case_url);
    sqlx::query("INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id,enabled,ever_enabled,binding_revision) VALUES($1::text::uuid,$2::text::uuid,'Alternate',$3,'bloc-client',true,true,1)").bind(REALM).bind(alt).bind(&issuer).execute(&f.f.admin).await.unwrap();
    for provider in [&*f.id, alt] {
        sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')").bind(REALM).bind(USER).bind(provider).execute(&f.f.admin).await.unwrap();
    }
    let cfg = f.up.config(&[
        (&f.id, &f.issuer, 1, "synthetic-first"),
        (alt, &issuer, 1, "synthetic-second"),
    ]);
    let mut q = Browser::with_config(f.f.runtime.clone(), cfg).await;
    let mut local = Browser::new(&f.f).await;
    local.cookies = f.browser.cookies.clone();
    linked_provider_login(&mut q, &f.up, alt, &issuer, "synthetic-second").await;
    linked_provider_login(&mut f.browser, &f.up, &f.id, &f.issuer, "synthetic-first").await;
    f.other.cookies = f.browser.cookies.clone();
    let a = f.begin().await;
    let pending = f.prepare(&a, "", "synthetic-first");
    let mut restricted = Browser::with_config(
        f.f.runtime.clone(),
        f.up.config(&[(&f.id, &f.issuer, 1, "synthetic-first")])
            .with_mfa_keyring(&f.up.dir.join("mfa-keyring"))
            .unwrap(),
    )
    .await;
    // A different employee owns only P, and realm policy requires their local enrollment.
    sqlx::query("UPDATE bloc.realm_identity_provider SET first_login_mode='create_on_first_login' WHERE id=$1::text::uuid").bind(&f.id).execute(&f.f.admin).await.unwrap();
    let (_, _, _) = restricted
        .request("GET", &format!("/realms/{REALM}/login"), &[])
        .await;
    let csrf = restricted.token(&format!("/realms/{REALM}/login")).await;
    let browser = bloc::request_security::digest(
        &restricted.cookies[&format!("__Host-bloc-realm-{REALM}-anonymous")],
    );
    let id:String=sqlx::query_scalar("INSERT INTO bloc.realm_broker_attempt(realm_id,provider_id,provider_version,purpose,stage,state_digest,browser_digest,nonce_digest,subject,verified_email,require_iss,require_fresh,created_at,expires_at) SELECT realm_id,id,version,'sign_in','awaiting_decision',sha256(uuid_send(gen_random_uuid())),$2,sha256(uuid_send(gen_random_uuid())),'sole','sole@example.test',false,false,now(),now()+interval '5 minutes' FROM bloc.realm_identity_provider WHERE id=$1::text::uuid RETURNING id::text").bind(&f.id).bind(browser.as_slice()).fetch_one(&f.f.admin).await.unwrap();
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required'")
        .execute(&f.f.admin)
        .await
        .unwrap();
    let (s, h, headers) = restricted
        .request(
            "POST",
            &format!("/realms/{REALM}/broker/continue/{id}"),
            &[("csrf", &csrf), ("action", "continue")],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    assert!(location(&headers).ends_with("/mfa"));
    // Return to the original policy to isolate revocation from MFA policy enforcement on the three full sessions.
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='optional'")
        .execute(&f.f.admin)
        .await
        .unwrap();
    let before = f.up.observations("discovery").len();
    f.up.state(serde_json::json!({"mode":"unavailable"}));
    assert_eq!(f.save("2", "disable", "1").await.0, 303);
    assert_eq!(f.up.observations("discovery").len(), before);
    assert_ne!(f.other.request("GET", &linked_accounts(), &[]).await.0, 200);
    assert_ne!(f.browser.request("GET", &pending, &[]).await.0, 303);
    let (_, mfa, _) = restricted
        .request("GET", &format!("/realms/{REALM}/mfa"), &[])
        .await;
    assert!(!mfa.contains("/account/security/totp/start"));
    for b in [&mut local, &mut q] {
        assert_eq!(b.request("GET", &linked_accounts(), &[]).await.0, 200);
    }
    f.up.state(serde_json::json!({}));
    assert_eq!(f.save("3", "enable", "1").await.0, 303);
    assert_ne!(f.other.request("GET", &linked_accounts(), &[]).await.0, 200);
    linked_provider_login(&mut f.other, &f.up, &f.id, &f.issuer, "synthetic-first").await;
    assert_eq!(f.other.request("GET", &linked_accounts(), &[]).await.0, 200);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c36() {
    let mut f = account_fixture("brokerlifecycle").await;
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')").bind(REALM).bind(USER).bind(&f.id).execute(&f.f.admin).await.unwrap();
    for path in [
        format!("/admin/realms/{REALM}/users/{USER}"),
        format!("/admin/realms/{REALM}"),
    ] {
        linked_provider_login(&mut f.browser, &f.up, &f.id, &f.issuer, "synthetic-first").await;
        let auth = f.begin().await;
        let cb = f.prepare(&auth, "", "synthetic-first");
        let (s, h, headers) = f.browser.request("GET", &cb, &[]).await;
        assert_eq!(s, 303, "{h}");
        let continuation = location(&headers).to_string();
        let csrf = f.browser.token(&continuation).await;
        f.other.cookies = f.browser.cookies.clone();
        directory_status(&mut f.admin, &path, "suspended", "1").await;
        assert_ne!(f.other.request("GET", &linked_accounts(), &[]).await.0, 200);
        assert!(
            f.other
                .request(
                    "POST",
                    &continuation,
                    &[("csrf", &csrf), ("action", "continue")]
                )
                .await
                .0
                .is_client_error()
        );
        directory_status(&mut f.admin, &path, "active", "2").await;
        assert_ne!(f.other.request("GET", &linked_accounts(), &[]).await.0, 200);
        assert!(
            f.other
                .request(
                    "POST",
                    &continuation,
                    &[("csrf", &csrf), ("action", "continue")]
                )
                .await
                .0
                .is_client_error()
        );
    }
    linked_provider_login(&mut f.browser, &f.up, &f.id, &f.issuer, "synthetic-first").await;
    assert_eq!(
        f.browser.request("GET", &linked_accounts(), &[]).await.0,
        200
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c38() {
    let mut f = account_fixture("brokersupervised").await;
    let old = WORKFORCE;
    sqlx::query("INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id,enabled,ever_enabled,binding_revision) VALUES($1::text::uuid,$2::text::uuid,'Old workforce','https://old.example.test','bloc-client',false,true,1)").bind(REALM).bind(old).execute(&f.f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'Old employee')").bind(REALM).bind(USER).bind(old).execute(&f.f.admin).await.unwrap();
    let _ = enrolled_totp_browser(&f.f, USER).await;
    sqlx::query("DELETE FROM bloc.realm_user_credential WHERE user_id=$1::text::uuid")
        .bind(USER)
        .execute(&f.f.admin)
        .await
        .unwrap();
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required'")
        .execute(&f.f.admin)
        .await
        .unwrap();
    let access = format!("/admin/realms/{REALM}/users/{USER}/access-links");
    let (_, html, _) = f.admin.request("GET", &access, &[]).await;
    assert!(!html.contains("Create activation link"));
    let admin = format!("/admin/realms/{REALM}/users/{USER}/mfa-recovery");
    let csrf = f.admin.token(&admin).await;
    let version: i64 =
        sqlx::query_scalar("SELECT version FROM bloc.realm_user WHERE id=$1::text::uuid")
            .bind(USER)
            .fetch_one(&f.f.admin)
            .await
            .unwrap();
    let version = version.to_string();
    for (confirmed, password) in [
        ("false", "a synthetic password"),
        ("true", "incorrect password"),
    ] {
        let (s, _, _) = f
            .admin
            .request(
                "POST",
                &admin,
                &[
                    ("csrf", &csrf),
                    ("version", &version),
                    ("provider", &f.id),
                    ("identity_confirmed", confirmed),
                    ("current_password", password),
                ],
            )
            .await;
        assert_eq!(s, 422);
    }
    let (s, html, _) = f
        .admin
        .request(
            "POST",
            &admin,
            &[
                ("csrf", &csrf),
                ("version", &version),
                ("provider", &f.id),
                ("identity_confirmed", "true"),
                ("current_password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(s, 200);
    let code = html
        .split("id=\"access-code\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let entry = format!("/realms/{REALM}/recover-mfa");
    let csrf = f.browser.token(&entry).await;
    let (s, h, headers) = f
        .browser
        .request(
            "POST",
            &format!("{entry}/exchange"),
            &[("csrf", &csrf), ("code", &code)],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    let auth = location(&headers).to_owned();
    assert!(
        url::Url::parse(&auth)
            .unwrap()
            .query_pairs()
            .any(|(k, v)| k == "prompt" && v == "login")
    );
    let other = f.other.token(&entry).await;
    assert!(
        f.other
            .request(
                "POST",
                &format!("{entry}/exchange"),
                &[("csrf", &other), ("code", &code)]
            )
            .await
            .0
            .is_client_error()
    );
    let next = finish_account_provider(
        &f.up,
        &mut f.browser,
        &auth,
        &f.id,
        &f.issuer,
        "synthetic-first",
    )
    .await;
    let (s, h, _) = f.browser.request("GET", &next, &[]).await;
    assert_eq!(s, 200, "{h}");
    let (s, h, headers) = f
        .browser
        .request("POST", &next, &[("csrf", &csrf), ("action", "replace")])
        .await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(location(&headers), format!("/realms/{REALM}/mfa"));
    assert_ne!(
        f.browser.request("GET", &linked_accounts(), &[]).await.0,
        200
    );
    let (old_owner,new_owner):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE provider_id=$1::text::uuid),count(*) FILTER(WHERE provider_id=$2::text::uuid) FROM bloc.realm_external_identity").bind(old).bind(&f.id).fetch_one(&f.f.admin).await.unwrap();
    assert_eq!((old_owner, new_owner), (1, 0));
    let root = format!("/realms/{REALM}/mfa");
    let token = f.browser.token(&root).await;
    let setup = format!("/realms/{REALM}/account/security/totp");
    let (s, h, headers) = f
        .browser
        .request("POST", &format!("{setup}/start"), &[("csrf", &token)])
        .await;
    assert_eq!(s, 303, "{h}");
    let (s, h, _) = f.browser.request("GET", location(&headers), &[]).await;
    assert_eq!(s, 200, "{h}");
    let key = h
        .split("id=\"setup-key\"")
        .nth(1)
        .unwrap()
        .split('>')
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap();
    let token = f.browser.token(&format!("{setup}/setup")).await;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&f.f.admin)
            .await
            .unwrap();
    let totp = totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(key).unwrap())
        .build()
        .unwrap()
        .generate(now as u64)
        .to_string();
    let (s, h, headers) = f
        .browser
        .request(
            "POST",
            &format!("{setup}/confirm"),
            &[("csrf", &token), ("code", &totp)],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(location(&headers), format!("/realms/{REALM}/login"));
    assert_ne!(
        f.browser.request("GET", &linked_accounts(), &[]).await.0,
        200
    );
    let remaining: String =
        sqlx::query_scalar("SELECT provider_id::text FROM bloc.realm_external_identity")
            .fetch_one(&f.f.admin)
            .await
            .unwrap();
    assert_eq!(remaining, f.id);
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM bloc.realm_user_factor WHERE revoked_at IS NULL),(SELECT count(*) FROM bloc.broker_recovery_grant),(SELECT count(*) FROM bloc.oidc_authorization_code)").fetch_one(&f.f.admin).await.unwrap();
    assert_eq!(counts, (1, 0, 0));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.realm_user_credential")
        .fetch_one(&f.f.admin)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "Real browser, PostgreSQL TLS and Keycloak"]
async fn broker_c34() {
    let mut t = token_fixture("brokerkeycloak", "openid").await;
    let callback = "https://rp.example.test:4444/callback";
    let (s, h) = save(&mut t.b, &t.client, "2", callback, true, "user", true).await;
    assert!(s.is_success() || s.is_redirection(), "{h}");
    let issuer =
        std::env::var("BLOC_TEST_WORKFORCE_ISSUER").expect("real Keycloak fixture required");
    sqlx::query("INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id,enabled,ever_enabled,binding_revision,first_login_mode) VALUES($1::text::uuid,$2::text::uuid,'Workforce',$3,'bloc-broker',true,true,1,'create_on_first_login')").bind(REALM).bind(WORKFORCE).bind(issuer).execute(&t.f.admin).await.unwrap();
    let _ = enrolled_totp_browser(&t.f, USER).await;
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required',mfa_recovery_codes_enabled=false,registration_enabled=false WHERE realm_id=$1::text::uuid").bind(REALM).execute(&t.f.admin).await.unwrap();
    let services = service_fixture::services_with_oidc(
        &t.f,
        service_fixture::Logs::Capture,
        &t.dir.join("keyring.json"),
    )
    .await;
    let python = std::env::var("BLOC_BROWSER_PYTHON").expect("explicit Playwright Python required");
    let mut run = std::process::Command::new(python);
    run.arg("tests/support/broker_reference_browser.py")
        .env("BLOC_TEST_REALM", REALM)
        .env("BLOC_TEST_CLIENT", &t.client)
        .env("BLOC_TEST_SECRET", &t.secret);
    let output = tokio::task::spawn_blocking(move || run.output().unwrap())
        .await
        .unwrap();
    if !output.status.success() {
        let state = sqlx::query_as::<_, (String, String, Option<bool>, bool, bool, bool)>(
            "SELECT stage,purpose,require_iss,require_fresh,subject IS NOT NULL,upstream_auth_time IS NOT NULL FROM bloc.realm_broker_attempt WHERE realm_id=$1::text::uuid AND provider_id=$2::text::uuid ORDER BY created_at DESC LIMIT 1",
        )
        .bind(REALM)
        .bind(WORKFORCE)
        .fetch_optional(&t.f.admin)
        .await
        .unwrap();
        eprintln!("broker_callback_state={state:?}");
        for port in [31001, 31002] {
            for stream in ["stdout", "stderr"] {
                let path = services.directory.join(format!("service-{port}.{stream}"));
                if let Ok(log) = std::fs::read_to_string(path) {
                    for line in log.lines().filter(|line| {
                        line.contains("broker return refused") || line.contains("broker exchange failed")
                    }) {
                        eprintln!("{line}");
                    }
                }
            }
        }
    }
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("redacted reference-client results");
    for named in ["existing_password", "existing_provider", "new_employee"] {
        assert_eq!(result[named]["verified"], true);
    }
    assert_eq!(result["same_existing_identity"], true);
    assert_eq!(result["different_employee"], true);
    assert_eq!(result["consents"], 3);
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM bloc.realm_user),(SELECT count(*) FROM bloc.realm_external_identity),(SELECT count(*) FROM bloc.realm_user_credential)").fetch_one(&t.f.admin).await.unwrap();
    assert_eq!(counts, (2, 2, 1));
    println!(
        "Keycloak 26.8.2: three verified application visits, three consent screens, stable existing pairwise subject, two local MFA factors."
    );
}

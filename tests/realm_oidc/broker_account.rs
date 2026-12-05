fn linked_accounts() -> String {
    format!("/realms/{REALM}/account/linked-accounts")
}

async fn owner_login(b: &mut Browser) {
    let path = format!("/realms/{REALM}/login");
    let csrf = b.token(&path).await;
    let (s, h, _) = b
        .request(
            "POST",
            &path,
            &[
                ("csrf", &csrf),
                ("email", "owner@example.test"),
                ("password", "a synthetic local password"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{h}");
}

async fn account_intent(b: &mut Browser, p: &str, op: &str) -> (String, String) {
    let path = linked_accounts();
    let csrf = b.token(&path).await;
    let (s, h, headers) = b
        .request("POST", &format!("{path}/{p}/{op}"), &[("csrf", &csrf)])
        .await;
    assert_eq!(s, 303, "{h}");
    let verify = headers["location"].to_str().unwrap().to_string();
    let id = verify.rsplit(':').next().unwrap().to_owned();
    assert!(uuid::Uuid::parse_str(&id).is_ok());
    (id, verify)
}

async fn confirm_owner_password(b: &mut Browser, id: &str, path: &str) -> String {
    let csrf = b.token(path).await;
    let endpoint = format!("/realms/{REALM}/account/security/reauthenticate");
    let (s, h, headers) = b
        .request(
            "POST",
            &endpoint,
            &[
                ("csrf", &csrf),
                ("operation", &format!("broker:{id}")),
                ("current_password", "a synthetic local password"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    headers["location"].to_str().unwrap().to_string()
}

async fn account_fixture(name: &str) -> BrokerFixture {
    let mut f = BrokerFixture::enabled(name).await;
    broker_test_owner(&f.f).await;
    f.f.mfa_service_keyring(&f.up.dir).await;
    let cfg =
        f.up.config(&[(&f.id, &f.issuer, 1, "synthetic-first")])
            .with_mfa_keyring(&f.up.dir.join("mfa-keyring"))
            .unwrap();
    f.browser = Browser::with_config(f.f.runtime.clone(), cfg.clone()).await;
    f.other = Browser::with_config(f.f.runtime.clone(), cfg).await;
    owner_login(&mut f.browser).await;
    f
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c39() {
    let mut b = account_fixture("brokeraccountlist").await;
    let list = linked_accounts();
    let (s, h, _) = b.browser.request("GET", &list, &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains("Link account"));
    let (s, _, _) = b.other.request("GET", &list, &[]).await;
    assert!(s.is_redirection());
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')").bind(REALM).bind(USER).bind(&b.id).execute(&b.f.admin).await.unwrap();
    let (_, h, _) = b.browser.request("GET", &list, &[]).await;
    assert_eq!(h.matches("Unlink account").count(), 1);
    assert_eq!(b.save("2", "disable", "1").await.0, 303);
    let (_, h, _) = b.browser.request("GET", &list, &[]).await;
    assert!(h.contains("Unavailable"));
    assert!(!h.contains(">Link account<"));
}

async fn start_account_link(f: &mut BrokerFixture) -> String {
    let (id, verify) = account_intent(&mut f.browser, &f.id, "link").await;
    let next = confirm_owner_password(&mut f.browser, &id, &verify).await;
    let (s, h, _) = f.browser.request("GET", &next, &[]).await;
    assert_eq!(s, 200, "{h}");
    assert!(h.contains("Continue to provider"));
    let csrf = f.browser.token(&linked_accounts()).await;
    let (s, h, headers) = f
        .browser
        .request(
            "POST",
            &format!("{}/{}/link", linked_accounts(), f.id),
            &[("csrf", &csrf), ("intent", &id), ("confirmed", "true")],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    let auth = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(
        auth.query_pairs()
            .any(|(k, v)| k == "prompt" && v == "login")
    );
    let callback = f.prepare(&auth, "valid", "synthetic-first");
    let (s, h, headers) = f.browser.request("GET", &callback, &[]).await;
    assert_eq!(s, 303, "{h}");
    headers["location"].to_str().unwrap().to_string()
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c40() {
    let mut f = account_fixture("brokerlinkaccount").await;
    let original = f.browser.cookies[&format!("__Host-bloc-realm-{REALM}")].clone();
    let decision = start_account_link(&mut f).await;
    let csrf = f.browser.token(&decision).await;
    let (s, _, _) = f
        .browser
        .request("POST", &decision, &[("csrf", &csrf), ("action", "cancel")])
        .await;
    assert_eq!(s, 303);
    assert_eq!(ownership_counts(&f.f).await, (1, 0, 1));
    assert_eq!(
        f.browser.cookies[&format!("__Host-bloc-realm-{REALM}")],
        original
    );
    let decision = start_account_link(&mut f).await;
    let (s, h, _) = f.browser.request("GET", &decision, &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains("Confirm link") && h.contains("owner@example.test"));
    let csrf = f.browser.token(&decision).await;
    assert!(
        f.other
            .request("POST", &decision, &[("csrf", &csrf), ("action", "confirm")])
            .await
            .0
            .is_client_error()
    );
    let (s, h, _) = f
        .browser
        .request("POST", &decision, &[("csrf", &csrf), ("action", "confirm")])
        .await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(ownership_counts(&f.f).await, (1, 1, 1));
    assert_eq!(
        f.browser.cookies[&format!("__Host-bloc-realm-{REALM}")],
        original
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c41() {
    let mut f = account_fixture("brokerunlinkaccount").await;
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')").bind(REALM).bind(USER).bind(&f.id).execute(&f.f.admin).await.unwrap();
    let auth = f.begin().await;
    let callback = f.prepare(&auth, "valid", "synthetic-first");
    let (_, _, headers) = f.browser.request("GET", &callback, &[]).await;
    let path = headers["location"].to_str().unwrap();
    let csrf = f.browser.token(path).await;
    assert_eq!(
        f.browser
            .request("POST", path, &[("csrf", &csrf), ("action", "continue")])
            .await
            .0,
        303
    );
    f.other.cookies = f.browser.cookies.clone();
    let (id, verify) = account_intent(&mut f.browser, &f.id, "unlink").await;
    let finish = confirm_owner_password(&mut f.browser, &id, &verify).await;
    assert!(
        f.browser
            .request("GET", &finish, &[])
            .await
            .1
            .contains("Confirm unlink")
    );
    let csrf = f.browser.token(&linked_accounts()).await;
    let path = format!("{}/{}/unlink", linked_accounts(), f.id);
    let (s, h, headers) = f
        .browser
        .request(
            "POST",
            &path,
            &[("csrf", &csrf), ("intent", &id), ("confirmed", "true")],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    assert_eq!(ownership_counts(&f.f).await, (1, 0, 1));
    assert_ne!(f.other.request("GET", &linked_accounts(), &[]).await.0, 200);
    owner_login(&mut f.browser).await;
    assert_eq!(
        f.browser.request("GET", &linked_accounts(), &[]).await.0,
        200
    );
}

async fn finish_account_provider(
    up: &Upstream,
    b: &mut Browser,
    auth: &str,
    provider: &str,
    issuer: &str,
    secret: &str,
) -> String {
    let auth = url::Url::parse(auth).unwrap();
    let args: std::collections::HashMap<_, _> = auth.query_pairs().collect();
    let callback = format!("/realms/{REALM}/broker/{provider}/callback");
    up.state(serde_json::json!({"mode":"valid","nonce":args["nonce"],"challenge":args["code_challenge"],"callback":format!("https://bloc.example.test{callback}"),"secret":secret}));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("state", args["state"].as_ref()),
            ("iss", issuer),
            ("code", "synthetic-code"),
        ])
        .finish();
    let (s, h, headers) = b.request("GET", &format!("{callback}?{query}"), &[]).await;
    assert_eq!(s, 303, "{h}");
    headers["location"].to_str().unwrap().to_string()
}

async fn linked_provider_login(
    b: &mut Browser,
    up: &Upstream,
    p: &str,
    issuer: &str,
    secret: &str,
) {
    let csrf = b.token(&format!("/realms/{REALM}/login")).await;
    let (s, h, headers) = b
        .request(
            "POST",
            &format!("/realms/{REALM}/broker/{p}/start"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    let next = finish_account_provider(
        up,
        b,
        headers["location"].to_str().unwrap(),
        p,
        issuer,
        secret,
    )
    .await;
    let (s, h, _) = b
        .request("POST", &next, &[("csrf", &csrf), ("action", "continue")])
        .await;
    assert_eq!(s, 303, "{h}");
}

async fn independent_provider_for_unlink(
    b: &mut Browser,
    up: &Upstream,
    target: &str,
    other: &str,
    issuer: &str,
    secret: &str,
) -> (String, String) {
    let (id, verify) = account_intent(b, target, "unlink").await;
    let (s, h, _) = b.request("GET", &verify, &[]).await;
    assert_eq!(s, 200, "{h}");
    assert!(!h.contains("name=\"current_password\""));
    assert!(!h.contains(&format!("/{target}/verify")));
    assert!(h.contains(&format!("/{other}/verify")));
    let csrf = b.token(&verify).await;
    let (s, h, headers) = b
        .request(
            "POST",
            &format!("{}/{other}/verify", linked_accounts()),
            &[("csrf", &csrf), ("operation", &format!("broker:{id}"))],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    let next = finish_account_provider(
        up,
        b,
        headers["location"].to_str().unwrap(),
        other,
        issuer,
        secret,
    )
    .await;
    let (s, h, headers) = b
        .request("POST", &next, &[("csrf", &csrf), ("action", "reauth")])
        .await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(
        headers["location"],
        format!("/realms/{REALM}/account/security/continue")
    );
    let (s, h, _) = b
        .request(
            "GET",
            &format!("/realms/{REALM}/account/security/continue"),
            &[],
        )
        .await;
    assert_eq!(s, 200, "{h}");
    assert!(h.contains("Confirm unlink"));
    (id, csrf)
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c42() {
    let mut f = account_fixture("brokerlastmethod").await;
    let other = WORKFORCE;
    let issuer = format!("{}/alternative", f.up.case_url);
    sqlx::query("INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id,enabled,ever_enabled,binding_revision) VALUES($1::text::uuid,$2::text::uuid,'Alternate',$3,'bloc-client',true,true,1)").bind(REALM).bind(other).bind(&issuer).execute(&f.f.admin).await.unwrap();
    let cfg =
        f.up.config(&[
            (&f.id, &f.issuer, 1, "synthetic-first"),
            (other, &issuer, 1, "synthetic-second"),
        ])
        .with_mfa_keyring(&f.up.dir.join("mfa-keyring"))
        .unwrap();
    f.browser = Browser::with_config(f.f.runtime.clone(), cfg.clone()).await;
    f.other = Browser::with_config(f.f.runtime.clone(), cfg).await;
    sqlx::query("DELETE FROM bloc.realm_user_credential WHERE user_id=$1::text::uuid")
        .bind(USER)
        .execute(&f.f.admin)
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')").bind(REALM).bind(USER).bind(&f.id).execute(&f.f.admin).await.unwrap();
    linked_provider_login(&mut f.browser, &f.up, &f.id, &f.issuer, "synthetic-first").await;
    let csrf = f.browser.token(&linked_accounts()).await;
    let target = format!("{}/{}/unlink", linked_accounts(), f.id);
    let (s, h, _) = f.browser.request("POST", &target, &[("csrf", &csrf)]).await;
    assert_eq!(s, 409, "{h}");
    assert!(h.contains("Add another working sign-in method"));
    // An enrolled second factor is not an independent primary method.
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='disabled'")
        .execute(&f.f.admin)
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_factor(id,realm_id,user_id,kind,label) VALUES(gen_random_uuid(),$1::text::uuid,$2::text::uuid,'totp','Authenticator')").bind(REALM).bind(USER).execute(&f.f.admin).await.unwrap();
    assert_eq!(
        f.browser
            .request("POST", &target, &[("csrf", &csrf)])
            .await
            .0,
        409
    );
    sqlx::query("INSERT INTO bloc.realm_external_identity(realm_id,user_id,provider_id,subject) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'EmployeeSubject')").bind(REALM).bind(USER).bind(other).execute(&f.f.admin).await.unwrap();
    linked_provider_login(&mut f.other, &f.up, other, &issuer, "synthetic-second").await;
    let (left, t) = independent_provider_for_unlink(
        &mut f.browser,
        &f.up,
        &f.id,
        other,
        &issuer,
        "synthetic-second",
    )
    .await;
    let (right, u) = independent_provider_for_unlink(
        &mut f.other,
        &f.up,
        other,
        &f.id,
        &f.issuer,
        "synthetic-first",
    )
    .await;
    let first = [
        ("csrf", t.as_str()),
        ("intent", left.as_str()),
        ("confirmed", "true"),
    ];
    let second = [
        ("csrf", u.as_str()),
        ("intent", right.as_str()),
        ("confirmed", "true"),
    ];
    let other_target = format!("{}/{other}/unlink", linked_accounts());
    let (a, b) = tokio::join!(
        f.browser.request("POST", &target, &first),
        f.other.request("POST", &other_target, &second)
    );
    assert_eq!([a.0, b.0].into_iter().filter(|s| *s == 303).count(), 1);
    assert_eq!(ownership_counts(&f.f).await, (1, 1, 0));
    let remaining: String =
        sqlx::query_scalar("SELECT provider_id::text FROM bloc.realm_external_identity")
            .fetch_one(&f.f.admin)
            .await
            .unwrap();
    if remaining == other {
        linked_provider_login(&mut f.browser, &f.up, other, &issuer, "synthetic-second").await;
    } else {
        linked_provider_login(&mut f.browser, &f.up, &f.id, &f.issuer, "synthetic-first").await;
    }
    assert_eq!(
        f.browser.request("GET", &linked_accounts(), &[]).await.0,
        200
    );
}

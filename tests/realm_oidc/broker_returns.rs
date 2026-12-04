#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c03() {
    let mut b = BrokerFixture::enabled("brokerc03").await;
    let (status, html, _) = b
        .browser
        .request("GET", &format!("/realms/{REALM}/login"), &[])
        .await;
    assert_eq!(status, 200);
    assert_eq!(html.matches("Continue with Corp ").count(), 1);
    assert!(!html.contains("Corp <work>"));
    create_realm(&mut b.admin, common::realm::OTHER, "Other").await;
    let (_, html, _) = b
        .browser
        .request(
            "GET",
            &format!("/realms/{}/login", common::realm::OTHER),
            &[],
        )
        .await;
    assert!(!html.contains("Corp"));
    assert!(!html.contains(&b.id));
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c04() {
    let mut b = BrokerFixture::new("brokerc04").await;
    let issuer = format!("{}/other", b.up.case_url);
    let q = draft(&mut b.admin, "Working provider", &issuer).await;
    let id = q.rsplit('/').next().unwrap();
    let cfg = b.up.config(&[
        (&b.id, &b.issuer, 1, "synthetic-first"),
        (id, &issuer, 1, "synthetic-second"),
    ]);
    let mut a = Browser::with_config(b.f.runtime.clone(), cfg).await;
    a.cookies = b.admin.cookies.clone();
    let csrf = a.token(&q).await;
    assert_eq!(
        a.request(
            "POST",
            &q,
            &[
                ("csrf", &csrf),
                ("action", "enable"),
                ("version", "1"),
                ("issuer", &issuer),
                ("client_id", "bloc-client"),
                ("name", "Working provider"),
                ("binding_revision", "1"),
                ("first_login_mode", "existing_only")
            ]
        )
        .await
        .0,
        303
    );
    b.admin = a;
    for (mode, rev) in [("", ""), ("issuer_mismatch", "1"), ("unsupported", "1")] {
        b.up.state(serde_json::json!({"mode":mode}));
        let (s, h) = b.save("1", "enable", rev).await;
        assert_eq!(s, 422);
        assert!(h.contains("role=\"alert\""));
        assert!(h.contains("Provision") || h.contains("Check the issuer"));
        let (_, login, _) = b
            .browser
            .request("GET", &format!("/realms/{REALM}/login"), &[])
            .await;
        assert!(login.contains("Working provider"));
        assert!(!login.contains("Corp"));
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c05() {
    let mut b = BrokerFixture::enabled("brokerc05").await;
    assert_eq!(b.save("2", "disable", "1").await.0, 303);
    let csrf = b.admin.token(&b.path).await;
    for (issuer, client) in [
        (format!("{}/different", b.up.case_url), "bloc-client"),
        (b.issuer.clone(), "different-client"),
    ] {
        let (s, _, _) = b
            .admin
            .request(
                "POST",
                &b.path,
                &[
                    ("csrf", &csrf),
                    ("action", "save"),
                    ("version", "3"),
                    ("issuer", &issuer),
                    ("client_id", client),
                    ("name", "Renamed"),
                    ("first_login_mode", "existing_only"),
                ],
            )
            .await;
        assert_eq!(s, 422);
    }
    let csrf = b.admin.token(&providers()).await;
    assert_eq!(
        b.admin
            .request(
                "POST",
                &providers(),
                &[
                    ("csrf", &csrf),
                    ("issuer", &b.issuer),
                    ("client_id", "other"),
                    ("name", "Duplicate")
                ]
            )
            .await
            .0,
        422
    );
    let (iss, client, pinned): (String, String, bool) =
        sqlx::query_as("SELECT issuer,client_id,ever_enabled FROM bloc.realm_identity_provider")
            .fetch_one(&b.f.admin)
            .await
            .unwrap();
    assert_eq!(
        (iss, client, pinned),
        (b.issuer, "bloc-client".into(), true)
    );
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c08() {
    let mut b = BrokerFixture::new("brokerc08").await;
    for rev in ["/etc/passwd", "https://untrusted.example.test", "999"] {
        assert_eq!(b.save("1", "enable", rev).await.0, 422);
    }
    let wrong = "99999999-1111-4111-8111-111111111111";
    let cfg = b.up.config(&[(wrong, &b.issuer, 1, "synthetic-first")]);
    let mut admin = Browser::with_config(b.f.runtime.clone(), cfg).await;
    admin.cookies = b.admin.cookies.clone();
    b.admin = admin;
    assert_eq!(b.save("1", "enable", "1").await.0, 422);
    let (_, h, _) = b.admin.request("GET", &b.path, &[]).await;
    assert!(!h.contains("synthetic-first"));
    assert!(h.contains("Not provisioned"));
    assert!(b.up.observations("exchange").is_empty());
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c09() {
    let mut b = BrokerFixture::enabled("brokerc09").await;
    let first = b.begin().await;
    let old = b.prepare(&first, "", "synthetic-first");
    assert_eq!(b.save("2", "save", "2").await.0, 303);
    b.other.cookies = b.browser.cookies.clone();
    assert_eq!(b.other.request("GET", &old, &[]).await.0, 400);
    assert_eq!(b.browser.request("GET", &old, &[]).await.0, 400);
    assert!(b.up.observations("exchange").is_empty());
    let second = b.begin().await;
    let new = b.prepare(&second, "", "synthetic-second");
    assert_eq!(b.other.request("GET", &new, &[]).await.0, 303);
    assert_eq!(b.up.observations("exchange")[0]["basic"], true);
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c10() {
    let mut b = BrokerFixture::enabled("brokerc10").await;
    let route = format!("/realms/{REALM}/broker/{}/start", b.id);
    assert_eq!(b.browser.request("POST", &route, &[]).await.0, 403);
    let a = b.begin().await;
    let c = b.begin().await;
    let a: std::collections::HashMap<_, _> = a.query_pairs().collect();
    let c: std::collections::HashMap<_, _> = c.query_pairs().collect();
    for (k, v) in [
        ("client_id", "bloc-client"),
        ("code_challenge_method", "S256"),
        ("response_type", "code"),
        (
            "redirect_uri",
            &format!("https://bloc.example.test{}", b.callback()),
        ),
    ] {
        assert_eq!(a[k], v);
    }
    for key in ["state", "nonce", "code_challenge"] {
        assert_ne!(a[key], c[key]);
        assert_eq!(a[key].len(), 43);
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c11() {
    let mut b = BrokerFixture::enabled("brokerc11").await;
    let a = b.begin().await;
    let cb = b.prepare(&a, "", "synthetic-first");
    let (s, h, r) = b.browser.request("GET", &cb, &[]).await;
    assert_eq!(s, 303, "{h}");
    let location = r["location"].to_str().unwrap();
    assert!(location.starts_with(&format!("/realms/{REALM}/broker/continue/")));
    assert!(!location.contains('?'));
    let (s, h, _) = b.browser.request("GET", location, &[]).await;
    assert_eq!(s, 200, "{h}");
    let records = b.up.observations("exchange");
    assert_eq!(records.len(), 1);
    for key in ["basic", "pkce", "callback"] {
        assert_eq!(records[0][key], true);
    }
    assert_eq!(b.counts().await, (0, 0, 0, 0));
    assert!(!h.contains("synthetic-code"));
    assert!(!h.contains("discarded-fixture-access-token"));
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c12() {
    for (index, mode) in [
        "response_issuer",
        "signature",
        "alg",
        "iss",
        "aud",
        "azp",
        "exp",
        "iat",
        "nonce",
        "sub",
        "crit",
        "extra_aud",
        "nbf",
    ]
    .iter()
    .enumerate()
    {
        let mut b = BrokerFixture::enabled(&format!("brokerc12_{index}")).await;
        let a = b.begin().await;
        let mut cb = b.prepare(&a, mode, "synthetic-first");
        if *mode == "response_issuer" {
            cb = cb.replace("iss=", "iss=other");
        }
        assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 400, "{mode}");
        assert_eq!(
            b.up.observations("exchange").len(),
            usize::from(*mode != "response_issuer")
        );
        assert_eq!(b.counts().await, (0, 0, 0, 0));
        let advanced: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM bloc.realm_broker_attempt WHERE stage='awaiting_decision'",
        )
        .fetch_one(&b.f.admin)
        .await
        .unwrap();
        assert_eq!(advanced, 0);
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c13() {
    let mut b = BrokerFixture::enabled("brokerc13").await;
    let a = b.begin().await;
    let cb = b.prepare(&a, "", "synthetic-first");
    assert_eq!(b.other.request("GET", &cb, &[]).await.0, 400);
    for path in [
        cb.replace(REALM, common::realm::OTHER),
        cb.replace(&b.id, common::realm::OTHER),
    ] {
        assert_eq!(b.browser.request("GET", &path, &[]).await.0, 400);
    }
    b.other.cookies = b.browser.cookies.clone();
    let (s, _, h) = b.browser.request("GET", &cb, &[]).await;
    assert_eq!(s, 303);
    assert_eq!(b.other.request("GET", &cb, &[]).await.0, 400);
    assert_eq!(
        b.other
            .request("GET", h["location"].to_str().unwrap(), &[])
            .await
            .0,
        200
    );
    let a = b.begin().await;
    let cb = b
        .prepare(&a, "", "synthetic-first")
        .replace("code=synthetic-code", "error=access_denied");
    assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 400);
    let a = b.begin().await;
    let cb = b.prepare(&a, "", "synthetic-first");
    sqlx::query("UPDATE bloc.realm_broker_attempt SET expires_at=clock_timestamp() WHERE stage='awaiting_provider'").execute(&b.f.admin).await.unwrap();
    assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 400);
    assert_eq!(b.up.observations("exchange").len(), 1);
}

const FORM_CALLBACK: &str = "https://rp.example.test/callback";

async fn authorization_entry(
    b: &mut Browser,
    method: &str,
    url: &str,
) -> (StatusCode, String, axum::http::HeaderMap) {
    let (path, query) = url.split_once('?').unwrap();
    let result = match method {
        "GET" => b.request("GET", url, &[]).await,
        "POST" => {
            b.request_encoded(
                "POST",
                path,
                query.into(),
                &[
                    ("origin", "https://application.invalid"),
                    (
                        "content-type",
                        "application/x-www-form-urlencoded; charset=UTF-8",
                    ),
                ],
            )
            .await
        }
        _ => unreachable!(),
    };
    assert_eq!(result.2["cache-control"], "no-store");
    result
}

fn check_callback(status: StatusCode, headers: &axum::http::HeaderMap, error: Option<&str>) {
    assert_eq!(status, 303);
    let mut url = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let fields: Vec<_> = url.query_pairs().into_owned().collect();
    url.set_query(None);
    assert_eq!(url.as_str(), FORM_CALLBACK);
    assert_eq!(fields.len(), 3);
    assert!(fields.contains(&(
        "iss".into(),
        format!("https://bloc.example.test/realms/{REALM}")
    )));
    assert!(fields.contains(&("state".into(), "request-state".into())));
    if let Some(e) = error {
        assert!(fields.contains(&("error".into(), e.into())));
    } else {
        assert!(fields.iter().any(|(k, v)| k == "code" && !v.is_empty()));
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_form_equivalence() {
    let (f, mut admin) = start("oidcformequiv").await;
    let (client, _) = created(&mut admin).await;
    assert_eq!(
        save(&mut admin, &client, "1", FORM_CALLBACK, true, "admin", true)
            .await
            .0,
        303
    );
    let mut user = realm_password_browser(&f).await;
    let mut guest = Browser::new(&f).await;
    let url = authorization(&client, FORM_CALLBACK, "openid");
    let silent = format!("{url}&prompt=none");
    let (base, pkce) = url.split_once("&code_challenge=").unwrap();
    let (challenge, _) = pkce.split_once('&').unwrap();
    for method in ["GET", "POST"] {
        let (status, _, headers) = authorization_entry(&mut user, method, &url).await;
        check_callback(status, &headers, None);
        for (request, expected) in [
            (format!("{base}&prompt=none"), "invalid_request"),
            (silent.replace(challenge, "bad"), "invalid_request"),
            (
                silent.replace("&code_challenge_method=S256", ""),
                "invalid_request",
            ),
            (silent.replace("S256", "plain"), "invalid_request"),
            (
                silent.replace("scope=openid", "scope=email"),
                "invalid_scope",
            ),
            (
                silent.replace("scope=openid", "scope=openid+email"),
                "invalid_scope",
            ),
            (silent.clone(), "login_required"),
        ] {
            let (status, _, headers) = authorization_entry(&mut guest, method, &request).await;
            check_callback(status, &headers, Some(expected));
        }
    }
    assert_eq!(broker_code_count(&f).await, 2);
    assert_eq!(
        save(&mut admin, &client, "2", FORM_CALLBACK, true, "user", true)
            .await
            .0,
        303
    );
    for method in ["GET", "POST"] {
        let (s, _, h) = authorization_entry(&mut user, method, &silent).await;
        check_callback(s, &h, Some("consent_required"));
    }
    assert_eq!(broker_code_count(&f).await, 2);
    let pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_interaction WHERE status='pending'")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(pending, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_form_rejection() {
    let (f, mut admin) = start("oidcformreject").await;
    let (client, _) = created(&mut admin).await;
    let mut guest = Browser::new(&f).await;
    let url = authorization(&client, FORM_CALLBACK, "openid");
    create_realm(&mut admin, common::realm::OTHER, "Other").await;
    let (disabled, _) = created(&mut admin).await;
    assert_eq!(
        save(&mut admin, &client, "1", FORM_CALLBACK, true, "admin", true)
            .await
            .0,
        303
    );
    for method in ["GET", "POST"] {
        for invalid in [
            url.replace(&client, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            url.replace(&client, &disabled),
            url.replace(REALM, common::realm::OTHER),
            authorization(&client, "https://rp.example.test/other", "openid"),
            format!("{url}&x=%ZZ"),
            format!("{url}&x=%ff"),
            format!("{url}&%73tate=second"),
        ] {
            let (s, _, h) = authorization_entry(&mut guest, method, &invalid).await;
            assert_eq!(s, 400);
            assert!(!h.contains_key("location"));
        }
    }
    let (path, query) = url.split_once('?').unwrap();
    let mut body = format!("{query}&prompt=none&padding=");
    body.push_str(&"a".repeat(16384 - body.len()));
    let (s, _, h) = guest.request_encoded("POST", path, body.clone(), &[]).await;
    check_callback(s, &h, Some("login_required"));
    for (path, body, content_type) in [
        (
            path.to_owned(),
            format!("{body}a"),
            "application/x-www-form-urlencoded",
        ),
        (
            format!("{path}?nonce=ambiguous"),
            query.into(),
            "application/x-www-form-urlencoded",
        ),
        (path.to_owned(), query.into(), "text/plain"),
    ] {
        let (s, _, h) = guest
            .request_encoded("POST", &path, body, &[("content-type", content_type)])
            .await;
        assert_eq!(s, 400);
        assert_eq!(h["cache-control"], "no-store");
        assert!(!h.contains_key("location"));
    }
    let interactions: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_interaction")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(interactions, 0);
    assert_eq!(broker_code_count(&f).await, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_form_interaction() {
    let (f, mut admin) = start("oidcforminteraction").await;
    let (client, _) = created(&mut admin).await;
    assert_eq!(
        save(&mut admin, &client, "1", FORM_CALLBACK, true, "user", false)
            .await
            .0,
        303
    );
    let url = authorization(&client, FORM_CALLBACK, "openid");
    let mut guest = Browser::new(&f).await;
    let (s, _, h) = authorization_entry(&mut guest, "POST", &url).await;
    assert_eq!(s, 303);
    assert_eq!(h["location"], format!("/realms/{REALM}/login"));
    let mut user = realm_password_browser(&f).await;
    for decision in ["decline", "allow"] {
        let (s, html, _) = authorization_entry(&mut user, "POST", &url).await;
        assert_eq!(s, 200);
        let action = html
            .split("<form method=\"post\" action=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let csrf = html
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let fields = &[("csrf", csrf), ("decision", decision)];
        let cookie = format!("__Host-bloc-realm-{REALM}-oidc");
        let original = user.cookies.remove(&cookie).unwrap();
        assert!(
            !user
                .request("POST", action, fields)
                .await
                .2
                .contains_key("location")
        );
        user.cookies.insert(cookie, original);
        assert!(
            !user
                .request("POST", action, &[("decision", "allow")])
                .await
                .2
                .contains_key("location")
        );
        assert_eq!(broker_code_count(&f).await, 0);
        let (s, _, h) = user.request("POST", action, fields).await;
        check_callback(s, &h, (decision == "decline").then_some("access_denied"));
        let (_, _, h) = user.request("POST", action, fields).await;
        assert!(!h.contains_key("location"));
        assert_eq!(broker_code_count(&f).await, i64::from(decision == "allow"));
    }
}

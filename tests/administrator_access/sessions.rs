#[tokio::test]
#[ignore = "TLS fixture"]
async fn login_success_rotation() {
    let f = Fixture::new("accesslogin").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    let previous = b.cookies.get("__Host-bloc-csrf").cloned();
    b.login().await;
    let bearer = b.cookies.get("__Host-bloc-admin").unwrap();
    assert!(sec::decode(bearer).is_some());
    assert_ne!(Some(bearer), previous.as_ref());
    assert_ne!(b.cookies.get("__Host-bloc-csrf"), Some(bearer));
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT session_digest FROM bloc.administrator_session WHERE revoked_at IS NULL",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(stored, sec::digest(bearer));
    let first = bearer.clone();
    b.login().await;
    assert_ne!(b.cookies.get("__Host-bloc-admin"), Some(&first));
    assert_ne!(b.cookies.get("__Host-bloc-csrf"), previous.as_ref());
    let (s, html, _) = b.request("GET", "/admin?installation=1", &[]).await;
    assert_eq!(s, 200);
    assert!(html.contains("Owner@example.test"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn login_generic_failure() {
    let f = Fixture::new("accessgeneric").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    for email in ["Owner@example.test", "unknown@example.test"] {
        let csrf = b.token("/admin/login").await;
        let (s, html, _) = b
            .request(
                "POST",
                "/admin/login",
                &[("csrf", &csrf), ("email", email), ("password", "wrong")],
            )
            .await;
        assert_eq!(s, 401);
        assert!(html.contains("Email or password is incorrect."));
        assert!(!b.cookies.contains_key("__Host-bloc-admin"));
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn session_cookie() {
    let f = Fixture::new("accesscookie").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    let csrf = b.token("/admin/login").await;
    let (s, _, headers) = b
        .request(
            "POST",
            "/admin/login",
            &[
                ("csrf", &csrf),
                ("email", "Owner@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    let cookie = headers
        .get_all("set-cookie")
        .iter()
        .find_map(|h| {
            let h = h.to_str().unwrap();
            h.starts_with("__Host-bloc-admin=").then_some(h)
        })
        .unwrap();
    for part in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(part));
    }
    for part in ["Domain", "Expires", "Max-Age"] {
        assert!(!cookie.contains(part));
    }
    let raw = b.cookies.get("__Host-bloc-admin").unwrap();
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT session_digest FROM bloc.administrator_session")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(digest, sec::digest(raw));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn logout_replay() {
    let f = Fixture::new("accesslogout").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let old = b.cookies.clone();
    let csrf = b.token("/admin?installation=1").await;
    let (s, _, _) = b.request("POST", "/admin/logout", &[("csrf", &csrf)]).await;
    assert_eq!(s, 303);
    assert!(!b.cookies.contains_key("__Host-bloc-admin"));
    let mut other = Browser::with_storage(f.runtime.clone()).await;
    other.cookies = old;
    let (s, _, h) = other.request("GET", "/admin?installation=1", &[]).await;
    assert_eq!(s, 303);
    assert!(
        h.get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("/admin/login")
    );
}

async fn seeded(name: &str) -> (Fixture, [u8; 32]) {
    let f = Fixture::new(name).await;
    f.operator.issue_setup_code(&[1; 32]).await.unwrap();
    assert_eq!(
        f.runtime
            .claim_owner(&[1; 32], common::EMAIL, common::HASH)
            .await
            .unwrap(),
        bloc::storage::Claim::Created
    );
    let session = sec::digest(&sec::encode(&[3; 32]));
    assert!(
        f.runtime
            .authenticate(&session, 1, &[4; 32], &[5; 32], None)
            .await
            .unwrap()
    );
    (f, session)
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn session_deadlines() {
    for (name, sql) in [
        (
            "idle",
            "UPDATE bloc.administrator_session SET last_activity_at=clock_timestamp()-interval '30 minutes'",
        ),
        (
            "absolute",
            "UPDATE bloc.administrator_session SET created_at=statement_timestamp()-interval '12 hours',absolute_expires_at=statement_timestamp()",
        ),
    ] {
        let (f, s) = seeded(&format!("access{name}")).await;
        sqlx::query(sql).execute(&f.admin).await.unwrap();
        assert!(f.runtime.authorize(&s).await.unwrap().is_none());
    }
    for (name, pre, post) in [
        (
            "idlehttp",
            "UPDATE bloc.administrator_session SET last_activity_at=clock_timestamp()-interval '29 minutes 55 seconds'",
            "UPDATE bloc.administrator_session SET last_activity_at=clock_timestamp()-interval '30 minutes'",
        ),
        (
            "absolutehttp",
            "UPDATE bloc.administrator_session SET created_at=statement_timestamp()-interval '11 hours 59 minutes 55 seconds',absolute_expires_at=statement_timestamp()+interval '5 seconds'",
            "UPDATE bloc.administrator_session SET created_at=statement_timestamp()-interval '12 hours',absolute_expires_at=statement_timestamp()",
        ),
    ] {
        let (f, _) = seeded(&format!("access{name}")).await;
        let mut browser = Browser::with_storage(f.runtime.clone()).await;
        browser
            .cookies
            .insert("__Host-bloc-admin".into(), sec::encode(&[3; 32]));
        sqlx::query(pre).execute(&f.admin).await.unwrap();
        assert_eq!(
            browser.request("GET", "/admin?installation=1", &[]).await.0,
            200
        );
        sqlx::query(post).execute(&f.admin).await.unwrap();
        let (status, _, headers) = browser.request("GET", "/admin?installation=1", &[]).await;
        assert_eq!(status, 303);
        assert!(
            headers["location"]
                .to_str()
                .unwrap()
                .starts_with("/admin/login")
        );
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn session_restart() {
    let (f, s) = seeded("accessrestart").await;
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    assert!(other.authorize(&s).await.unwrap().is_some());
    f.runtime.sign_out(&s).await.unwrap();
    assert!(other.authorize(&s).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn session_activity_races() {
    let (f, s) = seeded("accessactivity").await;
    let before: String =
        sqlx::query_scalar("SELECT last_activity_at::text FROM bloc.administrator_session")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    let mut browser = Browser::ready(&f).await;
    browser
        .cookies
        .insert("__Host-bloc-admin".into(), sec::encode(&[3; 32]));
    for path in ["/healthz", "/readyz", "/assets/admin.css"] {
        assert_eq!(browser.request("GET", path, &[]).await.0, 200);
    }
    let after: String =
        sqlx::query_scalar("SELECT last_activity_at::text FROM bloc.administrator_session")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(before, after);
    let initial: f64 = sqlx::query_scalar(
        "SELECT extract(epoch from last_activity_at)::float8 FROM bloc.administrator_session",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let (a, b) = tokio::join!(f.runtime.authorize(&s), other.authorize(&s));
    assert!(a.unwrap().is_some() && b.unwrap().is_some());
    let latest: f64 = sqlx::query_scalar(
        "SELECT extract(epoch from last_activity_at)::float8 FROM bloc.administrator_session",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert!(latest >= initial);
    f.runtime.authorize(&s).await.unwrap();
    let next: f64 = sqlx::query_scalar(
        "SELECT extract(epoch from last_activity_at)::float8 FROM bloc.administrator_session",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert!(next >= latest);
    sqlx::query("UPDATE bloc.administrator_session SET last_activity_at=clock_timestamp()-interval '30 minutes'").execute(&f.admin).await.unwrap();
    let (a, b) = tokio::join!(f.runtime.authorize(&s), other.authorize(&s));
    assert!(a.unwrap().is_none() && b.unwrap().is_none());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn logout_failure() {
    let f = Fixture::new("accesslogoutfail").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let csrf = b.token("/admin?installation=1").await;
    f.fail_audit(true).await;
    let (s, html, _) = b.request("POST", "/admin/logout", &[("csrf", &csrf)]).await;
    assert_eq!(s, 503);
    assert!(html.contains("Sign-out could not be confirmed."));
    assert!(!b.cookies.contains_key("__Host-bloc-admin"));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bloc.administrator_session WHERE revoked_at IS NULL",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn administration_home() {
    let f = Fixture::new("accesshome").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    sqlx::query(
        "UPDATE bloc.installation_administrator SET email='<script>alert(1)</script>@example.test'",
    )
    .execute(&f.admin)
    .await
    .unwrap();
    let (s, html, _) = b.request("GET", "/admin?installation=1", &[]).await;
    assert_eq!(s, 200);
    for value in [
        "Installation administrator",
        "Setup complete",
        env!("CARGO_PKG_VERSION"),
        "/admin/password",
        "/admin/logout",
    ] {
        assert!(html.contains(value))
    }
    let cell = html
        .split("<p class=\"account-email\">")
        .nth(1)
        .unwrap()
        .split("</p>")
        .next()
        .unwrap();
    assert!(!cell.contains('<'));
    assert_eq!(
        cell.replace("&#60;", "<")
            .replace("&#62;", ">")
            .replace("&lt;", "<")
            .replace("&gt;", ">"),
        "<script>alert(1)</script>@example.test"
    );
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("href=\"/admin/realms\""));
    assert!(html.contains("aria-label=\"Administration\""));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn root_navigation() {
    let f = Fixture::new("accessroot").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let (s, _, h) = b.request("GET", "/", &[]).await;
    assert_eq!(s, 303);
    assert_eq!(h["location"], "/admin/login");
    let (_, html, _) = b.request("GET", "/admin/login", &[]).await;
    assert!(!html.contains("/admin/setup"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn expiry_navigation() {
    let f = Fixture::new("accessexpirynav").await;
    let b = Browser::with_storage(f.runtime.clone()).await;
    let (s, body, h) = custom(
        &b,
        "GET",
        "/admin/password",
        "",
        &[("hx-request", Some("true"))],
        "127.0.0.1:1",
    )
    .await;
    assert_eq!(s, 401);
    assert_eq!(h["hx-redirect"], "/admin/login?expired=1");
    assert!(body.contains("Your session ended. Sign in again."));
    let (s, _, h) = custom(&b, "GET", "/admin/password", "", &[], "127.0.0.1:1").await;
    assert_eq!(s, 303);
    assert_eq!(h["location"], "/admin/login?expired=1");
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn enhanced_success_navigation() {
    let f = Fixture::new("accessenhanced").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let code = sec::encode(&[1; 32]);
    f.operator
        .issue_setup_code(&sec::digest(&code))
        .await
        .unwrap();
    let csrf = b.token("/admin/setup").await;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("csrf", csrf.as_str()),
            ("code", code.as_str()),
            ("email", "Owner@example.test"),
            ("password", "a synthetic password"),
            ("password_confirmation", "a synthetic password"),
        ])
        .finish();
    let (s, _, headers) = custom(
        &b,
        "POST",
        "/admin/setup",
        &body,
        &[("hx-request", Some("true"))],
        "127.0.0.1:1",
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(headers["hx-redirect"], "/admin/login");
    assert_eq!(f.count("installation_administrator").await, 1);
}

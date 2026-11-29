check!(directory_input_refusals, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    for path in [
        "/admin/realms/new/users",
        "/admin/realms/new/status",
        &format!("{}/users/new/status", realm_path()),
    ] {
        assert_eq!(b.request("GET", path, &[]).await.0, 404, "{path}");
    }
    assert_eq!(
        b.request("GET", "/admin/realms/not-a-uuid", &[]).await.0,
        404
    );
    assert_eq!(
        b.request("GET", "/admin/realms?cursor=bad", &[]).await.0,
        422
    );
    for v in ["0", "-1", "bad", "9223372036854775808"] {
        assert_eq!(
            edit(&mut b, &realm_path(), &[("name", "Wrong"), ("version", v)])
                .await
                .0,
            422
        );
    }
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("status", "unknown"), ("version", "1")]
        )
        .await
        .0,
        422
    );
    let csrf = b.token(&realm_path()).await;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("csrf", csrf.as_str()), ("name", "Wrong"), ("version", "1")])
        .finish();
    assert_eq!(raw(&b, "HEAD", &realm_path(), body, &[]).await.0, 200);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("csrf", csrf.as_str()),
            ("status", "suspended"),
            ("version", "1"),
        ])
        .finish();
    assert_eq!(
        raw(
            &b,
            "HEAD",
            &format!("{}/status?status=suspended&version=1", realm_path()),
            body,
            &[]
        )
        .await
        .0,
        200
    );
    assert_eq!(realm_row(&f).await.1, "active");
    assert_eq!(realm_row(&f).await.0, "Acme");
    assert_eq!(events(&f).await, 1);
    for path in [
        format!("{}/users/not-a-uuid", realm_path()),
        format!("/admin/realms/not-a-uuid/users/{USER}"),
        format!("{}/users/not-a-uuid/status", realm_path()),
    ] {
        for method in ["GET", "POST"] {
            assert_eq!(b.request(method, &path, &[]).await.0, 404);
        }
    }
    let csrf = b.token("/admin/realms/new").await;
    let (status, h, _) = b
        .request(
            "POST",
            "/admin/realms",
            &[
                ("csrf", &csrf),
                ("creation_id", "invalid-uuid"),
                ("name", "Safe name"),
            ],
        )
        .await;
    assert_eq!(status, 422);
    assert!(h.contains("Safe name"));
    assert!(h.contains("Reload"));
    let (status, h, _) = user(&mut b, REALM, "invalid-uuid", "Safe@example.com", "").await;
    assert_eq!(status, 422);
    assert!(h.contains("Safe@example.com"));
    assert!(h.contains("Reload"));
    let (status, h, _) = b
        .request(
            "GET",
            &format!("{}/users?cursor=invalid", realm_path()),
            &[],
        )
        .await;
    assert_eq!(status, 422);
    assert!(h.contains("First page"));
    assert!(h.contains("href=\"/admin/realms/"));
    assert_eq!(realm_row(&f).await.0, "Acme");
    assert_eq!(events(&f).await, 1);
});
check!(directory_response_policy, _f, b, {
    create_realm(&mut b, REALM, "<script>name</script>").await;
    let (_, h, r) = b.request("GET", &realm_path(), &[]).await;
    let csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    assert_eq!(r["content-security-policy"], csp);
    let config = h
        .split("name=\"htmx-config\" content='")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    assert_eq!(
        config,
        r#"{"allowEval":false,"allowScriptTags":false,"selfRequestsOnly":true,"historyCacheSize":0,"includeIndicatorStyles":false,"historyRestoreAsHxRequest":false}"#
    );
    assert_eq!(
        user(
            &mut b,
            REALM,
            USER,
            "Alice@example.com",
            "<script>user</script>"
        )
        .await
        .0,
        303
    );
    assert!(!h.contains("<script>name</script>"));
    let heading = h
        .split("<h1 tabindex=\"-1\">")
        .nth(1)
        .unwrap()
        .split("</h1>")
        .next()
        .unwrap();
    assert!(!heading.contains('<'));
    assert_eq!(
        heading
            .replace("&#60;", "<")
            .replace("&#62;", ">")
            .replace("&lt;", "<")
            .replace("&gt;", ">"),
        "<script>name</script>"
    );
    let main = h
        .split("<main ")
        .nth(1)
        .unwrap()
        .split("</main>")
        .next()
        .unwrap();
    assert!(!main.contains("<script"));
    assert_eq!(r["vary"], "HX-Request");
    assert_eq!(r["cache-control"], "no-store");
    assert!(r.contains_key("content-security-policy"));
    let pages = [
        "/admin/realms".into(),
        "/admin/realms/new".into(),
        realm_path(),
        format!("{}/users", realm_path()),
        format!("{}/users/new", realm_path()),
        user_path(),
    ];
    for path in pages {
        let (full_status, full_html, full_headers) = b.request("GET", &path, &[]).await;
        assert_eq!(full_status, 200);
        assert_eq!(full_headers["content-security-policy"], csp);
        assert_eq!(full_headers["cache-control"], "no-store");
        assert_eq!(full_headers["vary"], "HX-Request");
        assert!(full_html.contains(config));
        assert!(!full_html.contains("<script>user</script>"));
        assert!(!full_html.contains("<script>name</script>"));
        let (status, html, headers) =
            raw(&b, "GET", &path, String::new(), &[("hx-request", "true")]).await;
        assert_eq!(status, 200);
        assert!(!html.contains("<!doctype"));
        assert_eq!(headers["vary"], "HX-Request");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["content-security-policy"], csp);
        assert!(!html.contains("<script"));
        assert!(!html.contains("htmx-config"));
        if path == realm_path() || path == user_path() {
            let payload = if path == realm_path() {
                "<script>name</script>"
            } else {
                "<script>user</script>"
            };
            assert!(!html.contains(payload));
            let decoded = html
                .replace("&#60;", "<")
                .replace("&#62;", ">")
                .replace("&lt;", "<")
                .replace("&gt;", ">");
            assert!(decoded.contains(payload));
        }
    }
    let csrf = b.token(&realm_path()).await;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("csrf", csrf.as_str()),
            ("version", "1"),
            ("name", "Changed"),
        ])
        .finish();
    let (status, _, headers) =
        raw(&b, "POST", &realm_path(), body, &[("hx-request", "true")]).await;
    assert_eq!(status, 200);
    assert_eq!(headers["hx-redirect"], realm_path());
    assert_eq!(headers["vary"], "HX-Request");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("csrf", csrf.as_str()), ("version", "2"), ("name", "Again")])
        .finish();
    let (status, _, headers) = raw(&b, "POST", &realm_path(), body, &[]).await;
    assert_eq!(status, 303);
    assert_eq!(headers["location"], realm_path());
    assert_eq!(headers["vary"], "HX-Request");
});

async fn raw(
    b: &Browser,
    method: &str,
    path: &str,
    body: String,
    extra: &[(&str, &str)],
) -> (StatusCode, String, axum::http::HeaderMap) {
    let mut headers = BTreeMap::from([
        ("host", "bloc.example.test".to_string()),
        ("x-forwarded-proto", "https".into()),
        ("x-forwarded-for", "192.0.2.4".into()),
        ("origin", "https://bloc.example.test".into()),
        ("content-type", "application/x-www-form-urlencoded".into()),
        (
            "cookie",
            b.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        ),
    ]);
    for (k, v) in extra {
        headers.insert(k, (*v).into());
    }
    let mut request = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        request = request.header(k, v);
    }
    let mut request = request.body(Body::from(body)).unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:54321".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = b.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let html = String::from_utf8(
        to_bytes(response.into_body(), 200000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, html, headers)
}

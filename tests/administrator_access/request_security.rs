#[test]
fn form_input_bounds() {
    assert!(sec::form(b"password=a&password=b").is_err());
    for s in [b"csrf=%".as_slice(), b"csrf=%GG", b"csrf=%FF"] {
        assert!(sec::form(s).is_err());
    }
    assert!(sec::form(&vec![b'a'; 16385]).is_err());
    let value = sec::encode(&[1; 32]);
    assert!(sec::decode(&value).is_some());
    assert!(sec::decode(&(value.clone() + "=")).is_none());
    assert!(sec::decode(&(" ".to_owned() + &value)).is_none());
    assert!(sec::decode(&(value.clone() + " ")).is_none());
    let mut bad_bits = value.into_bytes();
    let last = bad_bits.len() - 1;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = ALPHABET.iter().position(|b| *b == bad_bits[last]).unwrap();
    bad_bits[last] = ALPHABET[index + 1];
    assert!(sec::decode(std::str::from_utf8(&bad_bits).unwrap()).is_none());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn csrf_lifecycle() {
    let (f, s) = seeded("accesscsrflife").await;
    assert_eq!(
        f.runtime.form(&[4; 32], Some(&s), None).await.unwrap(),
        Some(vec![5; 32])
    );
    assert!(
        f.runtime
            .form(&[4; 32], None, None)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        f.runtime
            .form(&[7; 32], None, Some(&[8; 32]))
            .await
            .unwrap(),
        Some(vec![8; 32])
    );
    let expiry: String = sqlx::query_scalar(
        "SELECT expires_at::text FROM bloc.administrator_form_state WHERE browser_digest=$1",
    )
    .bind(vec![7u8; 32])
    .fetch_one(&f.admin)
    .await
    .unwrap();
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    assert_eq!(
        other.form(&[7; 32], None, None).await.unwrap(),
        Some(vec![8; 32])
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT expires_at::text FROM bloc.administrator_form_state WHERE browser_digest=$1"
        )
        .bind(vec![7u8; 32])
        .fetch_one(&f.admin)
        .await
        .unwrap(),
        expiry
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM bloc.administrator_form_state WHERE browser_digest=$1 AND session_digest=$2").bind(vec![4u8;32]).bind(s.to_vec()).fetch_one(&f.admin).await.unwrap(),1);
    f.runtime.sign_out(&s).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM bloc.administrator_form_state WHERE session_digest=$1"
        )
        .bind(s.to_vec())
        .fetch_one(&f.admin)
        .await
        .unwrap(),
        0
    );
    sqlx::query("UPDATE bloc.administrator_form_state SET created_at=statement_timestamp()-interval '30 minutes',expires_at=statement_timestamp()").execute(&f.admin).await.unwrap();
    assert!(other.form(&[7; 32], None, None).await.unwrap().is_none());
    let fresh = Fixture::new("accesscsrfhttpdigest").await;
    let mut browser = Browser::with_storage(fresh.runtime.clone()).await;
    let token = browser.token("/admin/login").await;
    let bearer = browser.cookies["__Host-bloc-csrf"].clone();
    assert!(sec::decode(&token).is_some());
    assert!(sec::decode(&bearer).is_some());
    assert_ne!(token, bearer);
    let row: (Vec<u8>, Vec<u8>, String) = sqlx::query_as(
        "SELECT browser_digest,csrf_token,expires_at::text FROM bloc.administrator_form_state",
    )
    .fetch_one(&fresh.admin)
    .await
    .unwrap();
    assert_eq!(row.0, sec::digest(&bearer));
    assert_ne!(row.0, sec::decode(&bearer).unwrap());
    assert_eq!(row.1, sec::decode(&token).unwrap());
    let mut second = Browser::with_storage(fresh.runtime.clone()).await;
    second.cookies = browser.cookies.clone();
    assert_eq!(second.token("/admin/login").await, token);
    assert_eq!(browser.token("/admin/login").await, token);
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT expires_at::text FROM bloc.administrator_form_state"
        )
        .fetch_one(&fresh.admin)
        .await
        .unwrap(),
        row.2
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn csrf_capacity() {
    let f = Fixture::new("accesscsrfcap").await;
    let mut browser = Browser::with_storage(f.runtime.clone()).await;
    for _ in 0..10 {
        browser.cookies.clear();
        let (status, _, headers) = browser.request("GET", "/admin/login", &[]).await;
        assert_eq!(status, 200);
        let value = headers["set-cookie"].to_str().unwrap();
        for attribute in [
            "__Host-bloc-csrf=",
            "Secure",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
        ] {
            assert!(value.contains(attribute));
        }
        assert!(!value.contains("Domain="));
    }
    browser.cookies.clear();
    let (status, _, headers) = browser.request("GET", "/admin/login", &[]).await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));
    sqlx::query("DELETE FROM bloc.administrator_form_state")
        .execute(&f.admin)
        .await
        .unwrap();

    sqlx::query("INSERT INTO bloc.administrator_form_state SELECT sha256(i::text::bytea),sha256(i::text::bytea),NULL,statement_timestamp(),statement_timestamp()+interval '30 minutes' FROM generate_series(1,10000) i").execute(&f.admin).await.unwrap();
    assert!(
        f.runtime
            .form(&[99; 32], None, Some(&[98; 32]))
            .await
            .unwrap()
            .is_none()
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.administrator_form_state")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 10000);
    let (status, _, headers) = custom(
        &browser,
        "GET",
        "/admin/login",
        "",
        &[("x-forwarded-for", Some("192.0.2.99"))],
        "127.0.0.1:1",
    )
    .await;
    assert_eq!(status, 503);
    assert_eq!(headers["retry-after"], "60");
}

#[test]
fn proxy_authority() {
    let config = Config::new("https://bloc.example.test", "127.0.0.1/32", [1; 32]).unwrap();
    let mut h = axum::http::HeaderMap::new();
    h.insert("host", "bloc.example.test".parse().unwrap());
    h.insert("x-forwarded-for", "192.0.2.1".parse().unwrap());
    h.insert("x-forwarded-proto", "https".parse().unwrap());
    assert!(sec::source(&config, &h, "127.0.0.1:1".parse().unwrap()).is_ok());
    assert_eq!(
        sec::source(&config, &h, "10.0.0.1:1".parse().unwrap()).unwrap_err(),
        403
    );
    h.append("x-forwarded-for", "192.0.2.2".parse().unwrap());
    assert_eq!(
        sec::source(&config, &h, "127.0.0.1:1".parse().unwrap()).unwrap_err(),
        400
    );
}

async fn custom(
    b: &Browser,
    method: &str,
    path: &str,
    body: &str,
    changes: &[(&str, Option<&str>)],
    peer: &str,
) -> (StatusCode, String, axum::http::HeaderMap) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "bloc.example.test")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "192.0.2.4")
        .header("origin", "https://bloc.example.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "cookie",
            b.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
        .body(Body::from(body.to_owned()))
        .unwrap();
    for (name, value) in changes {
        request.headers_mut().remove(*name);
        if let Some(value) = value {
            request.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
    }
    request
        .extensions_mut()
        .insert(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
    let response = b.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let html = String::from_utf8(
        to_bytes(response.into_body(), 100000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, html, headers)
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn origin_csrf() {
    let f = Fixture::new("accessorigincsrf").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let token = b.token("/admin/setup").await;
    let body = format!(
        "csrf={token}&code={}&email=Owner%40example.test&password=a+synthetic+password&password_confirmation=a+synthetic+password",
        sec::encode(&[1; 32])
    );
    for origin in [None, Some("null"), Some("https://evil.example")] {
        assert_eq!(
            custom(
                &b,
                "POST",
                "/admin/setup",
                &body,
                &[("origin", origin)],
                "127.0.0.1:1"
            )
            .await
            .0,
            403
        );
    }
    assert_eq!(
        custom(
            &b,
            "POST",
            "/admin/setup",
            &body,
            &[
                ("origin", None),
                ("referer", Some("https://bloc.example.test/path"))
            ],
            "127.0.0.1:1"
        )
        .await
        .0,
        400
    );
    let mut foreign = Browser::with_storage(f.runtime.clone()).await;
    foreign.token("/admin/setup").await;
    assert_eq!(
        custom(&foreign, "POST", "/admin/setup", &body, &[], "127.0.0.1:1")
            .await
            .0,
        403
    );
    assert_eq!(f.count("installation_administrator").await, 0);
    for equivalent in ["https://BLOC.example.test", "https://bloc.example.test:443"] {
        assert_eq!(
            custom(
                &b,
                "POST",
                "/admin/setup",
                &body,
                &[("origin", Some(equivalent))],
                "127.0.0.1:1"
            )
            .await
            .0,
            400
        );
    }
    for bad in [
        "https://bloc.example.test:444",
        "https://u@bloc.example.test",
        "https://bloc.example.test/path",
        "https://bloc.example.test?x",
        "https://bloc.example.test#x",
    ] {
        assert_eq!(
            custom(
                &b,
                "POST",
                "/admin/setup",
                &body,
                &[("origin", Some(bad))],
                "127.0.0.1:1"
            )
            .await
            .0,
            403
        );
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn request_security_http() {
    let f = Fixture::new("accessrequesthttp").await;
    let b = Browser::with_storage(f.runtime.clone()).await;
    assert_eq!(
        custom(&b, "GET", "/admin/login", "", &[], "10.0.0.1:1")
            .await
            .0,
        403
    );
    for changes in [
        vec![("x-forwarded-for", Some("192.0.2.1, 192.0.2.2"))],
        vec![("x-forwarded-proto", Some("http"))],
        vec![("host", Some("evil.example"))],
    ] {
        assert_eq!(
            custom(&b, "GET", "/admin/login", "", &changes, "127.0.0.1:1")
                .await
                .0,
            400
        );
    }
    assert_eq!(
        custom(&b, "POST", "/admin/setup", "csrf=%GG", &[], "127.0.0.1:1")
            .await
            .0,
        400
    );
    assert_eq!(
        custom(
            &b,
            "POST",
            "/admin/setup",
            "csrf=x&csrf=y",
            &[],
            "127.0.0.1:1"
        )
        .await
        .0,
        400
    );
    assert_eq!(
        custom(
            &b,
            "POST",
            "/admin/setup",
            "{}",
            &[("content-type", Some("application/json"))],
            "127.0.0.1:1"
        )
        .await
        .0,
        415
    );
    assert_eq!(
        custom(
            &b,
            "POST",
            "/admin/setup",
            &"a".repeat(16385),
            &[],
            "127.0.0.1:1"
        )
        .await
        .0,
        413
    );
    for host in ["BLOC.example.test", "bloc.example.test:443"] {
        assert_eq!(
            custom(
                &b,
                "GET",
                "/admin/login",
                "",
                &[("host", Some(host))],
                "127.0.0.1:1"
            )
            .await
            .0,
            200
        );
    }
    for changes in [
        vec![("host", None)],
        vec![
            ("host", Some("evil.example")),
            ("x-forwarded-host", Some("bloc.example.test")),
        ],
        vec![("host", Some("bloc.example.test:444"))],
        vec![("x-forwarded-for", None)],
        vec![("x-forwarded-for", Some("bogus"))],
        vec![("x-forwarded-for", Some("192.0.2.4,192.0.2.5"))],
        vec![("x-forwarded-proto", None)],
        vec![("x-forwarded-proto", Some("https,http"))],
    ] {
        assert_eq!(
            custom(&b, "GET", "/admin/login", "", &changes, "127.0.0.1:1")
                .await
                .0,
            400
        );
    }
}

#[test]
fn parsed_authority_contract() {
    let cfg = Config::new("https://BLOC.example.test:443", "127.0.0.1/32", [7; 32]).unwrap();
    assert_eq!(cfg.origin, "https://bloc.example.test");
    let mut h = axum::http::HeaderMap::new();
    h.insert("x-forwarded-proto", "https".parse().unwrap());
    h.insert("x-forwarded-for", "192.0.2.4".parse().unwrap());
    for host in [
        "bloc.example.test",
        "BLOC.example.test",
        "bloc.example.test:443",
    ] {
        h.insert("host", host.parse().unwrap());
        assert!(
            sec::source(&cfg, &h, "127.0.0.1:1".parse().unwrap()).is_ok(),
            "{host}"
        );
    }
    for origin in ["https://BLOC.example.test", "https://bloc.example.test:443"] {
        h.insert("origin", origin.parse().unwrap());
        assert!(sec::origin(&cfg, &h), "{origin}");
    }
    for bad in [
        "null",
        "https://evil.example",
        "https://bloc.example.test:444",
        "http://bloc.example.test",
        "https://u@bloc.example.test",
        "https://bloc.example.test/path",
        "https://bloc.example.test?x",
        "https://bloc.example.test#x",
        " https://bloc.example.test",
        "https://bloc.example.test\\x",
    ] {
        h.insert("origin", bad.parse().unwrap());
        assert!(!sec::origin(&cfg, &h), "{bad}");
    }
    for bad in [
        "evil.example",
        "bloc.example.test:444",
        "u@bloc.example.test",
        "bloc.example.test/path",
        "bloc.example.test?x",
        "bloc.example.test#x",
        " bloc.example.test",
    ] {
        h.insert("host", bad.parse().unwrap());
        assert_eq!(
            sec::source(&cfg, &h, "127.0.0.1:1".parse().unwrap()),
            Err(StatusCode::BAD_REQUEST),
            "{bad}"
        );
    }
}

#[tokio::test]
#[ignore = "real service and TLS fixture"]
async fn streaming_form_bounds() {
    let f = Fixture::new("accessstreaming").await;
    let b = Browser::with_storage(f.runtime.clone()).await;
    for length in ["1", "999999"] {
        assert_eq!(
            custom(
                &b,
                "POST",
                "/admin/setup",
                &"a".repeat(16385),
                &[("content-length", Some(length))],
                "127.0.0.1:1"
            )
            .await
            .0,
            413
        );
    }
    let _services = services(&f, Logs::Discard).await;
    let result=tokio::task::spawn_blocking(|| {
        use std::io::{Read,Write};
        let mut socket=std::net::TcpStream::connect(("127.0.0.1",31001)).unwrap();
        socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        socket.write_all(b"POST /admin/setup HTTP/1.1\r\nHost: bloc.example.test:4443\r\nOrigin: https://bloc.example.test:4443\r\nX-Forwarded-For: 192.0.2.4\r\nX-Forwarded-Proto: https\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").unwrap();
        for _ in 0..17 {socket.write_all(b"400\r\n").unwrap();socket.write_all(&vec![b'a';1024]).unwrap();socket.write_all(b"\r\n").unwrap();}
        socket.write_all(b"0\r\n\r\n").unwrap();
        let mut response=String::new();socket.read_to_string(&mut response).unwrap();response
    }).await.unwrap();
    assert!(result.starts_with("HTTP/1.1 413"), "{result}");
    assert_eq!(f.count("installation_administrator").await, 0);
}

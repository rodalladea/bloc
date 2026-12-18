mod common;
use axum::http::StatusCode;
use common::Fixture;
use common::browser::Browser;
use common::realm::{REALM, USER, create_realm, signed};

fn list() -> String {
    format!("/admin/realms/{REALM}/applications")
}
fn details(id: &str) -> String {
    format!("{}/{id}", list())
}
fn value<'a>(html: &'a str, id: &str) -> &'a str {
    html.split(&format!("id=\"{id}\">"))
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
}
async fn start(name: &str) -> (Fixture, Browser) {
    let (f, mut b) = signed(name).await;
    create_realm(&mut b, REALM, "Acme").await;
    (f, b)
}

async fn realm_password_browser(f: &Fixture) -> Browser {
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'Alice@example.test',clock_timestamp(),clock_timestamp())").bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())").bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let mut b = Browser::new(f).await;
    let p = format!("/realms/{REALM}/login");
    let csrf = b.token(&p).await;
    let (s, h, _) = b
        .request(
            "POST",
            &p,
            &[
                ("csrf", &csrf),
                ("email", "Alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    assert!(
        b.cookies
            .contains_key(&format!("__Host-bloc-realm-{REALM}"))
    );
    b
}

fn oidc_wire(port: u16, method: &str, path: &str, authorization: &str, body: &str) -> String {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: bloc.example.test:4443\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 192.0.2.4\r\nAuthorization: {authorization}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}
async fn register(b: &mut Browser, callbacks: &str) -> (StatusCode, String) {
    let csrf = b.token(&format!("{}/new", list())).await;
    let (s, h, _) = b
        .request(
            "POST",
            &list(),
            &[
                ("csrf", &csrf),
                ("name", "Example Portal"),
                ("redirect_uris", callbacks),
            ],
        )
        .await;
    (s, h)
}
async fn created(b: &mut Browser) -> (String, String) {
    let (s, h) = register(b, "https://rp.example.test/callback").await;
    assert_eq!(s, StatusCode::OK, "{h}");
    (
        value(&h, "client-id").to_string(),
        value(&h, "client-secret").to_string(),
    )
}
async fn save(
    b: &mut Browser,
    id: &str,
    version: &str,
    redirects: &str,
    enabled: bool,
    mode: &str,
    confirmed: bool,
) -> (StatusCode, String) {
    let p = details(id);
    let csrf = b.token(&p).await;
    let mut fields = vec![
        ("csrf", csrf.as_str()),
        ("version", version),
        ("name", "Example Portal"),
        ("redirect_uris", redirects),
        ("approval_mode", mode),
    ];
    if enabled {
        fields.push(("enabled", "true"));
    }
    if confirmed {
        fields.push(("confirmed", "true"));
    }
    let (s, h, _) = b.request("POST", &p, &fields).await;
    (s, h)
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c01() {
    let (_f, mut b) = start("oidcc01").await;
    let (s, h, _) = b.request("GET", &list(), &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains("No applications yet"));
    assert!(h.contains("Register application"));
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c02() {
    let (_f, mut b) = start("oidcc02").await;
    let (id, _) = created(&mut b).await;
    let (s, h, _) = b.request("GET", &details(&id), &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains("Ask the user"));
    assert!(h.contains("Account identifier"));
    assert!(h.contains("Display name"));
    assert!(h.contains("Email address"));
    assert!(h.contains("<option value=\"user\" selected>Ask the user</option>"));
    for (id, expected) in [
        ("openid", true),
        ("profile", false),
        ("email", false),
        ("enabled", false),
    ] {
        let control = h
            .split(&format!("id=\"{id}\""))
            .nth(1)
            .unwrap()
            .split('>')
            .next()
            .unwrap();
        assert_eq!(control.contains("checked"), expected, "{id}");
    }
    let row:(bool,String,Vec<String>)=sqlx::query_as("SELECT enabled,approval_mode,allowed_scopes FROM bloc.oidc_client WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid").bind(REALM).bind(&id).fetch_one(&_f.admin).await.unwrap();
    assert_eq!(row, (false, "user".into(), vec!["openid".into()]));
    let csrf = b.token(&details(&id)).await;
    let (s, _, _) = b
        .request(
            "POST",
            &details(&id),
            &[
                ("csrf", &csrf),
                ("version", "1"),
                ("name", "Example Portal"),
                ("redirect_uris", "https://rp.example.test/callback"),
                ("approval_mode", "user"),
                ("profile", "true"),
            ],
        )
        .await;
    assert!(s.is_success() || s.is_redirection());
    let scopes: Vec<String> = sqlx::query_scalar(
        "SELECT allowed_scopes FROM bloc.oidc_client WHERE client_id=$1::text::uuid",
    )
    .bind(&id)
    .fetch_one(&_f.admin)
    .await
    .unwrap();
    assert!(scopes.contains(&"profile".to_owned()));
    assert!(!scopes.contains(&"email".to_owned()));
    let csrf = b.token(&details(&id)).await;
    let (s, _, _) = b
        .request(
            "POST",
            &details(&id),
            &[
                ("csrf", &csrf),
                ("version", "2"),
                ("name", "Example Portal"),
                ("redirect_uris", "https://rp.example.test/callback"),
                ("approval_mode", "user"),
                ("email", "true"),
            ],
        )
        .await;
    assert!(s.is_success() || s.is_redirection());
    let scopes: Vec<String> = sqlx::query_scalar(
        "SELECT allowed_scopes FROM bloc.oidc_client WHERE client_id=$1::text::uuid",
    )
    .bind(&id)
    .fetch_one(&_f.admin)
    .await
    .unwrap();
    assert!(scopes.contains(&"email".to_owned()));
    assert!(!scopes.contains(&"profile".to_owned()));
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c03() {
    let (f, mut b) = start("oidcc03").await;
    let (id, secret) = created(&mut b).await;
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT secret_digest FROM bloc.oidc_client WHERE client_id=$1::text::uuid",
    )
    .bind(&id)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(digest, bloc::request_security::digest(&secret));
    let (_, h, _) = b.request("GET", &details(&id), &[]).await;
    assert!(!h.contains(&secret));
    let csrf = b.token(&details(&id)).await;
    let (s, h, _) = b
        .request(
            "POST",
            &details(&id),
            &[("csrf", &csrf), ("version", "1"), ("action", "rotate")],
        )
        .await;
    assert_eq!(s, 200, "{h}");
    let replacement = value(&h, "client-secret").to_owned();
    assert_ne!(replacement, secret);
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT secret_digest FROM bloc.oidc_client WHERE client_id=$1::text::uuid",
    )
    .bind(&id)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(digest, bloc::request_security::digest(&replacement));
    let (_, h, _) = b.request("GET", &details(&id), &[]).await;
    assert!(!h.contains(&replacement));
    assert!(!h.contains(&secret));

    let other = common::realm::OTHER;
    create_realm(&mut b, other, "Other realm").await;
    for view in ["setup", "configuration.json"] {
        let path = format!("/admin/realms/{other}/applications/{id}/{view}");
        let (status, _, _) = b.request("GET", &path, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c04() {
    let (_f, mut b) = start("oidcc04").await;
    let (id, _) = created(&mut b).await;
    let (s, _) = save(
        &mut b,
        &id,
        "1",
        "https://rp.example.test/callback",
        true,
        "user",
        false,
    )
    .await;
    assert!(s.is_success() || s.is_redirection());
    let (s, h) = save(
        &mut b,
        &id,
        "1",
        "https://rp.example.test/callback",
        false,
        "user",
        false,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(h.to_lowercase().contains("reload"));
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c05() {
    let (_f, mut b) = start("oidcc05").await;
    let (s, _) = register(
        &mut b,
        "https://first.example.test/cb\nhttps://other.example.test/cb",
    )
    .await;
    assert_eq!(s, 422);
    let (id, _) = created(&mut b).await;
    let (s, _) = save(
        &mut b,
        &id,
        "1",
        "https://rp.example.test/callback",
        true,
        "user",
        false,
    )
    .await;
    assert!(s.is_success() || s.is_redirection());
    let (s, _) = save(
        &mut b,
        &id,
        "2",
        "https://rp.example.test/one\nhttps://rp.example.test/two",
        true,
        "user",
        false,
    )
    .await;
    assert!(s.is_success() || s.is_redirection());
    let (s, _) = save(
        &mut b,
        &id,
        "3",
        "https://different.example.test/callback",
        true,
        "user",
        false,
    )
    .await;
    assert_eq!(s, 422);
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c06() {
    let (f, mut b) = start("oidcc06").await;
    let (id, _) = created(&mut b).await;
    let (s, _) = save(
        &mut b,
        &id,
        "1",
        "https://rp.example.test/callback",
        true,
        "user",
        false,
    )
    .await;
    assert!(s.is_success() || s.is_redirection());
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())").bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,ARRAY['openid'],0)").bind(REALM).bind(USER).bind(&id).execute(&f.admin).await.unwrap();
    for (enabled, mode) in [(false, "user"), (true, "admin")] {
        let (s, h) = save(
            &mut b,
            &id,
            "2",
            "https://rp.example.test/callback",
            enabled,
            mode,
            false,
        )
        .await;
        assert_eq!(s, 200, "{h}");
        assert!(h.contains("Confirm application change"));
        assert!(h.contains("Example Portal"));
        assert!(h.contains("saved user approvals"));
        let cancel = h
            .split(">Cancel</a>")
            .next()
            .unwrap()
            .rsplit("<a ")
            .next()
            .unwrap();
        let href = cancel
            .split("href=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert_eq!(href, details(&id));
        let (cancel_status, h, _) = b.request("GET", href, &[]).await;
        assert_eq!(cancel_status, 200);
        assert!(h.contains("Example Portal"));
        assert!(h.contains("<option value=\"user\" selected>Ask the user</option>"));
        let state:(bool,String,Vec<String>)=sqlx::query_as("SELECT c.enabled,c.approval_mode,g.approved_scopes FROM bloc.oidc_client c JOIN bloc.oidc_consent g USING(realm_id,client_id) WHERE c.client_id=$1::text::uuid").bind(&id).fetch_one(&f.admin).await.unwrap();
        assert_eq!(state, (true, "user".into(), vec!["openid".into()]));
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c07() {
    let (f, mut admin) = start("oidcc07").await;
    let (id, _) = created(&mut admin).await;
    let mut b = realm_password_browser(&f).await;
    for path in [list(), details(&id)] {
        for hx in [false, true] {
            let headers = if hx {
                vec![("hx-request", "true")]
            } else {
                vec![]
            };
            for method in ["GET", "POST"] {
                let (s, h, _) = b
                    .request_headers(method, &path, &[("csrf", "invalid")], &headers)
                    .await;
                assert!(!s.is_success(), "{method} {path}: {h}");
                assert!(!h.contains("Example Portal"));
            }
        }
    }
}

fn authorization(client: &str, redirect: &str, scope: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", redirect),
            ("scope", scope),
            ("state", "request-state"),
            (
                "code_challenge",
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
            ),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    format!("/realms/{REALM}/oidc/authorize?{query}")
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c08() {
    let (f, mut b) = start("oidcc08").await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let other = common::realm::OTHER;
    create_realm(&mut b, other, "Other").await;
    sqlx::query("INSERT INTO bloc.oidc_client(realm_id,client_id,display_name,enabled,redirect_uris,sector_host,secret_digest) VALUES($1::text::uuid,$2::text::uuid,'Other',true,ARRAY['https://else.example.test/callback'],'else.example.test',decode(repeat('11',32),'hex'))")
        .bind(other).bind(&client).execute(&f.admin).await.unwrap();
    for (id, uri) in [
        ("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", callback),
        (client.as_str(), "https://else.example.test/callback"),
        (client.as_str(), "https://rp.example.test/other"),
        (client.as_str(), callback), // disabled
    ] {
        let (status, _, headers) = b
            .request("GET", &authorization(id, uri, "openid"), &[])
            .await;
        assert!(!status.is_redirection());
        assert!(!headers.contains_key("location"));
    }
    let (status, _) = save(&mut b, &client, "1", callback, true, "user", false).await;
    assert!(status.is_success() || status.is_redirection());
    let valid = format!("{}&prompt=none", authorization(&client, callback, "openid"));
    let (status, _, headers) = b.request("GET", &valid, &[]).await;
    assert!(status.is_redirection());
    let location = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(
        location.origin().ascii_serialization(),
        "https://rp.example.test"
    );
    assert_eq!(location.path(), "/callback");
    assert!(
        location
            .query_pairs()
            .any(|(k, v)| k == "error" && v == "login_required")
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c09() {
    let (_f, mut b) = start("oidcc09").await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "user", false).await;
    assert!(status.is_success() || status.is_redirection());
    let (status, _, headers) = b
        .request(
            "GET",
            &authorization(&client, callback, "openid email"),
            &[],
        )
        .await;
    assert!(status.is_redirection());
    let location = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(
        location.origin().ascii_serialization(),
        "https://rp.example.test"
    );
    assert_eq!(location.path(), "/callback");
    assert!(
        location
            .query_pairs()
            .any(|(k, v)| k == "error" && v == "invalid_scope")
    );
    assert!(
        location
            .query_pairs()
            .any(|(k, v)| k == "state" && v == "request-state")
    );
    assert!(!location.query_pairs().any(|(k, _)| k == "code"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c10() {
    let (f, mut b) = start("oidcc10").await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "admin", true).await;
    assert!(status.is_success() || status.is_redirection());
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, _) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let (status, _, headers) = b
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection());
    let location = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(
        location.origin().ascii_serialization(),
        "https://rp.example.test"
    );
    assert_eq!(location.path(), "/callback");
    let query: Vec<_> = location.query_pairs().collect();
    assert_eq!(query.iter().filter(|(k, _)| k == "code").count(), 1);
    assert!(
        query
            .iter()
            .any(|(k, v)| k == "iss" && v == &format!("https://bloc.example.test/realms/{REALM}"))
    );
    assert!(
        query
            .iter()
            .any(|(k, v)| k == "state" && v == "request-state")
    );
    assert!(!query.iter().any(|(k, _)| k == "error"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c11() {
    let (f, mut b) = start("oidcc11").await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "user", false).await;
    assert!(status.is_success() || status.is_redirection());
    let url = format!("{}&prompt=none", authorization(&client, callback, "openid"));
    let (status, _, headers) = b.request("GET", &url, &[]).await;
    assert!(status.is_redirection());
    let loc = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(
        loc.query_pairs()
            .any(|(k, v)| k == "error" && v == "login_required")
    );
    assert!(!loc.query_pairs().any(|(k, _)| k == "code"));

    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, _) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let (status, _, headers) = b.request("GET", &url, &[]).await;
    assert!(status.is_redirection());
    let loc = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(
        loc.query_pairs()
            .any(|(k, v)| k == "error" && v == "consent_required")
    );
    assert!(!loc.query_pairs().any(|(k, _)| k == "code"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c16() {
    let (f, mut b) = start("oidcc16").await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "user", false).await;
    assert!(status.is_success() || status.is_redirection());
    sqlx::query("UPDATE bloc.oidc_client SET allowed_scopes=ARRAY['openid','profile','email'] WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid")
        .bind(REALM).bind(&client).execute(&f.admin).await.unwrap();
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, _) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let (status, html, _) = b
        .request(
            "GET",
            &authorization(&client, callback, "openid profile email"),
            &[],
        )
        .await;
    assert_eq!(status, 200, "{html}");
    for expected in [
        "Allow Example Portal to sign you in?",
        "Requested information",
        "Account identifier",
        "Display name",
        "Email address",
        ">Allow</button>",
        ">Decline</button>",
    ] {
        assert!(html.contains(expected), "missing {expected}: {html}");
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c17() {
    let (f, mut b) = start("oidcc17").await;
    let (client, _) = created(&mut b).await;
    let (other, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    for id in [&client, &other] {
        let (status, _) = save(&mut b, id, "1", callback, true, "user", false).await;
        assert!(status.is_success() || status.is_redirection());
    }
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, _) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let path = authorization(&client, callback, "openid");
    let (status, html, _) = b.request("GET", &path, &[]).await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, _, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(status.is_redirection());
    let location = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(location.query_pairs().any(|(k, _)| k == "code"));
    let approved: Vec<String> = sqlx::query_scalar("SELECT approved_scopes FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
        .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert_eq!(approved, vec!["openid"]);
    let (status, _, headers) = b.request("GET", &path, &[]).await;
    assert!(status.is_redirection());
    assert!(
        url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .any(|(k, _)| k == "code")
    );
    let (status, html, _) = b
        .request("GET", &authorization(&other, callback, "openid"), &[])
        .await;
    assert_eq!(status, 200);
    assert!(html.contains("Requested information"));
}

async fn pending_consent(name: &str) -> (Fixture, Browser, String, String, String) {
    let (f, mut b) = start(name).await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "user", false).await;
    assert!(status.is_success() || status.is_redirection());
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, _) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let (status, html, _) = b
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    (f, b, client, action, csrf)
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c15() {
    let (f, mut b, client, action, csrf) = pending_consent("oidcc15").await;
    let cookie = format!("__Host-bloc-realm-{REALM}-oidc");
    let original = b.cookies[&cookie].clone();
    let session_cookie = format!("__Host-bloc-realm-{REALM}");
    let session = bloc::request_security::digest(&b.cookies[&session_cookie]);
    let browser = bloc::request_security::digest(&original);
    let interaction = action.rsplit('/').next().unwrap();
    let bypass = sqlx::query("SELECT outcome FROM bloc.oidc_finalize_consent($1::text::uuid,$2::text::uuid,$3,$4,NULL,'allow',$5)")
        .bind(REALM).bind(interaction).bind(session.as_slice()).bind(browser.as_slice()).bind([9u8;32].as_slice())
        .fetch_optional(&f.admin).await.unwrap();
    assert!(bypass.is_none());
    b.cookies
        .insert(cookie.clone(), bloc::request_security::encode(&[2; 32]));
    let (status, _, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(!status.is_redirection());
    assert!(!headers.contains_key("location"));
    b.cookies.insert(cookie, original);
    let (status, _, headers) = b.request("POST", &action, &[("decision", "allow")]).await;
    assert!(!status.is_redirection());
    assert!(!headers.contains_key("location"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
        .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert_eq!(count, 0);
    let (status, _, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(status.is_redirection());
    assert!(
        url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .any(|(k, _)| k == "code")
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c18() {
    let (f, mut b, client, _, _) = pending_consent("oidcc18").await;
    sqlx::query("UPDATE bloc.oidc_client SET allowed_scopes=ARRAY['openid','email'] WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid")
        .bind(REALM).bind(&client).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,ARRAY['openid'],0)")
        .bind(REALM).bind(USER).bind(&client).execute(&f.admin).await.unwrap();
    let callback = "https://rp.example.test/callback";
    let (status, html, _) = b
        .request(
            "GET",
            &authorization(&client, callback, "openid email"),
            &[],
        )
        .await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, _, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "decline")])
        .await;
    assert!(status.is_redirection());
    let loc = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(
        loc.query_pairs()
            .any(|(k, v)| k == "error" && v == "access_denied")
    );
    assert!(!loc.query_pairs().any(|(k, _)| k == "code"));
    let (status, _, headers) = b
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection());
    assert!(
        url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .any(|(k, _)| k == "code")
    );
    let approved: Vec<String> = sqlx::query_scalar("SELECT approved_scopes FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
        .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert_eq!(approved, vec!["openid"]);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c19() {
    let (f, mut b, client, _, _) = pending_consent("oidcc19").await;
    sqlx::query("UPDATE bloc.oidc_client SET approval_mode='admin',policy_version=policy_version+1 WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid")
        .bind(REALM).bind(&client).execute(&f.admin).await.unwrap();
    let request = format!(
        "{}&prompt=consent",
        authorization(&client, "https://rp.example.test/callback", "openid")
    );
    for (decision, expected) in [("decline", "access_denied"), ("allow", "code")] {
        let (status, html, _) = b.request("GET", &request, &[]).await;
        assert_eq!(status, 200, "{html}");
        assert!(html.contains("Requested information"));
        assert!(html.contains("Account identifier"));
        let action = html
            .split("<form method=\"post\" action=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let csrf = html
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let (status, _, headers) = b
            .request("POST", &action, &[("csrf", &csrf), ("decision", decision)])
            .await;
        assert!(status.is_redirection());
        let loc = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
        if decision == "decline" {
            assert!(
                loc.query_pairs()
                    .any(|(k, v)| k == "error" && v == expected)
            );
            assert!(!loc.query_pairs().any(|(k, _)| k == "code"));
        } else {
            assert!(loc.query_pairs().any(|(k, _)| k == expected));
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
        .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c24() {
    let (f, mut b, client, action, csrf) = pending_consent("oidcc24").await;
    sqlx::query("INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,ARRAY['openid'],0)")
        .bind(REALM).bind(USER).bind(&client).execute(&f.admin).await.unwrap();
    let revoke = format!("/realms/{REALM}/account/applications/{client}/revoke");
    let revoke_csrf = b.token(&revoke).await;
    let (status, html, _) = b
        .request(
            "POST",
            &revoke,
            &[("csrf", &revoke_csrf), ("confirmed", "true")],
        )
        .await;
    assert!(status.is_success() || status.is_redirection(), "{html}");
    let (status, html, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(!status.is_redirection(), "{html}");
    assert!(!headers.contains_key("location"));
    let (approved, epoch): (Vec<String>, i64) = sqlx::query_as("SELECT approved_scopes,revocation_epoch FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
        .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert!(approved.is_empty());
    assert_eq!(epoch, 1);
    let (status, html, _) = b
        .request(
            "GET",
            &authorization(&client, "https://rp.example.test/callback", "openid"),
            &[],
        )
        .await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Requested information"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c21() {
    let (f, mut b, client, _, _) = pending_consent("oidcc21").await;
    let (administrative, _) = created(&mut b).await;
    let (status, _) = save(
        &mut b,
        &administrative,
        "1",
        "https://rp.example.test/callback",
        true,
        "admin",
        true,
    )
    .await;
    assert!(status.is_success() || status.is_redirection());
    let (status, html, headers) = b
        .request(
            "GET",
            &authorization(
                &administrative,
                "https://rp.example.test/callback",
                "openid",
            ),
            &[],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    assert!(headers["location"].to_str().unwrap().contains("code="));
    let path = format!("/realms/{REALM}/account/applications");
    let (status, html, _) = b.request("GET", &path, &[]).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("No personal approvals"));
    sqlx::query("INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,ARRAY['openid'],0)")
        .bind(REALM).bind(USER).bind(&client).execute(&f.admin).await.unwrap();
    let (status, html, _) = b.request("GET", &path, &[]).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Example Portal"));
    assert!(html.contains("Account identifier"));
    assert!(html.contains("Revoke access"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c22() {
    let (f, mut b, client, _, _) = pending_consent("oidcc22").await;
    sqlx::query("INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,ARRAY['openid'],0)")
        .bind(REALM).bind(USER).bind(&client).execute(&f.admin).await.unwrap();
    let revoke = format!("/realms/{REALM}/account/applications/{client}/revoke");
    let (status, html, _) = b.request("GET", &revoke, &[]).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Revoke access for Example Portal?"));
    assert!(html.contains("The application will need your approval to retrieve data again."));
    assert!(html.contains("You stay signed in to this realm."));
    let cancel = html
        .split(">Cancel</a>")
        .next()
        .unwrap()
        .rsplit("<a ")
        .next()
        .unwrap()
        .split("href=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let (status, html, _) = b.request("GET", cancel, &[]).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Example Portal"));
    let csrf = b.token(&revoke).await;
    let (status, html, _) = b
        .request("POST", &revoke, &[("csrf", &csrf), ("confirmed", "true")])
        .await;
    assert!(status.is_success() || status.is_redirection(), "{html}");
    let (_, html, _) = b
        .request("GET", &format!("/realms/{REALM}/account/applications"), &[])
        .await;
    assert!(html.contains("No personal approvals"));
    let (status, _, _) = b
        .request("GET", &format!("/realms/{REALM}/account/profile"), &[])
        .await;
    assert_eq!(status, 200);
    let (scopes, epoch): (Vec<String>, i64) = sqlx::query_as("SELECT approved_scopes,revocation_epoch FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
        .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert!(scopes.is_empty());
    assert_eq!(epoch, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_authorize_shared_admission() {
    let (f, _) = start("oidcadmission").await;
    let config = bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_oidc_limits([1, 1, 1])
        .unwrap();
    let storage_a = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let storage_b = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let mut first = Browser::with_config(storage_a, config.clone()).await;
    let mut second = Browser::with_config(storage_b, config).await;
    let request = authorization(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "https://rp.example.test/callback",
        "openid",
    );
    let (status, _, _) = first.request("GET", &request, &[]).await;
    assert_ne!(status, 429);
    let (status, _, headers) = second.request("GET", &request, &[]).await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));
    let mut a = Browser::new(&f).await;
    let mut b = Browser::new(&f).await;
    let (path, body) = request.split_once('?').unwrap();
    for n in 0..22 {
        let client = if n % 2 == 0 { &mut a } else { &mut b };
        let headers = &[("x-forwarded-for", "192.0.2.75")];
        let (status, _, response) = if n % 2 == 0 {
            client.request_headers("GET", &request, &[], headers).await
        } else {
            client
                .request_encoded("POST", path, body.into(), headers)
                .await
        };
        assert_eq!(response["cache-control"], "no-store");
        if n < 20 {
            assert_eq!(status, 400);
        } else {
            assert_eq!(status, 429);
            assert!(
                (1..=60).contains(
                    &response["retry-after"]
                        .to_str()
                        .unwrap()
                        .parse::<u32>()
                        .unwrap()
                )
            );
        }
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c26() {
    let (f, mut b) = start("oidcc26").await;
    let issuer = format!("https://bloc.example.test/realms/{REALM}");
    let discovery = format!("/realms/{REALM}/.well-known/openid-configuration");
    let (status, body, _) = b.request("GET", &discovery, &[]).await;
    assert_eq!(status, 200, "{body}");
    let metadata: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(metadata["issuer"], issuer);
    for (field, suffix) in [
        ("authorization_endpoint", "authorize"),
        ("token_endpoint", "token"),
        ("jwks_uri", "jwks"),
        ("userinfo_endpoint", "userinfo"),
    ] {
        assert_eq!(metadata[field], format!("{issuer}/oidc/{suffix}"));
    }
    for (field, value) in [
        ("subject_types_supported", "pairwise"),
        ("id_token_signing_alg_values_supported", "RS256"),
        ("code_challenge_methods_supported", "S256"),
        (
            "token_endpoint_auth_methods_supported",
            "client_secret_basic",
        ),
    ] {
        assert!(
            metadata[field]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == value)
        );
    }
    let public = serde_json::json!({"kty":"RSA","kid":"alpha","alg":"RS256","use":"sig","e":"AQAB","n":"42jW4KBl26zzqHbIcaCRZuvGCZjc_tNOtYBSDtrD5SX6a_ze66Yt6AYgIueSFmpEvqxjzsrJY4aFfo7P-Rk9bviFtcpfo7q3GaJPd0-6s-j4oOAtZFx9tWCWWGaHSSmjGdeg1xPP3Dws_pI-xHJe1CYw5W3K9EYP9QSBiRvAlFWAT-7XYwTl8a3xR5sA_LE85Ez4wGKMLVbs1OtAtN08tIW7L_tkjOujK3V_CBDLO1SQNkleXt-2amCzYCkTbGDOhbTk3CBL25Mo5w2QJ3vCIcpUvZllUZoenN8TmG6YTFW7yHtKw5BMEnM8Yc_zMLy_lY-qhXQh6oJbBp-BCS2FCQ"});
    sqlx::query("INSERT INTO bloc.oidc_signing_key(realm_id,kid,public_jwk,private_fingerprint,status,published_at) VALUES($1::text::uuid,'alpha',$2::text::jsonb,decode(repeat('01',32),'hex'),'active',clock_timestamp())")
        .bind(REALM).bind(public.to_string()).execute(&f.admin).await.unwrap();
    let (status, body, _) = b
        .request("GET", &format!("/realms/{REALM}/oidc/jwks"), &[])
        .await;
    assert_eq!(status, 200, "{body}");
    let jwks: serde_json::Value = serde_json::from_str(&body).unwrap();
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0], public);
    for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        assert!(keys[0].get(private).is_none());
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_login_continuation() {
    let (f, mut b) = start("oidclogincont").await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "admin", true).await;
    assert!(status.is_success() || status.is_redirection());
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let (status, html, headers) = b
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, headers) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    let next = headers["location"].to_str().unwrap().to_string();
    let (status, html, headers) = b.request("GET", &next, &[]).await;
    assert!(status.is_redirection(), "{html}");
    let resume = headers["location"].to_str().unwrap().to_string();
    assert!(resume.starts_with(&format!("/realms/{REALM}/oidc/interaction/")));
    let (status, html, headers) = b.request("GET", &resume, &[]).await;
    assert!(status.is_redirection(), "{html}");
    let location = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(location.query_pairs().any(|(k, _)| k == "code"));
    let (status, _, headers) = b.request("GET", &resume, &[]).await;
    assert!(!status.is_redirection());
    assert!(!headers.contains_key("location"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_login_expiry() {
    let result = oidc_expiry_proof("oidcloginexpiry").await;
    assert!(!result.status.is_redirection());
    assert!(result.location.is_none());
}

struct ExpiryObservation {
    status: StatusCode,
    location: Option<String>,
    body: String,
    lifetime_seconds: i64,
    codes: i64,
}
async fn oidc_expiry_proof(name: &str) -> ExpiryObservation {
    let (f, mut b) = start(name).await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut b, &client, "1", callback, true, "admin", true).await;
    assert!(status.is_success() || status.is_redirection());
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())")
        .bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())")
        .bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let (status, _, _) = b
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection());
    sqlx::query("WITH t AS (SELECT clock_timestamp() AS now) UPDATE bloc.oidc_interaction SET created_at=t.now-interval '15 minutes', expires_at=t.now FROM t WHERE realm_id=$1::text::uuid AND status='pending'")
        .bind(REALM).execute(&f.admin).await.unwrap();
    let lifetime_seconds: i64 = sqlx::query_scalar("SELECT extract(epoch FROM expires_at-created_at)::bigint FROM bloc.oidc_interaction WHERE realm_id=$1::text::uuid AND status='pending'").bind(REALM).fetch_one(&f.admin).await.unwrap();
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, _, headers) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection());
    let next = headers["location"].to_str().unwrap().to_string();
    let (status, _, headers) = b.request("GET", &next, &[]).await;
    assert!(status.is_redirection());
    let resume = headers["location"].to_str().unwrap().to_string();
    assert!(resume.starts_with(&format!("/realms/{REALM}/oidc/interaction/")));
    let (status, html, headers) = b.request("GET", &resume, &[]).await;
    assert!(!status.is_redirection());
    assert!(!headers.contains_key("location"));
    assert!(html.contains("Start again from the application"));
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    ExpiryObservation {
        status,
        location: headers
            .get("location")
            .map(|h| h.to_str().unwrap().to_owned()),
        body: html,
        lifetime_seconds,
        codes,
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_prompt_login_fresh() {
    let (f, mut b, client, _, _) = pending_consent("oidcpromptlogin").await;
    sqlx::query("UPDATE bloc.oidc_client SET approval_mode='admin',policy_version=policy_version+1 WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid")
        .bind(REALM).bind(&client).execute(&f.admin).await.unwrap();
    let cookie = format!("__Host-bloc-realm-{REALM}");
    let old = bloc::request_security::digest(&b.cookies[&cookie]);
    let old_time: f64 = sqlx::query_scalar("SELECT extract(epoch FROM password_verified_at)::float8 FROM bloc.realm_user_session WHERE session_digest=$1")
        .bind(old.as_slice()).fetch_one(&f.admin).await.unwrap();
    let url = format!(
        "{}&prompt=login",
        authorization(&client, "https://rp.example.test/callback", "openid")
    );
    let (status, html, headers) = b.request("GET", &url, &[]).await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    let (status, _, headers) = b
        .request("GET", &format!("/realms/{REALM}/account"), &[])
        .await;
    assert!(status.is_redirection());
    assert!(
        !headers["location"]
            .to_str()
            .unwrap()
            .contains("/oidc/interaction/")
    );
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, _, headers) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection());
    let new = bloc::request_security::digest(&b.cookies[&cookie]);
    assert_ne!(old, new);
    let new_time: f64 = sqlx::query_scalar("SELECT extract(epoch FROM password_verified_at)::float8 FROM bloc.realm_user_session WHERE session_digest=$1")
        .bind(new.as_slice()).fetch_one(&f.admin).await.unwrap();
    assert!(new_time > old_time);
    let account = headers["location"].to_str().unwrap().to_string();
    let (status, html, headers) = b.request("GET", &account, &[]).await;
    assert!(status.is_redirection(), "{html}");
    let resume = headers["location"].to_str().unwrap().to_string();
    assert!(resume.contains("/oidc/interaction/"));
    let (status, html, headers) = b.request("GET", &resume, &[]).await;
    assert!(status.is_redirection(), "{html}");
    assert!(
        url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .any(|(k, _)| k == "code")
    );
}

#[path = "common/services.rs"]
pub mod service_fixture;

#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn browser_oidc_applications() {
    let f = Fixture::new("oidcbrowser").await;
    let services = service_fixture::services(&f, service_fixture::Logs::Discard).await;
    let python = std::env::var("BLOC_BROWSER_PYTHON").expect("explicit Playwright Python required");
    let spki = std::env::var("BLOC_TEST_SPKI").expect("explicit synthetic TLS SPKI required");
    let mut command = std::process::Command::new(python);
    command
        .args(["tests/support/oidc_applications_browser.py"])
        .env("BLOC_TEST_ORIGIN", "https://bloc.example.test:4443")
        .env("BLOC_TEST_SPKI", spki)
        .env("BLOC_TEST_BINARY", env!("CARGO_BIN_EXE_bloc"))
        .env(
            "BLOC_DATABASE_URL_FILE",
            services.directory.join("operator"),
        )
        .env("BLOC_DATABASE_CA_FILE", &f.ca);
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn enrolled_totp_browser(f: &Fixture, user: &str) -> Browser {
    use bloc::config::Config;
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit, Payload},
    };
    let dir = std::env::temp_dir().join(format!(
        "bloc-oidc-mfa-{}-{}",
        std::process::id(),
        f.database
    ));
    std::fs::create_dir_all(&dir).unwrap();
    f.mfa_service_keyring(&dir).await;
    let config = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_mfa_keyring(&dir.join("mfa-keyring"))
        .unwrap();
    let storage = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let public = Browser::with_config(storage, config).await;
    const KEY: &str = "77777777-7777-4777-8777-777777777777";
    const FACTOR: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    let installation: String =
        sqlx::query_scalar("SELECT security_id::text FROM bloc.installation")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    let mut envelope = b"BMFA\x01\x01".to_vec();
    envelope.extend_from_slice(uuid::Uuid::parse_str(KEY).unwrap().as_bytes());
    envelope.extend_from_slice(&[5; 24]);
    let mut aad = envelope.clone();
    for id in [&*installation, REALM, user] {
        aad.extend_from_slice(uuid::Uuid::parse_str(id).unwrap().as_bytes());
    }
    aad.push(1);
    aad.extend_from_slice(uuid::Uuid::parse_str(FACTOR).unwrap().as_bytes());
    aad.extend_from_slice(&1u16.to_be_bytes());
    let cipher = XChaCha20Poly1305::new_from_slice(&[17u8; 32]).unwrap();
    envelope.extend(
        cipher
            .encrypt(
                &XNonce::from([5; 24]),
                Payload {
                    msg: &[9u8; 20],
                    aad: &aad,
                },
            )
            .unwrap(),
    );
    sqlx::query("INSERT INTO bloc.realm_user_factor(id,realm_id,user_id,kind,label) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'totp','Authenticator')").bind(FACTOR).bind(REALM).bind(user).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.mfa_encrypted_payload(id,realm_id,user_id,purpose,encryption_key_id,encrypted_payload) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,1,$4::text::uuid,$5)").bind(FACTOR).bind(REALM).bind(user).bind(KEY).bind(envelope).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_totp_factor(factor_id,realm_id,user_id,last_accepted_step) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,12345)").bind(FACTOR).bind(REALM).bind(user).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_mfa_state(realm_id,user_id) VALUES($1::text::uuid,$2::text::uuid) ON CONFLICT DO NOTHING").bind(REALM).bind(user).execute(&f.admin).await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    public
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c13() {
    let (f, mut admin) = start("oidcmfa13").await;
    let (client, _) = created(&mut admin).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut admin, &client, "1", callback, true, "admin", true).await;
    assert!(status.is_success() || status.is_redirection());
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())").bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())").bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let mut public = enrolled_totp_browser(&f, USER).await;
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required' WHERE realm_id=$1::text::uuid").bind(REALM).execute(&f.admin).await.unwrap();
    let (status, html, headers) = public
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    let login = format!("/realms/{REALM}/login");
    let csrf = public.token(&login).await;
    let (status, html, headers) = public
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/mfa"));
    assert!(
        !public
            .cookies
            .contains_key(&format!("__Host-bloc-realm-{REALM}"))
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let csrf = public.token(&format!("/realms/{REALM}/mfa")).await;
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
    let (status, html, headers) = public
        .request(
            "POST",
            &format!("/realms/{REALM}/mfa/verify"),
            &[("csrf", &csrf), ("method", "totp"), ("code", &code)],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/account"));
    let (status, html, headers) = public
        .request("GET", &format!("/realms/{REALM}/account"), &[])
        .await;
    assert!(status.is_redirection(), "{html}");
    let resume = headers["location"].to_str().unwrap().to_string();
    assert!(resume.contains("/oidc/interaction/"));
    let (status, html, headers) = public.request("GET", &resume, &[]).await;
    assert!(status.is_redirection(), "{html}");
    assert!(
        url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .any(|(k, _)| k == "code")
    );
    let (status, _, headers) = public.request("GET", &resume, &[]).await;
    assert!(!status.is_redirection());
    assert!(!headers.contains_key("location"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 1);
    // A recovery-code flow is not a full realm session and cannot issue a code.
    use sha2::{Digest, Sha256};
    let generation: String = sqlx::query_scalar("INSERT INTO bloc.realm_mfa_recovery_generation(realm_id,user_id,acknowledged_at) VALUES($1::text::uuid,$2::text::uuid,clock_timestamp()) RETURNING id::text")
        .bind(REALM).bind(USER).fetch_one(&f.admin).await.unwrap();
    let recovery = "A".repeat(26);
    let mut digest = Sha256::new();
    digest.update(b"bloc:mfa:recovery-code:v1");
    for id in [REALM, USER, &generation] {
        digest.update(uuid::Uuid::parse_str(id).unwrap().as_bytes());
    }
    digest.update(recovery.as_bytes());
    sqlx::query("INSERT INTO bloc.realm_mfa_recovery_code(generation_id,ordinal,code_digest) VALUES($1::text::uuid,1,$2)")
        .bind(&generation).bind(digest.finalize().to_vec()).execute(&f.admin).await.unwrap();
    public.cookies.remove(&format!("__Host-bloc-realm-{REALM}"));
    let (status, html, _) = public
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection(), "{html}");
    let csrf = public.token(&login).await;
    let (status, html, headers) = public
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/mfa"));
    let recovery_path = format!("/realms/{REALM}/mfa/recovery-code");
    let csrf = public.token(&recovery_path).await;
    let (status, html, _) = public
        .request(
            "POST",
            &recovery_path,
            &[("csrf", &csrf), ("code", &recovery)],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    assert!(
        !public
            .cookies
            .contains_key(&format!("__Host-bloc-realm-{REALM}"))
    );
    let interaction: String = sqlx::query_scalar("SELECT id::text FROM bloc.oidc_interaction WHERE status='pending' ORDER BY created_at DESC LIMIT 1").fetch_one(&f.admin).await.unwrap();
    let (status, _, headers) = public
        .request(
            "GET",
            &format!("/realms/{REALM}/oidc/interaction/{interaction}"),
            &[],
        )
        .await;
    assert!(
        !status.is_redirection()
            || !headers
                .get("location")
                .is_some_and(|v| v.to_str().unwrap_or_default().contains("code="))
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c33() {
    let (f, mut admin) = start("oidckey33").await;
    let operator = f.pool("operator_user").await;
    let key = |kid: &str| {
        serde_json::json!({"kty":"RSA","kid":kid,"alg":"RS256","use":"sig","e":"AQAB","n":"42jW4KBl26zzqHbIcaCRZuvGCZjc_tNOtYBSDtrD5SX6a_ze66Yt6AYgIueSFmpEvqxjzsrJY4aFfo7P-Rk9bviFtcpfo7q3GaJPd0-6s-j4oOAtZFx9tWCWWGaHSSmjGdeg1xPP3Dws_pI-xHJe1CYw5W3K9EYP9QSBiRvAlFWAT-7XYwTl8a3xR5sA_LE85Ez4wGKMLVbs1OtAtN08tIW7L_tkjOujK3V_CBDLO1SQNkleXt-2amCzYCkTbGDOhbTk3CBL25Mo5w2QJ3vCIcpUvZllUZoenN8TmG6YTFW7yHtKw5BMEnM8Yc_zMLy_lY-qhXQh6oJbBp-BCS2FCQ"}).to_string()
    };
    let change = |operation: &'static str,
                  kid: &'static str,
                  jwk: String,
                  generation: i64,
                  confirmed: bool| {
        let op = operator.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT bloc.oidc_signing_change($1::text::uuid,$2,$3,$4::text::jsonb,$5,$6,decode(repeat('42',32),'hex'))",
            )
            .bind(REALM)
            .bind(operation)
            .bind(kid)
            .bind(jwk)
            .bind(generation)
            .bind(confirmed)
            .fetch_one(&op)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        change("initialize", "first", key("first"), 0, true).await,
        "ok"
    );
    assert_eq!(change("stage", "next", key("next"), 1, false).await, "ok");
    let (status, body, _) = admin
        .request("GET", &format!("/realms/{REALM}/oidc/jwks"), &[])
        .await;
    assert_eq!(status, 200);
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    let kids: Vec<_> = doc["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["kid"].as_str().unwrap())
        .collect();
    assert!(kids.contains(&"first") && kids.contains(&"next"));
    assert_ne!(change("activate", "next", key("next"), 1, true).await, "ok");
    sqlx::query("UPDATE bloc.oidc_signing_key SET published_at=clock_timestamp()-interval '121 seconds' WHERE realm_id=$1::text::uuid AND kid='next'").bind(REALM).execute(&f.admin).await.unwrap();
    assert_ne!(
        change("activate", "next", key("next"), 1, false).await,
        "ok"
    );
    assert_ne!(change("activate", "next", key("next"), 2, true).await, "ok");
    assert_eq!(change("activate", "next", key("next"), 1, true).await, "ok");
    let (active,generation):(String,i64)=sqlx::query_as("SELECT active_kid,generation FROM bloc.oidc_signing_authority WHERE realm_id=$1::text::uuid").bind(REALM).fetch_one(&f.admin).await.unwrap();
    assert_eq!((active, generation), ("next".into(), 2));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c14() {
    use bloc::config::Config;
    let (f, mut admin) = start("oidccancel14").await;
    let (client, _) = created(&mut admin).await;
    let callback = "https://rp.example.test/callback";
    let (status, _) = save(&mut admin, &client, "1", callback, true, "admin", true).await;
    assert!(status.is_success() || status.is_redirection());
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())").bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())").bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required' WHERE realm_id=$1::text::uuid").bind(REALM).execute(&f.admin).await.unwrap();
    let dir = std::env::temp_dir().join(format!(
        "bloc-oidc-cancel-{}-{}",
        std::process::id(),
        f.database
    ));
    std::fs::create_dir_all(&dir).unwrap();
    f.mfa_service_keyring(&dir).await;
    let config = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_mfa_keyring(&dir.join("mfa-keyring"))
        .unwrap();
    let storage = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let mut public = Browser::with_config(storage, config).await;
    let (status, _, _) = public
        .request("GET", &authorization(&client, callback, "openid"), &[])
        .await;
    assert!(status.is_redirection());
    let login = format!("/realms/{REALM}/login");
    let csrf = public.token(&login).await;
    let (status, html, headers) = public
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/mfa"));
    let (page_status, _, page_headers) = public
        .request("GET", &format!("/realms/{REALM}/mfa"), &[])
        .await;
    assert_eq!(page_status, 200);
    assert!(
        page_headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("form-action 'self' https://rp.example.test")
    );
    let csrf = public.token(&format!("/realms/{REALM}/mfa")).await;
    let (status, html, headers) = public
        .request(
            "POST",
            &format!("/realms/{REALM}/mfa/cancel"),
            &[("csrf", &csrf)],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    let redirect = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(redirect.as_str().split('?').next().unwrap(), callback);
    assert!(
        redirect
            .query_pairs()
            .any(|(k, v)| k == "error" && v == "access_denied")
    );
    assert!(!redirect.query_pairs().any(|(k, _)| k == "code"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let _ = std::fs::remove_dir_all(dir);
    let expired = oidc_expiry_proof("oidcexpiry14").await;
    assert_eq!(expired.lifetime_seconds, 900);
    assert!(!expired.status.is_redirection());
    assert_eq!(expired.location, None);
    assert!(expired.body.contains("Start again from the application"));
    assert_eq!(expired.codes, 0);
}

struct TokenFixture {
    f: Fixture,
    b: Browser,
    client: String,
    secret: String,
    callback: String,
    verifier: String,
    code: String,
    dir: std::path::PathBuf,
    public: std::path::PathBuf,
}
async fn token_fixture(name: &str, scope: &str) -> TokenFixture {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let (f, mut b) = start(name).await;
    let (client, _) = created(&mut b).await;
    let callback = "https://rp.example.test/callback";
    assert_eq!(
        save(&mut b, &client, "1", callback, true, "admin", true)
            .await
            .0,
        StatusCode::SEE_OTHER
    );
    let secret = "secret:+ with% chars";
    sqlx::query("UPDATE bloc.oidc_client SET secret_digest=$1 WHERE realm_id=$2::text::uuid AND client_id=$3::text::uuid").bind(bloc::request_security::digest(secret).as_slice()).bind(REALM).bind(&client).execute(&f.admin).await.unwrap();
    let hash = bloc::credentials::PasswordWorker::new()
        .hash("a synthetic password".into())
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.realm_user(id,realm_id,email,created_at,updated_at) VALUES($1::text::uuid,$2::text::uuid,'alice@example.test',clock_timestamp(),clock_timestamp())").bind(USER).bind(REALM).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_credential(realm_id,user_id,password_hash,credential_version,password_changed_at) VALUES($1::text::uuid,$2::text::uuid,$3,1,clock_timestamp())").bind(REALM).bind(USER).bind(hash).execute(&f.admin).await.unwrap();
    let dir = std::env::temp_dir().join(format!(
        "bloc-oidc-sign-{}-{}",
        std::process::id(),
        f.database
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key.pem");
    let public = dir.join("public.pem");
    let result = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
        ])
        .arg(&key)
        .output()
        .unwrap();
    assert!(result.status.success());
    let result = std::process::Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&key)
        .args(["-pubout", "-out"])
        .arg(&public)
        .output()
        .unwrap();
    assert!(result.status.success());
    let result = std::process::Command::new("openssl")
        .args(["rsa", "-in"])
        .arg(&key)
        .args(["-noout", "-modulus"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let hex = String::from_utf8(result.stdout).unwrap();
    let hex = hex.trim().strip_prefix("Modulus=").unwrap();
    let n: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let jwk = serde_json::json!({"kty":"RSA","kid":"first","alg":"RS256","use":"sig","e":"AQAB","n":URL_SAFE_NO_PAD.encode(n)});
    sqlx::query("INSERT INTO bloc.oidc_signing_key(realm_id,kid,public_jwk,private_fingerprint,status,published_at) VALUES($1::text::uuid,'first',$2::text::jsonb,$3,'active',clock_timestamp())").bind(REALM).bind(jwk.to_string()).bind(bloc::request_security::digest(&std::fs::read_to_string(&key).unwrap()).as_slice()).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.oidc_signing_authority(realm_id,active_kid,generation,issuance_enabled) VALUES($1::text::uuid,'first',1,true)").bind(REALM).execute(&f.admin).await.unwrap();
    let keys = serde_json::json!({"format_version":1,"keys":[{"realm_id":REALM,"kid":"first","private_key_pem":std::fs::read_to_string(&key).unwrap()}]});
    let keyring = dir.join("keyring.json");
    std::fs::write(&keyring, keys.to_string()).unwrap();
    let config = bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_oidc_keyring(&keyring)
        .unwrap();
    let storage = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    b.app = Browser::with_config(storage, config).await.app;
    if scope != "openid" {
        sqlx::query("UPDATE bloc.oidc_client SET allowed_scopes=ARRAY['openid','profile','email'] WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid").bind(REALM).bind(&client).execute(&f.admin).await.unwrap();
        sqlx::query("UPDATE bloc.realm_user SET display_name='Alice' WHERE realm_id=$1::text::uuid AND id=$2::text::uuid").bind(REALM).bind(USER).execute(&f.admin).await.unwrap();
    }
    let login = format!("/realms/{REALM}/login");
    let csrf = b.token(&login).await;
    let (status, html, _) = b
        .request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let verifier = "a".repeat(43);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let url = format!(
        "{}&nonce=synthetic-nonce",
        authorization(&client, callback, scope)
            .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge)
    );
    let (status, html, headers) = b.request("GET", &url, &[]).await;
    assert!(status.is_redirection(), "{html}");
    let redirect = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    TokenFixture {
        f,
        b,
        client,
        secret: secret.to_owned(),
        callback: callback.to_owned(),
        verifier,
        code,
        dir,
        public,
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c27() {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    let TokenFixture {
        f: _f,
        mut b,
        client,
        secret,
        callback,
        verifier,
        code,
        dir,
        public,
    } = token_fixture("oidctoken27", "openid").await;
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_string()
    };
    let basic = STANDARD.encode(format!("{}:{}", form(&client), form(&secret)));
    let (status, body, _) = b
        .request_headers(
            "POST",
            &format!("/realms/{REALM}/oidc/token"),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &callback),
                ("code_verifier", &verifier),
            ],
            &[("authorization", &format!("Basic {basic}"))],
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let data: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(data["token_type"], "Bearer");
    assert!(data["access_token"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(data["expires_in"], 300);
    let jwt = data["id_token"].as_str().unwrap();
    let pieces: Vec<_> = jwt.split('.').collect();
    assert_eq!(pieces.len(), 3);
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(pieces[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["kid"], "first");
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(pieces[1]).unwrap()).unwrap();
    assert_eq!(
        claims["iss"],
        format!("https://bloc.example.test/realms/{REALM}")
    );
    assert_eq!(claims["aud"], client);
    assert_eq!(claims["nonce"], "synthetic-nonce");
    assert!(uuid::Uuid::parse_str(claims["sub"].as_str().unwrap()).is_ok());
    assert!(claims["iat"].as_i64().is_some());
    assert!(claims["exp"].as_i64().unwrap() > claims["iat"].as_i64().unwrap());
    std::fs::write(dir.join("signed"), format!("{}.{}", pieces[0], pieces[1])).unwrap();
    std::fs::write(
        dir.join("signature"),
        URL_SAFE_NO_PAD.decode(pieces[2]).unwrap(),
    )
    .unwrap();
    let verify = std::process::Command::new("openssl")
        .args(["dgst", "-sha256", "-verify"])
        .arg(&public)
        .arg("-signature")
        .arg(dir.join("signature"))
        .arg(dir.join("signed"))
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c20() {
    let (f, mut b, client, _, _) = pending_consent("oidcc20").await;
    let callback = "https://rp.example.test/callback";
    let details = details(&client);
    let change = |version: &'static str, allow_email: bool, csrf: String| {
        let mut fields = vec![
            ("csrf", csrf),
            ("version", version.to_string()),
            ("name", "Example Portal".to_string()),
            ("redirect_uris", callback.to_string()),
            ("approval_mode", "user".to_string()),
            ("enabled", "true".to_string()),
        ];
        if allow_email {
            fields.push(("email", "true".to_string()));
        }
        fields
    };
    let csrf = b.token(&details).await;
    let fields = change("2", true, csrf);
    let pairs: Vec<_> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (status, html, _) = b.request("POST", &details, &pairs).await;
    assert!(status.is_success() || status.is_redirection(), "{html}");
    let auth = authorization(&client, callback, "openid email");
    let (status, html, _) = b.request("GET", &auth, &[]).await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, _, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(status.is_redirection());
    assert!(
        url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .any(|(k, _)| k == "code")
    );
    let scopes:Vec<String>=sqlx::query_scalar("SELECT approved_scopes FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid").bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert!(scopes.iter().any(|s| s == "email"));
    for (version, enabled) in [("3", false), ("4", true)] {
        let csrf = b.token(&details).await;
        let fields = change(version, enabled, csrf);
        let pairs: Vec<_> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (status, html, _) = b.request("POST", &details, &pairs).await;
        assert!(status.is_success() || status.is_redirection(), "{html}");
    }
    let scopes:Vec<String>=sqlx::query_scalar("SELECT approved_scopes FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid").bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert!(!scopes.iter().any(|s| s == "email"));
    let (status, html, headers) = b.request("GET", &auth, &[]).await;
    assert_eq!(status, 200, "{html}");
    assert!(!headers.contains_key("location"));
    assert!(html.contains("Email address"));
    assert!(html.contains("Requested information"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c25_approval_forms() {
    for (name, enabled, mode) in [
        ("oidcc25disable", false, "user"),
        ("oidcc25mode", true, "admin"),
    ] {
        let (f, mut b, client, action, csrf) = pending_consent(name).await;
        sqlx::query("INSERT INTO bloc.oidc_consent(realm_id,user_id,client_id,approved_scopes,revocation_epoch) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,ARRAY['openid'],0)")
            .bind(REALM).bind(USER).bind(&client).execute(&f.admin).await.unwrap();
        let callback = "https://rp.example.test/callback";
        let (status, html) = save(&mut b, &client, "2", callback, enabled, mode, true).await;
        assert!(status.is_success() || status.is_redirection(), "{html}");
        let grant:Vec<String>=sqlx::query_scalar("SELECT approved_scopes FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid")
            .bind(REALM).bind(USER).bind(&client).fetch_one(&f.admin).await.unwrap();
        assert!(grant.is_empty());
        let (status, _, headers) = b
            .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
            .await;
        assert!(
            !status.is_redirection()
                || !headers
                    .get("location")
                    .is_some_and(|v| v.to_str().unwrap_or_default().contains("code="))
        );
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_authorization_code")
            .fetch_one(&f.admin)
            .await
            .unwrap();
        assert_eq!(count, 0);
        let (status, html) = save(&mut b, &client, "3", callback, true, "user", true).await;
        assert!(status.is_success() || status.is_redirection(), "{html}");
        let (status, html, headers) = b
            .request("GET", &authorization(&client, callback, "openid"), &[])
            .await;
        assert_eq!(status, 200, "{html}");
        assert!(!headers.contains_key("location"));
        assert!(html.contains("Requested information"));
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c39() {
    let (f, mut b, client, action, csrf) = pending_consent("oidcc39").await;
    let policy_before:i64=sqlx::query_scalar("SELECT policy_version FROM bloc.oidc_client WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid").bind(REALM).bind(&client).fetch_one(&f.admin).await.unwrap();
    let settings = details(&client);
    let rotate_csrf = b.token(&settings).await;
    let (status, html, _) = b
        .request(
            "POST",
            &settings,
            &[
                ("csrf", &rotate_csrf),
                ("version", "2"),
                ("action", "rotate"),
            ],
        )
        .await;
    assert_eq!(status, 200, "{html}");
    assert!(!value(&html, "client-secret").is_empty());
    let policy_after:i64=sqlx::query_scalar("SELECT policy_version FROM bloc.oidc_client WHERE realm_id=$1::text::uuid AND client_id=$2::text::uuid").bind(REALM).bind(&client).fetch_one(&f.admin).await.unwrap();
    assert_eq!(policy_after, policy_before);
    let (status, html, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(status.is_redirection(), "{html}");
    let callback = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(
        callback.origin().ascii_serialization(),
        "https://rp.example.test"
    );
    assert_eq!(callback.path(), "/callback");
    assert_eq!(
        callback.query_pairs().filter(|(k, _)| k == "code").count(),
        1
    );
}

struct AuditObservation {
    events: Vec<(String, String)>,
    sensitive: Vec<(&'static str, String)>,
}
async fn oidc_c37_audit_proof(name: &str) -> AuditObservation {
    let (f, mut b, client, action, csrf) = pending_consent(name).await;
    let settings = details(&client);
    let rotate_csrf = b.token(&settings).await;
    let (status, html, _) = b
        .request(
            "POST",
            &settings,
            &[
                ("csrf", &rotate_csrf),
                ("version", "2"),
                ("action", "rotate"),
            ],
        )
        .await;
    assert_eq!(status, 200, "{html}");
    let secret = value(&html, "client-secret").to_string();
    let session = b.cookies[&format!("__Host-bloc-realm-{REALM}")].clone();
    let (status, html, headers) = b
        .request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
        .await;
    assert!(status.is_redirection(), "{html}");
    let callback = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let code = callback
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let revoke = format!("/realms/{REALM}/account/applications/{client}/revoke");
    let token = b.token(&revoke).await;
    let (status, html, _) = b
        .request("POST", &revoke, &[("csrf", &token), ("confirmed", "true")])
        .await;
    assert!(status.is_redirection(), "{html}");
    let operator = f.pool("operator_user").await;
    let key = |kid: &str| {
        serde_json::json!({"kty":"RSA","kid":kid,"alg":"RS256","use":"sig","e":"AQAB","n":"x".repeat(342)}).to_string()
    };
    for (op, kid, generation, confirmed) in [
        ("initialize", "first", 0, true),
        ("stage", "next", 1, false),
    ] {
        let out: String = sqlx::query_scalar(
            "SELECT bloc.oidc_signing_change($1::text::uuid,$2,$3,$4::text::jsonb,$5,$6,decode(repeat('42',32),'hex'))",
        )
        .bind(REALM)
        .bind(op)
        .bind(kid)
        .bind(key(kid))
        .bind(generation)
        .bind(confirmed)
        .fetch_one(&operator)
        .await
        .unwrap();
        assert_eq!(out, "ok");
    }
    let events:Vec<(String,String)>=sqlx::query_as("SELECT action,to_jsonb(e)::text FROM bloc.security_audit_event e WHERE action LIKE 'oidc_%' ORDER BY occurred_at,id").fetch_all(&f.admin).await.unwrap();
    let required = [
        "oidc_client_create",
        "oidc_client_update",
        "oidc_client_rotate",
        "oidc_consent",
        "oidc_revoke",
        "oidc_signing_initialize",
        "oidc_signing_stage",
    ];
    for action in required {
        assert!(events.iter().any(|(a, _)| a == action), "missing {action}");
    }
    let sensitive = vec![
        ("client_secret", secret),
        ("cookie", session),
        ("csrf", csrf),
        ("csrf", rotate_csrf),
        ("csrf", token),
        ("code", code),
        ("password", "a synthetic password".into()),
        ("callback", callback.as_str().to_owned()),
    ];
    for (_, event) in &events {
        assert!(event.len() < 2048, "audit event exceeds bounded schema");
        for (_, sensitive) in &sensitive {
            assert!(
                !event.contains(sensitive.as_str()),
                "audit contains sensitive value"
            );
        }
    }
    AuditObservation { events, sensitive }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c37_audit_partial() {
    let result = oidc_c37_audit_proof("oidcauditpartial").await;
    assert!(
        result
            .events
            .iter()
            .any(|(action, _)| action == "oidc_consent")
    );
}

async fn exchange_fixture(t: &mut TokenFixture) -> (StatusCode, String) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let basic = STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)));
    let (status, body, _) =
        t.b.request_headers(
            "POST",
            &format!("/realms/{REALM}/oidc/token"),
            &[
                ("grant_type", "authorization_code"),
                ("code", &t.code),
                ("redirect_uri", &t.callback),
                ("code_verifier", &t.verifier),
            ],
            &[("authorization", &format!("Basic {basic}"))],
        )
        .await;
    (status, body)
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c30() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    for (name, scope) in [
        ("oidcuserinfo30a", "openid"),
        ("oidcuserinfo30b", "openid profile email"),
    ] {
        let mut t = token_fixture(name, scope).await;
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 200, "{body}");
        let data: serde_json::Value = serde_json::from_str(&body).unwrap();
        let jwt = data["id_token"].as_str().unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        let token = data["access_token"].as_str().unwrap();
        let (status, body, _) =
            t.b.request_headers(
                "GET",
                &format!("/realms/{REALM}/oidc/userinfo"),
                &[],
                &[("authorization", &format!("Bearer {token}"))],
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let info: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(info["sub"], claims["sub"]);
        let path = format!("/realms/{REALM}/oidc/userinfo");
        let (status, posted, _) =
            t.b.request_headers(
                "POST",
                &path,
                &[],
                &[("authorization", &format!("Bearer {token}"))],
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&posted).unwrap(),
            info
        );
        let (status, rejected, _) = t.b.request("POST", &path, &[("access_token", token)]).await;
        assert_eq!(status, 401);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rejected).unwrap()["error"],
            "invalid_token"
        );
        if scope == "openid" {
            assert!(info.get("name").is_none());
            assert!(info.get("email").is_none());
            assert!(info.get("email_verified").is_none());
        } else {
            assert_eq!(info["name"], "Alice");
            assert_eq!(info["email"], "alice@example.test");
            assert_eq!(info["email_verified"], false);
            sqlx::query("UPDATE bloc.realm_user SET display_name=NULL WHERE realm_id=$1::text::uuid AND id=$2::text::uuid").bind(REALM).bind(USER).execute(&t.f.admin).await.unwrap();
            let (status, body, _) =
                t.b.request_headers(
                    "GET",
                    &format!("/realms/{REALM}/oidc/userinfo"),
                    &[],
                    &[("authorization", &format!("Bearer {token}"))],
                )
                .await;
            assert_eq!(status, 200, "{body}");
            let info: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(info.get("name").is_none());
        }
        // A code request without a nonce still requires the exact S256 verifier.
        use sha2::{Digest, Sha256};
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
        let request = authorization(&t.client, &t.callback, scope)
            .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
        let (status, _, headers) = authorization_entry(&mut t.b, "POST", &request).await;
        assert_eq!(status, 303);
        let callback = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
        t.code = callback
            .query_pairs()
            .find(|(name, _)| name == "code")
            .unwrap()
            .1
            .into_owned();
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 200);
        let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = issued["id_token"].as_str().unwrap();
        let no_nonce: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(id.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(no_nonce.get("nonce").is_none());
        assert_eq!(no_nonce["sub"], info["sub"]);
        let _ = std::fs::remove_dir_all(t.dir);
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c31() {
    for scenario in ["expired", "session", "invalid"] {
        let mut t =
            token_fixture(&format!("oidcinvalid31{scenario}"), "openid profile email").await;
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 200, "{body}");
        let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token = issued["access_token"].as_str().unwrap().to_string();
        if scenario == "expired" {
            sqlx::query("UPDATE bloc.oidc_access_token SET issued_at=statement_timestamp()-interval '301 seconds',expires_at=statement_timestamp()-interval '1 second' WHERE token_digest=$1").bind(bloc::request_security::digest(&token).as_slice()).execute(&t.f.admin).await.unwrap();
        }
        if scenario == "session" {
            let profile = format!("/realms/{REALM}/account/profile");
            let csrf = t.b.token(&profile).await;
            let (status, html, _) =
                t.b.request(
                    "POST",
                    &format!("/realms/{REALM}/logout"),
                    &[("csrf", &csrf)],
                )
                .await;
            assert!(status.is_redirection(), "{html}");
        }
        let bearer = if scenario == "invalid" {
            "not-a-token"
        } else {
            &token
        };
        let (status, body, headers) =
            t.b.request_headers(
                "GET",
                &format!("/realms/{REALM}/oidc/userinfo"),
                &[],
                &[("authorization", &format!("Bearer {bearer}"))],
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(
            headers["www-authenticate"]
                .to_str()
                .unwrap()
                .contains("invalid_token")
        );
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["error"], "invalid_token");
        for claim in ["sub", "name", "email", "email_verified"] {
            assert!(value.get(claim).is_none());
        }
        let _ = std::fs::remove_dir_all(t.dir);
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c29() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let t = token_fixture("oidcrace29", "openid").await;
    let services = service_fixture::services_with_oidc(
        &t.f,
        service_fixture::Logs::Discard,
        &t.dir.join("keyring.json"),
    )
    .await;
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)))
    );
    let path = format!("/realms/{REALM}/oidc/token");
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", t.code.as_str()),
        ("redirect_uri", t.callback.as_str()),
        ("code_verifier", t.verifier.as_str()),
    ];
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let (path2, auth2, body2) = (path.clone(), auth.clone(), body.clone());
    let (one, two) = tokio::join!(
        tokio::task::spawn_blocking(move || oidc_wire(31001, "POST", &path2, &auth2, &body2)),
        tokio::task::spawn_blocking({
            let (p, a, b) = (path.clone(), auth.clone(), body.clone());
            move || oidc_wire(31002, "POST", &p, &a, &b)
        })
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    let mut statuses = [
        one[9..12].parse::<u16>().unwrap(),
        two[9..12].parse::<u16>().unwrap(),
    ];
    statuses.sort();
    assert_eq!(statuses, [200, 400]);
    let denied = if one.starts_with("HTTP/1.1 400") {
        one
    } else {
        two
    };
    let denied: serde_json::Value =
        serde_json::from_str(denied.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(denied["error"], "invalid_grant");
    let retry = oidc_wire(31002, "POST", &path, &auth, &body);
    assert!(retry.starts_with("HTTP/1.1 400"));
    let retry: serde_json::Value =
        serde_json::from_str(retry.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(retry["error"], "invalid_grant");
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c28() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut t = token_fixture("oidcnegative28", "openid").await;
    let (other, other_secret) = created(&mut t.b).await;
    let other_realm = common::realm::OTHER;
    create_realm(&mut t.b, other_realm, "Other").await;
    sqlx::query("INSERT INTO bloc.oidc_client(realm_id,client_id,display_name,enabled,approval_mode,allowed_scopes,redirect_uris,sector_host,secret_digest) VALUES($1::text::uuid,$2::text::uuid,'Other',true,'admin',ARRAY['openid'],ARRAY[$3],'rp.example.test',$4)")
      .bind(other_realm).bind(&t.client).bind(&t.callback).bind(bloc::request_security::digest(&t.secret).as_slice()).execute(&t.f.admin).await.unwrap();
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let credential = |id: &str, secret: &str| {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", form(id), form(secret)))
        )
    };
    let correct = credential(&t.client, &t.secret);
    let wrong = credential(&t.client, "wrong secret");
    let otherauth = credential(&other, &other_secret);
    let path = format!("/realms/{REALM}/oidc/token");
    let otherpath = format!("/realms/{other_realm}/oidc/token");
    for (endpoint, auth, redirect, verifier, expected) in [
        (
            path.as_str(),
            None,
            t.callback.as_str(),
            t.verifier.as_str(),
            "invalid_client",
        ),
        (
            path.as_str(),
            Some(wrong.as_str()),
            t.callback.as_str(),
            t.verifier.as_str(),
            "invalid_client",
        ),
        (
            path.as_str(),
            Some(otherauth.as_str()),
            t.callback.as_str(),
            t.verifier.as_str(),
            "invalid_grant",
        ),
        (
            otherpath.as_str(),
            Some(correct.as_str()),
            t.callback.as_str(),
            t.verifier.as_str(),
            "invalid_grant",
        ),
        (
            path.as_str(),
            Some(correct.as_str()),
            "https://rp.example.test/other",
            t.verifier.as_str(),
            "invalid_grant",
        ),
        (
            path.as_str(),
            Some(correct.as_str()),
            t.callback.as_str(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "invalid_grant",
        ),
    ] {
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", t.code.as_str()),
            ("redirect_uri", redirect),
            ("code_verifier", verifier),
        ];
        let headers = auth.map(|v| vec![("authorization", v)]).unwrap_or_default();
        let (status, body, _) =
            t.b.request_headers("POST", endpoint, &fields, &headers)
                .await;
        assert_eq!(
            status,
            if expected == "invalid_client" {
                401
            } else {
                400
            },
            "{body}"
        );
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["error"], expected);
        assert!(value.get("access_token").is_none());
    }
    sqlx::query("UPDATE bloc.oidc_authorization_code SET created_at=statement_timestamp()-interval '61 seconds',expires_at=statement_timestamp()-interval '1 second' WHERE code_digest=$1").bind(bloc::request_security::digest(&t.code).as_slice()).execute(&t.f.admin).await.unwrap();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 400);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"],
        "invalid_grant"
    );
    sqlx::query("UPDATE bloc.oidc_authorization_code SET created_at=statement_timestamp(),expires_at=statement_timestamp()+interval '60 seconds' WHERE code_digest=$1").bind(bloc::request_security::digest(&t.code).as_slice()).execute(&t.f.admin).await.unwrap();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 400);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"],
        "invalid_grant"
    );
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c34() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = token_fixture("oidcfence34", "openid").await;
    let ready = t.b.app.clone();
    let config =
        bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32]).unwrap();
    let storage = bloc::storage::Storage::connect(&t.f.url("runtime_user"), &t.f.ca)
        .await
        .unwrap();
    t.b.app = Browser::with_config(storage, config).await.app;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 503, "{body}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .get("access_token")
            .is_none()
    );
    let redeemed: bool = sqlx::query_scalar(
        "SELECT redeemed_at IS NOT NULL FROM bloc.oidc_authorization_code WHERE code_digest=$1",
    )
    .bind(bloc::request_security::digest(&t.code).as_slice())
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert!(!redeemed);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let runtime = t.f.pool("runtime_user").await;
    let(kid,generation,sub,now,end):(String,i64,String,i64,i64)=sqlx::query_as("SELECT kid,generation,subject,now_seconds,session_end FROM bloc.oidc_exchange_snapshot($1::text::uuid,$2::text::uuid,$3,$4,$5,$6)")
      .bind(REALM).bind(&t.client).bind(bloc::request_security::digest(&t.secret).as_slice()).bind(bloc::request_security::digest(&t.code).as_slice()).bind(&t.callback).bind(&challenge).fetch_one(&runtime).await.unwrap();
    sqlx::query("UPDATE bloc.oidc_signing_authority SET generation=generation+1 WHERE realm_id=$1::text::uuid").bind(REALM).execute(&t.f.admin).await.unwrap();
    let committed:bool=sqlx::query_scalar("SELECT bloc.oidc_exchange_commit($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9::text::uuid,$10,$11,$12)")
      .bind(REALM).bind(&t.client).bind(bloc::request_security::digest(&t.secret).as_slice()).bind(bloc::request_security::digest(&t.code).as_slice()).bind(&t.callback).bind(&challenge).bind(kid).bind(generation).bind(&sub).bind(now).bind((now+300).min(end)).bind([4u8;32].as_slice()).fetch_one(&runtime).await.unwrap();
    assert!(!committed);
    let redeemed: bool = sqlx::query_scalar(
        "SELECT redeemed_at IS NOT NULL FROM bloc.oidc_authorization_code WHERE code_digest=$1",
    )
    .bind(bloc::request_security::digest(&t.code).as_slice())
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert!(!redeemed);
    t.b.app = ready;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let _ = std::fs::remove_dir_all(t.dir);
}

async fn user_token_fixture(name: &str) -> TokenFixture {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = token_fixture(name, "openid").await;
    let (status, html) = save(&mut t.b, &t.client, "2", &t.callback, true, "user", true).await;
    assert!(status.is_success() || status.is_redirection(), "{html}");
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let url = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, _) = t.b.request("GET", &url, &[]).await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, html, headers) =
        t.b.request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
            .await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    t
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c23() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = user_token_fixture("oidcrevoke23").await;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let token: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = token["access_token"].as_str().unwrap().to_string();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let revoke = format!("/realms/{REALM}/account/applications/{}/revoke", t.client);
    let csrf = t.b.token(&revoke).await;
    let (status, html, _) =
        t.b.request("POST", &revoke, &[("csrf", &csrf), ("confirmed", "true")])
            .await;
    assert!(status.is_redirection(), "{html}");
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 400);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"],
        "invalid_grant"
    );
    let path = format!("/realms/{REALM}/oidc/userinfo");
    let authz = format!("Bearer {bearer}");
    let (status, body, headers) =
        t.b.request_headers("GET", &path, &[], &[("authorization", &authz)])
            .await;
    assert_eq!(status, 401, "{body}");
    assert!(
        headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );
    let (status, html, _) = t.b.request("GET", &auth, &[]).await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, html, _) =
        t.b.request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
            .await;
    assert!(status.is_redirection(), "{html}");
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"],
        "invalid_grant"
    );
    let (status, _, _) =
        t.b.request_headers("GET", &path, &[], &[("authorization", &authz)])
            .await;
    assert_eq!(status, 401);
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c25() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    for (name, enabled, mode) in [
        ("oidcauthority25disable", false, "user"),
        ("oidcauthority25mode", true, "admin"),
    ] {
        let mut t = user_token_fixture(name).await;
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 200, "{body}");
        let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
        let bearer = issued["access_token"].as_str().unwrap().to_string();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
        let auth = authorization(&t.client, &t.callback, "openid")
            .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
        let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
        assert!(status.is_redirection(), "{html}");
        t.code = url::Url::parse(headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .to_string();
        let (status, html, _) =
            t.b.request("GET", &format!("{auth}&prompt=consent"), &[])
                .await;
        assert_eq!(status, 200, "{html}");
        let action = html
            .split("<form method=\"post\" action=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let csrf = html
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let (status, html) = save(&mut t.b, &t.client, "3", &t.callback, enabled, mode, true).await;
        assert!(status.is_success() || status.is_redirection(), "{html}");
        let scopes: Vec<String> = sqlx::query_scalar("SELECT approved_scopes FROM bloc.oidc_consent WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid AND client_id=$3::text::uuid").bind(REALM).bind(USER).bind(&t.client).fetch_one(&t.f.admin).await.unwrap();
        assert!(scopes.is_empty(), "authority change must clear saved grant");
        let (status, _, headers) =
            t.b.request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
                .await;
        assert!(
            !status.is_redirection()
                || !headers
                    .get("location")
                    .is_some_and(|v| v.to_str().unwrap_or_default().contains("code="))
        );
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"],
            "invalid_grant"
        );
        let path = format!("/realms/{REALM}/oidc/userinfo");
        let authz = format!("Bearer {bearer}");
        let (status, body, _) =
            t.b.request_headers("GET", &path, &[], &[("authorization", &authz)])
                .await;
        assert_eq!(status, 401, "{body}");
        let (status, html) = save(&mut t.b, &t.client, "4", &t.callback, true, "user", true).await;
        assert!(status.is_success() || status.is_redirection(), "{html}");
        let (status, html, _) = t.b.request("GET", &auth, &[]).await;
        assert_eq!(status, 200, "{html}");
        assert!(html.contains("Requested information"));
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 400, "{body}");
        let (status, _, _) =
            t.b.request_headers("GET", &path, &[], &[("authorization", &authz)])
                .await;
        assert_eq!(status, 401);
        let _ = std::fs::remove_dir_all(t.dir);
    }
}

struct RotationObservation {
    old_status: StatusCode,
    old_error: serde_json::Value,
    redeemed: bool,
    info_status: StatusCode,
    info: serde_json::Value,
    subject: String,
    replacement_status: StatusCode,
    replacement: serde_json::Value,
}
async fn rotation_authority_proof(name: &str) -> RotationObservation {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = token_fixture(name, "openid").await;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = issued["access_token"].as_str().unwrap().to_owned();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(
                issued["id_token"]
                    .as_str()
                    .unwrap()
                    .split('.')
                    .nth(1)
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    let expected_subject = claims["sub"].as_str().unwrap().to_owned();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let details = details(&t.client);
    let csrf = t.b.token(&details).await;
    let (status, html, _) =
        t.b.request(
            "POST",
            &details,
            &[("csrf", &csrf), ("version", "2"), ("action", "rotate")],
        )
        .await;
    assert_eq!(status, 200, "{html}");
    let replacement = value(&html, "client-secret").to_owned();
    let (status, body) = exchange_fixture(&mut t).await;
    let old_status = status;
    let old_error = serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"].clone();
    assert_eq!(status, 401, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"],
        "invalid_client"
    );
    let redeemed: bool = sqlx::query_scalar(
        "SELECT redeemed_at IS NOT NULL FROM bloc.oidc_authorization_code WHERE code_digest=$1",
    )
    .bind(bloc::request_security::digest(&t.code).as_slice())
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert!(!redeemed);
    let path = format!("/realms/{REALM}/oidc/userinfo");
    let authz = format!("Bearer {bearer}");
    let (status, body, _) =
        t.b.request_headers("GET", &path, &[], &[("authorization", &authz)])
            .await;
    let info: serde_json::Value = serde_json::from_str(&body).unwrap();
    let info_status = status;
    assert_eq!(status, 200, "{body}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .get("sub")
            .is_some()
    );
    t.secret = replacement;
    let (status, body) = exchange_fixture(&mut t).await;
    let replacement_status = status;
    let replacement_body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .get("id_token")
            .is_some()
    );
    let _ = std::fs::remove_dir_all(t.dir);
    RotationObservation {
        old_status,
        old_error,
        redeemed,
        info_status,
        info,
        subject: expected_subject,
        replacement_status,
        replacement: replacement_body,
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c40() {
    let result = rotation_authority_proof("oidcrotate40").await;
    assert_eq!(result.old_status, 401);
    assert_eq!(result.old_error, "invalid_client");
    assert!(!result.redeemed);
    assert_eq!(result.replacement_status, 200);
    assert!(result.replacement.get("id_token").is_some());
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c41() {
    let result = rotation_authority_proof("oidcrotate41").await;
    assert_eq!(result.info_status, 200);
    assert_eq!(result.info["sub"], result.subject);
    assert_eq!(result.info.as_object().unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c42() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    for (name, lifetime) in [
        ("oidclifetime42full", 300i64),
        ("oidclifetime42cap", 120i64),
    ] {
        let mut t = token_fixture(name, "openid").await;
        if lifetime == 120 {
            loop {
                let fraction: f64 = sqlx::query_scalar(
                    "SELECT mod(extract(epoch FROM clock_timestamp()),1)::float8",
                )
                .fetch_one(&t.f.admin)
                .await
                .unwrap();
                if fraction < 0.25 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            sqlx::query("UPDATE bloc.realm_user_session SET expires_at=date_trunc('second',statement_timestamp())+interval '120 seconds' WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid").bind(REALM).bind(USER).execute(&t.f.admin).await.unwrap();
        }
        let (status, body) = exchange_fixture(&mut t).await;
        assert_eq!(status, 200, "{body}");
        let token: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(token["expires_in"], lifetime);
        let jwt = token["id_token"].as_str().unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            lifetime
        );
        let bearer = token["access_token"].as_str().unwrap();
        let seconds:i64=sqlx::query_scalar("SELECT extract(epoch FROM expires_at-issued_at)::bigint FROM bloc.oidc_access_token WHERE token_digest=$1").bind(bloc::request_security::digest(bearer).as_slice()).fetch_one(&t.f.admin).await.unwrap();
        assert_eq!(seconds, lifetime);
        let _ = std::fs::remove_dir_all(t.dir);
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c12() {
    freshness_proof("oidcmaxage12", "GET").await;
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_form_freshness() {
    freshness_proof("oidcformfresh", "POST").await;
}

async fn freshness_proof(name: &str, method: &str) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = token_fixture(name, "openid").await;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let auth = format!("{auth}&nonce=fresh-nonce");
    let session =
        bloc::request_security::digest(&t.b.cookies[&format!("__Host-bloc-realm-{REALM}")]);
    let old:i64=sqlx::query_scalar("SELECT floor(extract(epoch FROM password_verified_at))::bigint FROM bloc.realm_user_session WHERE session_digest=$1").bind(session.as_slice()).fetch_one(&t.f.admin).await.unwrap();
    let (status, html, headers) =
        authorization_entry(&mut t.b, method, &format!("{auth}&max_age=3600")).await;
    assert!(status.is_redirection(), "{html}");
    let redirect = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    t.code = redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let jwt = issued["id_token"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["nonce"], "fresh-nonce");
    assert_eq!(claims["auth_time"], old);
    sqlx::query("UPDATE bloc.realm_user_session SET password_verified_at=clock_timestamp()-interval '2 hours' WHERE session_digest=$1").bind(session.as_slice()).execute(&t.f.admin).await.unwrap();
    // max_age now reads the typed primary proof, not only the session mirror.
    sqlx::query("UPDATE bloc.realm_primary_proof SET observed_at=clock_timestamp()-interval '2 hours',password_verified_at=clock_timestamp()-interval '2 hours' WHERE id=(SELECT primary_proof_id FROM bloc.realm_user_session WHERE session_digest=$1)")
        .bind(session.as_slice())
        .execute(&t.f.admin)
        .await
        .unwrap();
    let (status, html, headers) =
        authorization_entry(&mut t.b, method, &format!("{auth}&max_age=10")).await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    let login = format!("/realms/{REALM}/login");
    let csrf = t.b.token(&login).await;
    let (status, html, headers) =
        t.b.request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    let account = headers["location"].to_str().unwrap().to_string();
    let new_session =
        bloc::request_security::digest(&t.b.cookies[&format!("__Host-bloc-realm-{REALM}")]);
    let fresh:i64=sqlx::query_scalar("SELECT floor(extract(epoch FROM password_verified_at))::bigint FROM bloc.realm_user_session WHERE session_digest=$1").bind(new_session.as_slice()).fetch_one(&t.f.admin).await.unwrap();
    let (status, html, headers) = t.b.request("GET", &account, &[]).await;
    assert!(status.is_redirection(), "{html}");
    let resume = headers["location"].to_str().unwrap().to_string();
    let (status, html, headers) = t.b.request("GET", &resume, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let jwt = issued["id_token"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["nonce"], "fresh-nonce");
    assert_eq!(claims["auth_time"], fresh);
    let (status, html, headers) =
        authorization_entry(&mut t.b, method, &format!("{auth}&prompt=login")).await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(headers["location"], format!("/realms/{REALM}/login"));
    let csrf = t.b.token(&login).await;
    let (status, html, headers) =
        t.b.request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{html}");
    let prompt_session =
        bloc::request_security::digest(&t.b.cookies[&format!("__Host-bloc-realm-{REALM}")]);
    assert_ne!(prompt_session, new_session);
    let account = headers["location"].to_str().unwrap().to_owned();
    let (status, html, headers) = t.b.request("GET", &account, &[]).await;
    assert_eq!(status, 303, "{html}");
    let resume = headers["location"].to_str().unwrap().to_owned();
    let (status, html, headers) = t.b.request("GET", &resume, &[]).await;
    assert_eq!(status, 303, "{html}");
    let callback = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(callback.query_pairs().any(|(key, _)| key == "code"));
    t.code = callback
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let prompt_time:i64=sqlx::query_scalar("SELECT floor(extract(epoch FROM password_verified_at))::bigint FROM bloc.realm_user_session WHERE session_digest=$1").bind(prompt_session.as_slice()).fetch_one(&t.f.admin).await.unwrap();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200);
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let jwt = issued["id_token"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["nonce"], "fresh-nonce");
    assert_eq!(claims["auth_time"], prompt_time);
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_limit_instances() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut t = token_fixture("oidclimit43", "openid").await;
    let config = bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_oidc_keyring(&t.dir.join("keyring.json"))
        .unwrap()
        .with_oidc_limits([1, 1, 1])
        .unwrap();
    let first = bloc::storage::Storage::connect(&t.f.url("runtime_user"), &t.f.ca)
        .await
        .unwrap();
    t.b.app = Browser::with_config(first, config.clone()).await.app;
    let second = bloc::storage::Storage::connect(&t.f.url("runtime_user"), &t.f.ca)
        .await
        .unwrap();
    let mut replica = Browser::with_config(second, config).await;
    sqlx::query("DELETE FROM bloc.realm_admission_bucket WHERE scope IN ('oidc_authorize','oidc_token','oidc_userinfo')").execute(&t.f.admin).await.unwrap();
    let authorize = format!(
        "{}&prompt=none",
        authorization(&t.client, &t.callback, "openid")
    );
    let (first, html, _) = t.b.request("GET", &authorize, &[]).await;
    assert!(first.is_redirection(), "{html}");
    let (second, _, retry) = replica.request("GET", &authorize, &[]).await;
    assert_eq!(second, 429);
    assert!(
        retry["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u32>()
            .unwrap()
            > 0
    );
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)))
    );
    let path = format!("/realms/{REALM}/oidc/token");
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", t.code.as_str()),
        ("redirect_uri", t.callback.as_str()),
        ("code_verifier", t.verifier.as_str()),
    ];
    let headers = [("authorization", basic.as_str())];
    let (first, body, _) = t.b.request_headers("POST", &path, &fields, &headers).await;
    assert_eq!(first, 200, "{body}");
    let data: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = data["access_token"].as_str().unwrap();
    let (second, _, retry) = replica
        .request_headers("POST", &path, &fields, &headers)
        .await;
    assert_eq!(second, 429);
    assert!(
        retry["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u32>()
            .unwrap()
            > 0
    );
    let userinfo = format!("/realms/{REALM}/oidc/userinfo");
    let authz = format!("Bearer {bearer}");
    let (first, body, _) =
        t.b.request_headers("GET", &userinfo, &[], &[("authorization", &authz)])
            .await;
    assert_eq!(first, 200, "{body}");
    let (second, _, retry) = replica
        .request_headers("GET", &userinfo, &[], &[("authorization", &authz)])
        .await;
    assert_eq!(second, 429);
    assert!(
        retry["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u32>()
            .unwrap()
            > 0
    );
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "test-only service worker, started by oidc_c43_one_processes"]
async fn oidc_c43_worker() {
    let (config, storage) = bloc::config::Config::environment().unwrap();
    let app = bloc::Application::new(storage, config.with_oidc_limits([1, 1, 1]).unwrap())
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind(std::env::var("BLOC_BIND_ADDR").unwrap())
        .await
        .unwrap();
    axum::serve(
        listener,
        bloc::app(app).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "two real service processes and TLS PostgreSQL fixture"]
async fn oidc_c43() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let t = token_fixture("oidcone43", "openid").await;
    let mut services = service_fixture::services_with_oidc(
        &t.f,
        service_fixture::Logs::Discard,
        &t.dir.join("keyring.json"),
    )
    .await;
    for child in &mut services.children {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    services.children.clear();
    for port in [31001, 31002] {
        services.children.push(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "oidc_c43_worker"])
                .env("BLOC_DATABASE_URL_FILE", services.directory.join("runtime"))
                .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
                .env("BLOC_ABUSE_KEY_FILE", services.directory.join("abuse"))
                .env(
                    "BLOC_MFA_KEYRING_FILE",
                    services.directory.join("mfa-keyring"),
                )
                .env(
                    "BLOC_OIDC_KEYRING_FILE",
                    services.directory.join("oidc-keyring"),
                )
                .env("BLOC_CANONICAL_ORIGIN", "https://bloc.example.test:4443")
                .env("BLOC_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
                .env("BLOC_BIND_ADDR", format!("127.0.0.1:{port}"))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    for port in [31001, 31002] {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    sqlx::query("DELETE FROM bloc.realm_admission_bucket WHERE scope IN ('oidc_authorize','oidc_token','oidc_userinfo')").execute(&t.f.admin).await.unwrap();
    let authorize = format!(
        "{}&prompt=none",
        authorization(&t.client, &t.callback, "openid")
    );
    let check = |path: &str, method: &str, auth: &str, body: &str, expected: &str| {
        let first = oidc_wire(31001, method, path, auth, body);
        assert!(first.starts_with(expected), "{first}");
        let second = oidc_wire(31002, method, path, auth, body);
        assert!(
            second.starts_with("HTTP/1.1 429")
                && second.to_ascii_lowercase().contains("retry-after:"),
            "{second}"
        );
        first
    };
    check(&authorize, "GET", "", "", "HTTP/1.1 303");
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)))
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", t.code.as_str()),
            ("redirect_uri", t.callback.as_str()),
            ("code_verifier", t.verifier.as_str()),
        ])
        .finish();
    let response = check(
        &format!("/realms/{REALM}/oidc/token"),
        "POST",
        &basic,
        &body,
        "HTTP/1.1 200",
    );
    let value: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let bearer = format!("Bearer {}", value["access_token"].as_str().unwrap());
    check(
        &format!("/realms/{REALM}/oidc/userinfo"),
        "GET",
        &bearer,
        "",
        "HTTP/1.1 200",
    );
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "two real service processes and TLS PostgreSQL fixture"]
async fn oidc_c43_processes() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let t = token_fixture("oidcprocess43", "openid").await;
    let services = service_fixture::services_with_oidc(
        &t.f,
        service_fixture::Logs::Discard,
        &t.dir.join("keyring.json"),
    )
    .await;
    sqlx::query("DELETE FROM bloc.realm_admission_bucket WHERE scope IN ('oidc_authorize','oidc_token','oidc_userinfo')").execute(&t.f.admin).await.unwrap();
    let authorize = format!(
        "{}&prompt=none",
        authorization(&t.client, &t.callback, "openid")
    );
    for _ in 0..19 {
        let response = oidc_wire(31001, "GET", &authorize, "", "");
        assert!(response.starts_with("HTTP/1.1 303"), "{response}");
    }
    assert!(oidc_wire(31001, "GET", &authorize, "", "").starts_with("HTTP/1.1 303"));
    let denied = oidc_wire(31002, "GET", &authorize, "", "");
    assert!(
        denied.starts_with("HTTP/1.1 429") && denied.to_ascii_lowercase().contains("retry-after:"),
        "{denied}"
    );
    let token = format!("/realms/{REALM}/oidc/token");
    for _ in 0..9 {
        let response = oidc_wire(31001, "POST", &token, "", "");
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    }
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)))
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", t.code.as_str()),
            ("redirect_uri", t.callback.as_str()),
            ("code_verifier", t.verifier.as_str()),
        ])
        .finish();
    let response = oidc_wire(31001, "POST", &token, &basic, &body);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let value: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let bearer = format!("Bearer {}", value["access_token"].as_str().unwrap());
    let denied = oidc_wire(31002, "POST", &token, &basic, &body);
    assert!(
        denied.starts_with("HTTP/1.1 429") && denied.to_ascii_lowercase().contains("retry-after:"),
        "{denied}"
    );
    let userinfo = format!("/realms/{REALM}/oidc/userinfo");
    for _ in 0..29 {
        let response = oidc_wire(31001, "GET", &userinfo, &bearer, "");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    assert!(oidc_wire(31001, "GET", &userinfo, &bearer, "").starts_with("HTTP/1.1 200"));
    let denied = oidc_wire(31002, "GET", &userinfo, &bearer, "");
    assert!(
        denied.starts_with("HTTP/1.1 429") && denied.to_ascii_lowercase().contains("retry-after:"),
        "{denied}"
    );
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c32() {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use sha2::{Digest, Sha256};
    let mut t = token_fixture("oidcsubject32", "openid").await;
    let original = (t.client.clone(), t.secret.clone(), t.callback.clone());
    let (same, same_secret) = created(&mut t.b).await;
    let (status, html) = save(&mut t.b, &same, "1", &t.callback, true, "admin", true).await;
    assert!(status.is_redirection() || status.is_success(), "{html}");
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&same, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    let same_code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let services = service_fixture::services_with_oidc(
        &t.f,
        service_fixture::Logs::Discard,
        &t.dir.join("keyring.json"),
    )
    .await;
    let form = |s: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("x", s)
            .finish()[2..]
            .to_owned()
    };
    let first_auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)))
    );
    let same_auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&same), form(&same_secret)))
    );
    let first_fields = [
        ("grant_type", "authorization_code"),
        ("code", t.code.as_str()),
        ("redirect_uri", t.callback.as_str()),
        ("code_verifier", t.verifier.as_str()),
    ];
    let same_fields = [
        ("grant_type", "authorization_code"),
        ("code", same_code.as_str()),
        ("redirect_uri", t.callback.as_str()),
        ("code_verifier", t.verifier.as_str()),
    ];
    let path = format!("/realms/{REALM}/oidc/token");
    let first_body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(first_fields)
        .finish();
    let same_body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(same_fields)
        .finish();
    let path2 = path.clone();
    let (first, second) = tokio::join!(
        tokio::task::spawn_blocking(move || oidc_wire(
            31001,
            "POST",
            &path,
            &first_auth,
            &first_body
        )),
        tokio::task::spawn_blocking(move || oidc_wire(
            31002, "POST", &path2, &same_auth, &same_body
        ))
    );
    let subject = |result: String| {
        assert!(result.starts_with("HTTP/1.1 200"), "{result}");
        let body: serde_json::Value =
            serde_json::from_str(result.split_once("\r\n\r\n").unwrap().1).unwrap();
        let jwt = body["id_token"].as_str().unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        claims["sub"].as_str().unwrap().to_owned()
    };
    let first_sub = subject(first.unwrap());
    let same_sub = subject(second.unwrap());
    assert_eq!(first_sub, same_sub);
    assert!(uuid::Uuid::parse_str(&first_sub).is_ok());
    let other_callback = "https://other.example.test/callback";
    let (status, html) = register(&mut t.b, other_callback).await;
    assert_eq!(status, 200, "{html}");
    let other = value(&html, "client-id").to_owned();
    let secret = value(&html, "client-secret").to_owned();
    let (status, html) = save(&mut t.b, &other, "1", other_callback, true, "admin", true).await;
    assert!(status.is_redirection() || status.is_success(), "{html}");
    let auth = authorization(&other, other_callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    t.client = other;
    t.secret = secret;
    t.callback = other_callback.to_owned();
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", form(&t.client), form(&t.secret)))
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", t.code.as_str()),
            ("redirect_uri", t.callback.as_str()),
            ("code_verifier", t.verifier.as_str()),
        ])
        .finish();
    let response = oidc_wire(
        31002,
        "POST",
        &format!("/realms/{REALM}/oidc/token"),
        &auth,
        &body,
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let body: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let jwt = body["id_token"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_ne!(claims["sub"], first_sub);
    let mappings:i64=sqlx::query_scalar("SELECT count(*) FROM bloc.oidc_subject WHERE realm_id=$1::text::uuid AND user_id=$2::text::uuid").bind(REALM).bind(USER).fetch_one(&t.f.admin).await.unwrap();
    assert_eq!(mappings, 2);
    t.client = original.0;
    t.secret = original.1;
    t.callback = original.2;
    sqlx::query("UPDATE bloc.realm SET name='Renamed realm' WHERE id=$1::text::uuid")
        .bind(REALM)
        .execute(&t.f.admin)
        .await
        .unwrap();
    assert_eq!(
        subject_after_change(&mut t).await,
        first_sub,
        "realm rename changed subject"
    );
    sqlx::query("UPDATE bloc.realm_user SET email='new-address@example.test' WHERE realm_id=$1::text::uuid AND id=$2::text::uuid").bind(REALM).bind(USER).execute(&t.f.admin).await.unwrap();
    assert_eq!(
        subject_after_change(&mut t).await,
        first_sub,
        "email change changed subject"
    );
    let (status, html) = save(&mut t.b, &t.client, "2", &t.callback, true, "user", true).await;
    assert_eq!(status, 303, "{html}");
    assert_eq!(
        subject_after_change(&mut t).await,
        first_sub,
        "approval changed subject"
    );
    let revoke = format!("/realms/{REALM}/account/applications/{}/revoke", t.client);
    let csrf = t.b.token(&revoke).await;
    let (status, html, _) =
        t.b.request("POST", &revoke, &[("csrf", &csrf), ("confirmed", "true")])
            .await;
    assert!(status.is_redirection(), "{html}");
    assert_eq!(
        subject_after_change(&mut t).await,
        first_sub,
        "revocation and reapproval changed subject"
    );
    let (status, html) = register(&mut t.b, &t.callback).await;
    assert_eq!(status, 200, "{html}");
    let replacement = value(&html, "client-id").to_owned();
    let replacement_secret = value(&html, "client-secret").to_owned();
    let (status, html) = save(
        &mut t.b,
        &replacement,
        "1",
        &t.callback,
        true,
        "admin",
        true,
    )
    .await;
    assert_eq!(status, 303, "{html}");
    t.client = replacement;
    t.secret = replacement_secret;
    assert_eq!(
        subject_after_change(&mut t).await,
        first_sub,
        "replacement application changed subject"
    );
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
    let rotation = oidc_c35_overlap_proof("oidcsubjectrotation32").await;
    assert_eq!(
        rotation.old_subject, rotation.new_subject,
        "rotation changed subject"
    );
    let restored = oidc_restore_proof("oidcsubjectrestore32", true).await;
    assert_eq!(
        restored.old_subject, restored.new_subject,
        "restore changed subject"
    );
}

async fn subject_after_change(t: &mut TokenFixture) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (mut status, mut html, mut headers) = t.b.request("GET", &auth, &[]).await;
    if status.is_redirection() && headers["location"] == format!("/realms/{REALM}/login") {
        let login = format!("/realms/{REALM}/login");
        let csrf = t.b.token(&login).await;
        let email: String = sqlx::query_scalar(
            "SELECT email FROM bloc.realm_user WHERE realm_id=$1::text::uuid AND id=$2::text::uuid",
        )
        .bind(REALM)
        .bind(USER)
        .fetch_one(&t.f.admin)
        .await
        .unwrap();
        (status, html, headers) =
            t.b.request(
                "POST",
                &login,
                &[
                    ("csrf", &csrf),
                    ("email", &email),
                    ("password", "a synthetic password"),
                ],
            )
            .await;
        assert!(status.is_redirection(), "{html}");
        let next = headers["location"].to_str().unwrap().to_owned();
        (status, html, headers) = t.b.request("GET", &next, &[]).await;
        assert!(status.is_redirection(), "{html}");
        let resume = headers["location"].to_str().unwrap().to_owned();
        (status, html, headers) = t.b.request("GET", &resume, &[]).await;
    }
    if status == StatusCode::OK {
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
        (status, _, headers) =
            t.b.request("POST", action, &[("csrf", csrf), ("decision", "allow")])
                .await;
    }
    assert!(status.is_redirection(), "{html}");
    let location = headers["location"].to_str().unwrap();
    assert!(
        location.starts_with("https://"),
        "expected callback, got {location}"
    );
    t.code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let (status, body) = exchange_fixture(t).await;
    assert_eq!(status, 200, "{body}");
    let token: serde_json::Value = serde_json::from_str(&body).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(
                token["id_token"]
                    .as_str()
                    .unwrap()
                    .split('.')
                    .nth(1)
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    claims["sub"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c36_fence_partial() {
    let result = oidc_restore_proof("oidcrestore36", false).await;
    assert!(!result.enabled_before);
    assert_eq!(result.fenced_status, 503);
}
#[tokio::test]
#[ignore = "TLS fixture and physical backup"]
async fn oidc_c36() {
    let result = oidc_restore_proof("oidcrestorephysical36", true).await;
    assert!(!result.enabled_before);
    assert_eq!(result.fenced_status, 503);
    assert!(!result.wrong_key_accepted);
    assert!(result.reconciled);
    assert_eq!(result.old_code_status, 400);
    assert_eq!(result.old_code_error, "invalid_grant");
    assert_eq!(result.old_bearer_status, 401);
    assert!(!result.old_interaction_returned_code);
    assert_eq!(result.new_status, 200);
    assert_eq!(result.old_subject, result.new_subject);
}
struct RestoreObservation {
    enabled_before: bool,
    fenced_status: StatusCode,
    wrong_key_accepted: bool,
    reconciled: bool,
    old_code_status: StatusCode,
    old_code_error: serde_json::Value,
    old_bearer_status: StatusCode,
    old_interaction_returned_code: bool,
    new_status: StatusCode,
    old_subject: String,
    new_subject: String,
}
async fn oidc_restore_proof(name: &str, physical: bool) -> RestoreObservation {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = user_token_fixture(name).await;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = issued["access_token"].as_str().unwrap().to_owned();
    let jwt = issued["id_token"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    let original = claims["sub"].as_str().unwrap().to_owned();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let old_code = t.code.clone();
    let (status, html, _) =
        t.b.request("GET", &format!("{auth}&prompt=consent"), &[])
            .await;
    assert_eq!(status, 200, "{html}");
    let action = html
        .split("<form method=\"post\" action=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let interaction_csrf = csrf.clone();
    if physical {
        let container =
            std::env::var("BLOC_SETUP_CONTAINER").expect("disposable postgres container");
        let database = t.f.database.clone();
        let dump_container = container.clone();
        let dump = tokio::task::spawn_blocking(move || {
            std::process::Command::new("docker")
                .args([
                    "exec",
                    &dump_container,
                    "pg_dump",
                    "-U",
                    "probe",
                    "-d",
                    &database,
                    "-Fc",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(dump.status.success(), "physical backup failed");
        sqlx::query("UPDATE bloc.realm SET name='Changed after backup' WHERE id=$1::text::uuid")
            .bind(REALM)
            .execute(&t.f.admin)
            .await
            .unwrap();
        let database = t.f.database.clone();
        let restored = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut p = std::process::Command::new("docker")
                .args([
                    "exec",
                    "-i",
                    &container,
                    "pg_restore",
                    "-U",
                    "probe",
                    "-d",
                    &database,
                    "--clean",
                    "--if-exists",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            p.stdin.take().unwrap().write_all(&dump.stdout).unwrap();
            p.wait_with_output().unwrap()
        })
        .await
        .unwrap();
        assert!(
            restored.status.success(),
            "physical restore failed: {}",
            String::from_utf8_lossy(&restored.stderr)
        );
        let name: String =
            sqlx::query_scalar("SELECT name FROM bloc.realm WHERE id=$1::text::uuid")
                .bind(REALM)
                .fetch_one(&t.f.admin)
                .await
                .unwrap();
        assert_eq!(name, "Acme");
    }
    let operator = t.f.pool("operator_user").await;
    sqlx::query("SELECT bloc.invalidate_access()")
        .execute(&operator)
        .await
        .unwrap();
    let(enabled,generation):(bool,i64)=sqlx::query_as("SELECT issuance_enabled,generation FROM bloc.oidc_signing_authority WHERE realm_id=$1::text::uuid").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    assert!(!enabled);
    sqlx::query("UPDATE bloc.installation SET recovery_required=false WHERE id=1")
        .execute(&t.f.admin)
        .await
        .unwrap();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 400, "{body}");
    let info = format!("/realms/{REALM}/oidc/userinfo");
    let bearer_header = format!("Bearer {bearer}");
    let (status, _, _) =
        t.b.request_headers("GET", &info, &[], &[("authorization", &bearer_header)])
            .await;
    assert_eq!(status, 401);
    let (status, _, headers) =
        t.b.request("POST", &action, &[("csrf", &csrf), ("decision", "allow")])
            .await;
    assert!(
        !status.is_redirection()
            || !headers
                .get("location")
                .is_some_and(|v| v.to_str().unwrap_or_default().contains("code="))
    );
    let login = format!("/realms/{REALM}/login");
    let csrf = t.b.token(&login).await;
    let (status, html, _) =
        t.b.request(
            "POST",
            &login,
            &[
                ("csrf", &csrf),
                ("email", "alice@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert!(status.is_redirection(), "{html}");
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 503, "{body}");
    let fenced_status = status;
    let jwk: String = sqlx::query_scalar("SELECT public_jwk::text FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    assert!(
        sqlx::query(
            "SELECT private_fingerprint FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid"
        )
        .bind(REALM)
        .fetch_one(&operator)
        .await
        .is_err()
    );
    let bypass: bool = sqlx::query_scalar(
        "SELECT bloc.oidc_signing_reconcile($1::text::uuid,'first',$2::text::jsonb,$3,$4)",
    )
    .bind(REALM)
    .bind(&jwk)
    .bind(generation)
    .bind([0u8; 32].as_slice())
    .fetch_one(&operator)
    .await
    .unwrap();
    assert!(!bypass);
    let urlfile = t.dir.join("operator-url");
    std::fs::write(&urlfile, t.f.url("operator_user")).unwrap();
    let wrong = t.dir.join("wrong-keyring.json");
    let wrong_pem = t.dir.join("wrong.pem");
    let generated = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
        ])
        .arg(&wrong_pem)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let wrong_keys = serde_json::json!({"format_version":1,"keys":[{"realm_id":REALM,"kid":"first","private_key_pem":std::fs::read_to_string(wrong_pem).unwrap()}]});
    std::fs::write(&wrong, wrong_keys.to_string()).unwrap();
    let run = |keyring: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_bloc"))
            .args([
                "oidc",
                "keys",
                "reconcile",
                "--realm-id",
                REALM,
                "--expected-generation",
                &generation.to_string(),
            ])
            .env("BLOC_DATABASE_URL_FILE", &urlfile)
            .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
            .env("BLOC_OIDC_KEYRING_FILE", keyring)
            .output()
            .unwrap()
    };
    let rejected = run(&wrong);
    assert!(!rejected.status.success());
    let wrong_key_accepted = rejected.status.success();
    let enabled: bool = sqlx::query_scalar(
        "SELECT issuance_enabled FROM bloc.oidc_signing_authority WHERE realm_id=$1::text::uuid",
    )
    .bind(REALM)
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert!(!enabled);
    let reconciled = run(&t.dir.join("keyring.json"));
    assert!(
        reconciled.status.success(),
        "{}",
        String::from_utf8_lossy(&reconciled.stderr)
    );
    let reconciled_ok = reconciled.status.success();
    let fresh_code = std::mem::replace(&mut t.code, old_code);
    let (old_code_status, old_body) = exchange_fixture(&mut t).await;
    let old_code_error =
        serde_json::from_str::<serde_json::Value>(&old_body).unwrap()["error"].clone();
    t.code = fresh_code;
    let (old_bearer_status, _, _) =
        t.b.request_headers("GET", &info, &[], &[("authorization", &bearer_header)])
            .await;
    let (old_interaction_status, _, old_interaction_headers) =
        t.b.request(
            "POST",
            &action,
            &[("csrf", &interaction_csrf), ("decision", "allow")],
        )
        .await;
    let old_interaction_returned_code = old_interaction_status.is_redirection()
        && old_interaction_headers
            .get("location")
            .is_some_and(|v| v.to_str().unwrap_or_default().contains("code="));
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let jwt = issued["id_token"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["sub"], original);
    let _ = std::fs::remove_dir_all(t.dir);
    RestoreObservation {
        enabled_before: enabled,
        fenced_status,
        wrong_key_accepted,
        reconciled: reconciled_ok,
        old_code_status,
        old_code_error,
        old_bearer_status,
        old_interaction_returned_code,
        new_status: status,
        old_subject: original,
        new_subject: claims["sub"].as_str().unwrap().to_owned(),
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_operator_keyproof() {
    let mut t = token_fixture("oidckeyoperator", "openid").await;
    let mut jwk:serde_json::Value=serde_json::from_str(&sqlx::query_scalar::<_,String>("SELECT public_jwk::text FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).fetch_one(&t.f.admin).await.unwrap()).unwrap();
    jwk["kid"] = "next".into();
    let jwkfile = t.dir.join("next.json");
    std::fs::write(&jwkfile, jwk.to_string()).unwrap();
    let mut keys: serde_json::Value =
        serde_json::from_slice(&std::fs::read(t.dir.join("keyring.json")).unwrap()).unwrap();
    let mut second = keys["keys"][0].clone();
    second["kid"] = "next".into();
    keys["keys"].as_array_mut().unwrap().push(second);
    let both = t.dir.join("both.json");
    std::fs::write(&both, keys.to_string()).unwrap();
    let urlfile = t.dir.join("operator-url");
    std::fs::write(&urlfile, t.f.url("operator_user")).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_bloc"))
        .args(["oidc", "keys", "status", "--realm-id", REALM])
        .env("BLOC_DATABASE_URL_FILE", &urlfile)
        .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let details = String::from_utf8(status.stdout).unwrap();
    assert!(details.contains("generation=1"));
    assert!(details.contains("active_kid=first"));
    assert!(details.contains("issuance_enabled=true"));
    assert!(!details.contains("private_fingerprint"));
    let run = |op: &str, keyring: &std::path::Path, confirm: bool| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_bloc"));
        command
            .args([
                "oidc",
                "keys",
                op,
                "--realm-id",
                REALM,
                "--kid",
                "next",
                "--jwk-file",
            ])
            .arg(&jwkfile)
            .args(["--expected-generation", "1"]);
        if confirm {
            command.arg("--confirm-replicas-restarted");
        }
        command
            .env("BLOC_DATABASE_URL_FILE", &urlfile)
            .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
            .env("BLOC_OIDC_KEYRING_FILE", keyring)
            .output()
            .unwrap()
    };
    let missing = run("stage", &t.dir.join("keyring.json"), false);
    assert!(!missing.status.success());
    let staged = run("stage", &both, false);
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );
    sqlx::query("UPDATE bloc.oidc_signing_key SET published_at=clock_timestamp()-interval '121 seconds' WHERE realm_id=$1::text::uuid AND kid='next'").bind(REALM).execute(&t.f.admin).await.unwrap();
    assert!(!run("activate", &both, false).status.success());
    assert!(
        !run("activate", &t.dir.join("keyring.json"), true)
            .status
            .success()
    );
    let activated = run("activate", &both, true);
    assert!(
        activated.status.success(),
        "{}",
        String::from_utf8_lossy(&activated.stderr)
    );
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 503, "{body}");
    let config = bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_oidc_keyring(&both)
        .unwrap();
    let storage = bloc::storage::Storage::connect(&t.f.url("runtime_user"), &t.f.ca)
        .await
        .unwrap();
    t.b.app = Browser::with_config(storage, config).await.app;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let data: serde_json::Value = serde_json::from_str(&body).unwrap();
    let jwt = data["id_token"].as_str().unwrap();
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let header: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["kid"], "next");
    let _ = std::fs::remove_dir_all(t.dir);
}

struct CompromiseObservation {
    enabled: bool,
    generation: i64,
    key_state: String,
    token_status: StatusCode,
    redeemed: bool,
    audit_count: i64,
}
async fn oidc_compromise_proof(name: &str) -> CompromiseObservation {
    let mut t = token_fixture(name, "openid").await;
    let urlfile = t.dir.join("operator-url");
    std::fs::write(&urlfile, t.f.url("operator_user")).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_bloc"))
            .args([
                "oidc",
                "keys",
                "compromise",
                "--realm-id",
                REALM,
                "--expected-generation",
                "1",
            ])
            .env("BLOC_DATABASE_URL_FILE", &urlfile)
            .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
            .output()
            .unwrap()
    };
    let result = run();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!run().status.success());
    let(enabled,generation,state):(bool,i64,String)=sqlx::query_as("SELECT a.issuance_enabled,a.generation,k.status FROM bloc.oidc_signing_authority a JOIN bloc.oidc_signing_key k ON k.realm_id=a.realm_id AND k.kid=a.active_kid WHERE a.realm_id=$1::text::uuid").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    assert_eq!(
        (enabled, generation, state),
        (false, 2, "compromised".into())
    );
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 503, "{body}");
    let token_status = status;
    let redeemed: bool = sqlx::query_scalar(
        "SELECT redeemed_at IS NOT NULL FROM bloc.oidc_authorization_code WHERE code_digest=$1",
    )
    .bind(bloc::request_security::digest(&t.code).as_slice())
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert!(!redeemed);
    let (status, body, _) =
        t.b.request("GET", &format!("/realms/{REALM}/oidc/jwks"), &[])
            .await;
    assert_eq!(status, 200);
    assert!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["keys"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let operator = t.f.pool("operator_user").await;
    let jwk:String=sqlx::query_scalar("SELECT public_jwk::text FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    let mut next: serde_json::Value = serde_json::from_str(&jwk).unwrap();
    next["kid"] = "next".into();
    let fingerprint =
        bloc::request_security::digest(&std::fs::read_to_string(t.dir.join("key.pem")).unwrap());
    let staged: String = sqlx::query_scalar(
        "SELECT bloc.oidc_signing_change($1::text::uuid,'stage','next',$2::text::jsonb,2,false,$3)",
    )
    .bind(REALM)
    .bind(next.to_string())
    .bind(fingerprint.as_slice())
    .fetch_one(&operator)
    .await
    .unwrap();
    assert_eq!(staged, "ok");
    sqlx::query("UPDATE bloc.oidc_signing_key SET published_at=clock_timestamp()-interval '121 seconds' WHERE realm_id=$1::text::uuid AND kid='next'").bind(REALM).execute(&t.f.admin).await.unwrap();
    let activated:String=sqlx::query_scalar("SELECT bloc.oidc_signing_change($1::text::uuid,'activate','next',$2::text::jsonb,2,true,$3)").bind(REALM).bind(next.to_string()).bind(fingerprint.as_slice()).fetch_one(&operator).await.unwrap();
    assert_ne!(activated, "ok");
    let state: String = sqlx::query_scalar(
        "SELECT status FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'",
    )
    .bind(REALM)
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert_eq!(state, "compromised");
    let audit:i64=sqlx::query_scalar("SELECT count(*) FROM bloc.security_audit_event WHERE action='oidc_signing_compromise' AND realm_id=$1::text::uuid").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    assert_eq!(audit, 1);
    let _ = std::fs::remove_dir_all(t.dir);
    CompromiseObservation {
        enabled,
        generation,
        key_state: state,
        token_status,
        redeemed,
        audit_count: audit,
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_operator_compromise() {
    let result = oidc_compromise_proof("oidccompromise").await;
    assert!(!result.enabled);
    assert_eq!(result.key_state, "compromised");
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_c37() {
    let audit = oidc_c37_audit_proof("oidcaudit37").await;
    for action in [
        "oidc_client_create",
        "oidc_client_update",
        "oidc_client_rotate",
        "oidc_consent",
        "oidc_revoke",
        "oidc_signing_initialize",
        "oidc_signing_stage",
    ] {
        assert!(
            audit.events.iter().any(|(actual, _)| actual == action),
            "missing {action}"
        );
    }
    for class in ["password", "client_secret", "cookie", "code", "callback"] {
        assert!(
            audit
                .sensitive
                .iter()
                .any(|(kind, value)| *kind == class && !value.is_empty()),
            "missing nonempty {class}"
        );
    }
    assert!(!audit.events.is_empty());
    for (_, event) in &audit.events {
        assert!(event.len() < 2048);
        for (_, secret) in &audit.sensitive {
            assert!(!secret.is_empty());
            assert!(!event.contains(secret.as_str()));
        }
    }
    let compromise = oidc_compromise_proof("oidccompromise37").await;
    assert!(!compromise.enabled);
    assert_eq!(compromise.generation, 2);
    assert_eq!(compromise.key_state, "compromised");
    assert_eq!(compromise.token_status, 503);
    assert!(!compromise.redeemed);
    assert_eq!(compromise.audit_count, 1);
    let signing = oidc_c35_overlap_proof("oidcoverlapaudit37").await;
    for class in ["private_pem", "id_token", "access_token"] {
        assert!(
            signing
                .sensitive
                .iter()
                .any(|(kind, value)| *kind == class && !value.is_empty()),
            "missing nonempty {class}"
        );
    }
    assert!(!signing.audit.is_empty());
    for event in &signing.audit {
        assert!(event.len() < 2048);
        for (_, secret) in &signing.sensitive {
            assert!(!secret.is_empty());
            assert!(!event.contains(secret.as_str()));
        }
    }
    let runbook = include_str!("../docs/realm-oidc-operations.md");
    assert!(runbook.contains("Notify every affected relying party explicitly"));
    assert!(runbook.contains("cached key") && runbook.contains("sessions"));
}

struct OverlapObservation {
    old_subject: String,
    new_subject: String,
    initial_kids: Vec<String>,
    before_retirement: String,
    after_retirement: String,
    before_seconds: i64,
    after_seconds: i64,
    stored_expiry: i64,
    old_expiry: i64,
    signature_kids: Vec<String>,
    audit: Vec<String>,
    sensitive: Vec<(&'static str, String)>,
}
async fn oidc_c35_overlap_proof(name: &str) -> OverlapObservation {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let mut t = token_fixture(name, "openid").await;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let old: serde_json::Value = serde_json::from_str(&body).unwrap();
    let old_jwt = old["id_token"].as_str().unwrap().to_owned();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
    let auth = authorization(&t.client, &t.callback, "openid")
        .replace("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", &challenge);
    let (status, html, headers) = t.b.request("GET", &auth, &[]).await;
    assert!(status.is_redirection(), "{html}");
    t.code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let next = t.dir.join("next.pem");
    let next_public = t.dir.join("next-public.pem");
    let generated = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
        ])
        .arg(&next)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let exported = std::process::Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&next)
        .args(["-pubout", "-out"])
        .arg(&next_public)
        .output()
        .unwrap();
    assert!(exported.status.success());
    let modulus = std::process::Command::new("openssl")
        .args(["rsa", "-in"])
        .arg(&next)
        .args(["-noout", "-modulus"])
        .output()
        .unwrap();
    assert!(modulus.status.success());
    let hex = String::from_utf8(modulus.stdout).unwrap();
    let hex = hex.trim().strip_prefix("Modulus=").unwrap();
    let n: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let jwk = serde_json::json!({"kty":"RSA","kid":"next","alg":"RS256","use":"sig","e":"AQAB","n":URL_SAFE_NO_PAD.encode(n)});
    let jwkfile = t.dir.join("next.json");
    std::fs::write(&jwkfile, jwk.to_string()).unwrap();
    let mut keys: serde_json::Value =
        serde_json::from_slice(&std::fs::read(t.dir.join("keyring.json")).unwrap()).unwrap();
    keys["keys"].as_array_mut().unwrap().push(serde_json::json!({"realm_id":REALM,"kid":"next","private_key_pem":std::fs::read_to_string(&next).unwrap()}));
    let both = t.dir.join("both.json");
    std::fs::write(&both, keys.to_string()).unwrap();
    let urlfile = t.dir.join("operator-url");
    std::fs::write(&urlfile, t.f.url("operator_user")).unwrap();
    let run = |operation: &str, confirm: bool| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_bloc"));
        command
            .args([
                "oidc",
                "keys",
                operation,
                "--realm-id",
                REALM,
                "--kid",
                "next",
                "--jwk-file",
            ])
            .arg(&jwkfile)
            .args(["--expected-generation", "1"]);
        if confirm {
            command.arg("--confirm-replicas-restarted");
        }
        command
            .env("BLOC_DATABASE_URL_FILE", &urlfile)
            .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
            .env("BLOC_OIDC_KEYRING_FILE", &both)
            .output()
            .unwrap()
    };
    let staged = run("stage", false);
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );
    sqlx::query("UPDATE bloc.oidc_signing_key SET published_at=clock_timestamp()-interval '121 seconds' WHERE realm_id=$1::text::uuid AND kid='next'").bind(REALM).execute(&t.f.admin).await.unwrap();
    let activated = run("activate", true);
    assert!(
        activated.status.success(),
        "{}",
        String::from_utf8_lossy(&activated.stderr)
    );
    let config = bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
        .unwrap()
        .with_oidc_keyring(&both)
        .unwrap();
    let storage = bloc::storage::Storage::connect(&t.f.url("runtime_user"), &t.f.ca)
        .await
        .unwrap();
    t.b.app = Browser::with_config(storage, config).await.app;
    let (status, body) = exchange_fixture(&mut t).await;
    assert_eq!(status, 200, "{body}");
    let new: serde_json::Value = serde_json::from_str(&body).unwrap();
    let new_jwt = new["id_token"].as_str().unwrap().to_owned();
    let token_subject = |jwt: &str| {
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        claims["sub"].as_str().unwrap().to_owned()
    };
    let old_subject = token_subject(&old_jwt);
    let new_subject = token_subject(&new_jwt);
    let same_subject = old_subject == new_subject;
    assert!(same_subject, "rotation changed pairwise subject");
    let mut signature_kids = Vec::new();
    for (jwt, key, expected) in [
        (&old_jwt, &t.public, "first"),
        (&new_jwt, &next_public, "next"),
    ] {
        let pieces: Vec<_> = jwt.split('.').collect();
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(pieces[0]).unwrap()).unwrap();
        assert_eq!(header["kid"], expected);
        std::fs::write(
            t.dir.join("verify-input"),
            format!("{}.{}", pieces[0], pieces[1]),
        )
        .unwrap();
        std::fs::write(
            t.dir.join("verify-signature"),
            URL_SAFE_NO_PAD.decode(pieces[2]).unwrap(),
        )
        .unwrap();
        let result = std::process::Command::new("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(key)
            .arg("-signature")
            .arg(t.dir.join("verify-signature"))
            .arg(t.dir.join("verify-input"))
            .output()
            .unwrap();
        assert!(result.status.success());
        signature_kids.push(expected.to_owned());
    }
    let (status, body, _) =
        t.b.request("GET", &format!("/realms/{REALM}/oidc/jwks"), &[])
            .await;
    assert_eq!(status, 200);
    let keys: serde_json::Value = serde_json::from_str(&body).unwrap();
    let kids: Vec<_> = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["kid"].as_str().unwrap())
        .collect();
    assert!(kids.contains(&"first") && kids.contains(&"next"));
    let initial_kids = kids.iter().map(|s| (*s).to_owned()).collect();
    let old_claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(old_jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    let stored:i64=sqlx::query_scalar("SELECT floor(extract(epoch FROM last_token_expiry))::bigint FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    assert_eq!(stored, old_claims["exp"].as_i64().unwrap());
    sqlx::query("UPDATE bloc.oidc_signing_key SET last_token_expiry=clock_timestamp()-interval '59 seconds' WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).execute(&t.f.admin).await.unwrap();
    let before_seconds: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()-last_token_expiry))::bigint FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    let (_, body, _) =
        t.b.request("GET", &format!("/realms/{REALM}/oidc/jwks"), &[])
            .await;
    assert!(body.contains("first"));
    let before_retirement = body.clone();
    sqlx::query("UPDATE bloc.oidc_signing_key SET last_token_expiry=clock_timestamp()-interval '61 seconds' WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).execute(&t.f.admin).await.unwrap();
    let after_seconds: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()-last_token_expiry))::bigint FROM bloc.oidc_signing_key WHERE realm_id=$1::text::uuid AND kid='first'").bind(REALM).fetch_one(&t.f.admin).await.unwrap();
    let (_, body, _) =
        t.b.request("GET", &format!("/realms/{REALM}/oidc/jwks"), &[])
            .await;
    assert!(!body.contains("first"));
    assert!(body.contains("next"));
    let after_retirement = body;
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT to_jsonb(e)::text FROM bloc.security_audit_event e WHERE action LIKE 'oidc_%'",
    )
    .fetch_all(&t.f.admin)
    .await
    .unwrap();
    let private_key = std::fs::read_to_string(&next).unwrap();
    let sensitive = vec![
        ("private_pem", private_key.clone()),
        ("id_token", old_jwt.clone()),
        ("id_token", new_jwt.clone()),
        (
            "access_token",
            old["access_token"].as_str().unwrap().to_owned(),
        ),
        (
            "access_token",
            new["access_token"].as_str().unwrap().to_owned(),
        ),
    ];
    for event in &audit {
        assert!(event.len() < 2048);
        for sensitive in [
            private_key.as_str(),
            old_jwt.as_str(),
            new_jwt.as_str(),
            old["access_token"].as_str().unwrap(),
            new["access_token"].as_str().unwrap(),
        ] {
            assert!(
                !event.contains(sensitive),
                "audit contains signing or bearer material"
            );
        }
    }
    let _ = std::fs::remove_dir_all(t.dir);
    OverlapObservation {
        old_subject,
        new_subject,
        initial_kids,
        before_retirement,
        after_retirement,
        before_seconds,
        after_seconds,
        stored_expiry: stored,
        old_expiry: old_claims["exp"].as_i64().unwrap(),
        signature_kids,
        audit,
        sensitive,
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_overlap_partial() {
    let result = oidc_c35_overlap_proof("oidcoverlappartial").await;
    assert_eq!(result.old_subject, result.new_subject);
}

async fn reference_browser_proof(name: &str) -> serde_json::Value {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit, Payload},
    };
    let mut t = token_fixture(name, "openid").await;
    let callback = "https://rp.example.test:4444/callback";
    let (status, html) = save(&mut t.b, &t.client, "2", callback, true, "admin", false).await;
    assert!(status.is_redirection() || status.is_success(), "{html}");
    let (status, html) = register(&mut t.b, callback).await;
    assert_eq!(status, 200, "{html}");
    let user_client = value(&html, "client-id").to_owned();
    let user_secret = value(&html, "client-secret").to_owned();
    let (status, html) = save(&mut t.b, &user_client, "1", callback, true, "user", false).await;
    assert!(status.is_redirection() || status.is_success(), "{html}");
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let next = t.dir.join("next.pem");
    let generated = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
        ])
        .arg(&next)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let modulus = std::process::Command::new("openssl")
        .args(["rsa", "-in"])
        .arg(&next)
        .args(["-noout", "-modulus"])
        .output()
        .unwrap();
    assert!(modulus.status.success());
    let hex = String::from_utf8(modulus.stdout).unwrap();
    let hex = hex.trim().strip_prefix("Modulus=").unwrap();
    let n: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let next_jwk = t.dir.join("next.json");
    std::fs::write(&next_jwk,serde_json::json!({"kty":"RSA","kid":"next","alg":"RS256","use":"sig","e":"AQAB","n":URL_SAFE_NO_PAD.encode(n)}).to_string()).unwrap();
    let mut keys: serde_json::Value =
        serde_json::from_slice(&std::fs::read(t.dir.join("keyring.json")).unwrap()).unwrap();
    keys["keys"].as_array_mut().unwrap().push(serde_json::json!({"realm_id":REALM,"kid":"next","private_key_pem":std::fs::read_to_string(&next).unwrap()}));
    let both = t.dir.join("both.json");
    std::fs::write(&both, keys.to_string()).unwrap();
    let services =
        service_fixture::services_with_oidc(&t.f, service_fixture::Logs::Discard, &both).await;
    const KEY: &str = "77777777-7777-4777-8777-777777777777";
    const FACTOR: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    let installation: String =
        sqlx::query_scalar("SELECT security_id::text FROM bloc.installation")
            .fetch_one(&t.f.admin)
            .await
            .unwrap();
    let mut envelope = b"BMFA\x01\x01".to_vec();
    envelope.extend_from_slice(uuid::Uuid::parse_str(KEY).unwrap().as_bytes());
    envelope.extend_from_slice(&[5; 24]);
    let mut aad = envelope.clone();
    for id in [&*installation, REALM, USER] {
        aad.extend_from_slice(uuid::Uuid::parse_str(id).unwrap().as_bytes());
    }
    aad.push(1);
    aad.extend_from_slice(uuid::Uuid::parse_str(FACTOR).unwrap().as_bytes());
    aad.extend_from_slice(&1u16.to_be_bytes());
    let cipher = XChaCha20Poly1305::new_from_slice(&[17u8; 32]).unwrap();
    envelope.extend(
        cipher
            .encrypt(
                &XNonce::from([5; 24]),
                Payload {
                    msg: &[9u8; 20],
                    aad: &aad,
                },
            )
            .unwrap(),
    );
    sqlx::query("INSERT INTO bloc.realm_user_factor(id,realm_id,user_id,kind,label) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'totp','Authenticator')").bind(FACTOR).bind(REALM).bind(USER).execute(&t.f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.mfa_encrypted_payload(id,realm_id,user_id,purpose,encryption_key_id,encrypted_payload) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,1,$4::text::uuid,$5)").bind(FACTOR).bind(REALM).bind(USER).bind(KEY).bind(envelope).execute(&t.f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_totp_factor(factor_id,realm_id,user_id,last_accepted_step) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,12345)").bind(FACTOR).bind(REALM).bind(USER).execute(&t.f.admin).await.unwrap();
    sqlx::query("INSERT INTO bloc.realm_user_mfa_state(realm_id,user_id) VALUES($1::text::uuid,$2::text::uuid) ON CONFLICT DO NOTHING").bind(REALM).bind(USER).execute(&t.f.admin).await.unwrap();
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required' WHERE realm_id=$1::text::uuid").bind(REALM).execute(&t.f.admin).await.unwrap();
    let python = std::env::var("BLOC_BROWSER_PYTHON").expect("Playwright Python required");
    let mut command = std::process::Command::new(python);
    command
        .arg("tests/support/oidc_reference_browser.py")
        .env("BLOC_TEST_SPKI", std::env::var("BLOC_TEST_SPKI").unwrap())
        .env("BLOC_TEST_REALM", REALM)
        .env("BLOC_TEST_ADMIN_CLIENT", &t.client)
        .env("BLOC_TEST_ADMIN_SECRET", &t.secret)
        .env("BLOC_TEST_USER_CLIENT", user_client)
        .env("BLOC_TEST_USER_SECRET", user_secret)
        .env("BLOC_TEST_PUBLIC_KEY", &t.public)
        .env("BLOC_TEST_BINARY", env!("CARGO_BIN_EXE_bloc"))
        .env("BLOC_TEST_NEXT_JWK", &next_jwk)
        .env("BLOC_TEST_SERVICE_DIR", &services.directory)
        .env("BLOC_TEST_DATABASE", &t.f.database)
        .env(
            "BLOC_TEST_SERVICE_PIDS",
            services
                .children
                .iter()
                .map(|c| c.id().to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
        .env(
            "BLOC_DATABASE_URL_FILE",
            services.directory.join("operator"),
        )
        .env("BLOC_DATABASE_CA_FILE", &t.f.ca)
        .env("BLOC_OIDC_KEYRING_FILE", &both);
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let observation = stdout
        .lines()
        .find_map(|line| line.strip_prefix("OIDC_OBSERVATION="))
        .expect("missing reference RP observation");
    serde_json::from_str(observation).unwrap()
}

#[tokio::test]
#[ignore = "real browser, separate-origin RP, TLS proxy"]
async fn browser_oidc_reference() {
    let rp = reference_browser_proof("oidcbrowserreference").await;
    assert_eq!(rp["old_sub"], rp["restore_sub"]);
}

// C35 and C38 inspect the same live journey when batched in one test process.
// An exact invocation always starts its own browser, database and services.
async fn rollover_journey() -> &'static serde_json::Value {
    static JOURNEY: tokio::sync::OnceCell<serde_json::Value> = tokio::sync::OnceCell::const_new();
    JOURNEY
        .get_or_init(|| reference_browser_proof("oidcrolloverbrowser"))
        .await
}

#[tokio::test]
#[ignore = "warm reference client, TLS proxy and browser"]
async fn oidc_c35() {
    let overlap = oidc_c35_overlap_proof("oidcoverlap35").await;
    assert_eq!(overlap.signature_kids, ["first", "next"]);
    assert_eq!(overlap.old_subject, overlap.new_subject);
    assert!(overlap.initial_kids.contains(&"first".to_owned()));
    assert!(overlap.initial_kids.contains(&"next".to_owned()));
    assert_eq!(overlap.stored_expiry, overlap.old_expiry);
    assert_eq!(overlap.before_seconds, 59);
    assert!(overlap.after_seconds >= 61);
    assert!(overlap.before_retirement.contains("first"));
    assert!(!overlap.after_retirement.contains("first"));
    assert!(overlap.after_retirement.contains("next"));
    let rp = rollover_journey().await;
    assert_eq!(rp["old_kid"], "first");
    assert_eq!(rp["new_kid"], "next");
    assert_eq!(rp["old_signature_verified"], true);
    assert_eq!(rp["new_signature_verified"], true);
    assert_eq!(rp["old_sub"], rp["new_sub"]);
}

// The live component only. Full C38 also requires official acceptance and maintainer review.
#[tokio::test]
#[ignore = "live realm MFA, separate-origin RP, TLS, guarded rollover and restore"]
async fn oidc_c38() {
    let rp = rollover_journey().await;
    assert_eq!(rp["notices_acknowledged"], 2);
    assert_eq!(rp["both_approvals"], true);
    assert_eq!(rp["old_signature_verified"], true);
    assert_eq!(rp["new_signature_verified"], true);
    assert_eq!(rp["old_kid"], "first");
    assert_eq!(rp["new_kid"], "next");
    assert_eq!(rp["fenced_status"], 503);
    assert_eq!(rp["restored_issuer"], true);
    assert!(rp["old_sub"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(rp["old_sub"], rp["new_sub"]);
    assert_eq!(rp["old_sub"], rp["restore_sub"]);
}

#[tokio::test]
#[ignore = "external OpenID Foundation conformance-suite and TLS fixture"]
async fn oidc_oidf_provider_plan() {
    let mut t = token_fixture("oidcoidfsuite", "openid").await;
    let callback = "https://suite.example.test:18443/test/a/bloc/callback";
    let mut registrations = Vec::new();
    // Keep both Basic roles distinct. The third is a negative control:
    // this issuer does not support credentials in the token request body.
    for _ in 0..3 {
        let (status, html) = register(&mut t.b, callback).await;
        assert_eq!(status, 200);
        let client = value(&html, "client-id").to_owned();
        let secret = value(&html, "client-secret").to_owned();
        let (status, _) = save(&mut t.b, &client, "1", callback, true, "admin", true).await;
        assert_eq!(status, 303);
        registrations.push((client, secret));
    }
    let services = service_fixture::services_with_oidc(
        &t.f,
        service_fixture::Logs::Discard,
        &t.dir.join("keyring.json"),
    )
    .await;
    let script = std::env::var("BLOC_OIDF_HELPER").expect("OIDF helper required");
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("python3")
            .arg(script)
            .env("BLOC_TEST_REALM", REALM)
            .env("BLOC_TEST_CLIENT", &registrations[0].0)
            .env("BLOC_TEST_SECRET", &registrations[0].1)
            .env("BLOC_TEST_CLIENT2", &registrations[1].0)
            .env("BLOC_TEST_SECRET2", &registrations[1].1)
            .env("BLOC_TEST_BODY_CLIENT", &registrations[2].0)
            .env("BLOC_TEST_BODY_SECRET", &registrations[2].1)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
    assert!(
        output.status.success(),
        "Official plan did not pass. Review the redacted module record."
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn oidc_csp_scope() {
    let (_f, mut b, client, _, _) = pending_consent("oidccsp").await;
    let (status, _, headers) = b
        .request(
            "GET",
            &authorization(&client, "https://rp.example.test/callback", "openid"),
            &[],
        )
        .await;
    assert_eq!(status, 200);
    let csp = headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("form-action 'self' https://rp.example.test"));
    assert_eq!(
        csp.split(';')
            .map(str::trim)
            .find(|part| part.starts_with("form-action ")),
        Some("form-action 'self' https://rp.example.test")
    );
    assert!(csp.contains("frame-ancestors 'none'"));
    let (status, _, headers) = b
        .request(
            "GET",
            &authorization(&client, "https://attacker.example.test/callback", "openid"),
            &[],
        )
        .await;
    assert!(!status.is_redirection());
    let csp = headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("form-action 'self';"));
    assert!(!csp.contains("attacker.example.test"));
}

include!("realm_oidc/broker.rs");
include!("realm_oidc/broker_ownership.rs");

include!("realm_oidc/broker_account.rs");

include!("realm_oidc/broker_sessions.rs");

include!("realm_oidc/authorization_form.rs");
include!("realm_oidc/interoperability.rs");

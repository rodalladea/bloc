#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c14() {
    let mut b = BrokerFixture::enabled("brokerc14").await;
    // workforce.test deliberately has no DNS record. Success requires the explicit
    // private address and certificate authority under the registered origin.
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(b.up.dir.join("bindings.json")).unwrap()).unwrap();
    config["bindings"][0]["addresses"] = serde_json::json!({});
    let invalid = b.up.dir.join("untrusted.json");
    std::fs::write(&invalid, config.to_string()).unwrap();
    assert!(
        bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
            .unwrap()
            .with_broker_bindings(&invalid)
            .is_err()
    );
    for mode in ["redirect", "untrusted", "oversize", "timeout"] {
        b.up.state(serde_json::json!({"mode":mode}));
        let csrf = b.browser.token(&format!("/realms/{REALM}/login")).await;
        let (s, html, _) = b
            .browser
            .request(
                "POST",
                &format!("/realms/{REALM}/broker/{}/start", b.id),
                &[("csrf", &csrf)],
            )
            .await;
        assert_eq!(s, 503, "{mode}");
        assert!(html.contains("local sign-in"));
    }
    b.up.state(serde_json::json!({}));
    for mode in [
        "token_redirect",
        "token_oversize",
        "jwks_redirect",
        "jwks_oversize",
    ] {
        let auth = b.begin().await;
        let callback = b.prepare(&auth, mode, "synthetic-first");
        let (status, html, _) = b.browser.request("GET", &callback, &[]).await;
        assert_eq!(status, 503, "{mode}");
        assert!(html.contains("Start sign-in again"));
    }
    assert!(b.up.observations("forbidden").is_empty());
    b.browser.cookies.clear();
    b.up.state(serde_json::json!({}));
    for _ in 0..5 {
        b.begin().await;
    }
    let before = b.up.observations("discovery").len();
    let csrf = b.browser.token(&format!("/realms/{REALM}/login")).await;
    let (status, _, headers) = b
        .browser
        .request(
            "POST",
            &format!("/realms/{REALM}/broker/{}/start", b.id),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));
    assert_eq!(b.up.observations("discovery").len(), before);
    assert!(
        b.browser
            .request("GET", &format!("/realms/{REALM}/login"), &[])
            .await
            .1
            .contains("name=\"password\"")
    );
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c15() {
    for mode in ["rollover", "unknown"] {
        let mut b = BrokerFixture::enabled(&format!("brokerc15_{mode}")).await;
        let a = b.begin().await;
        let cb = b.prepare(&a, mode, "synthetic-first");
        assert_eq!(
            b.browser.request("GET", &cb, &[]).await.0,
            if mode == "rollover" { 303 } else { 400 }
        );
        assert_eq!(b.up.observations("jwks").len(), 2);
    }
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c16() {
    let mut b = BrokerFixture::enabled("brokerc16").await;
    let a = b.begin().await;
    let cb = b.prepare(&a, "ambiguous", "synthetic-first");
    let (s, html, _) = b.browser.request("GET", &cb, &[]).await;
    assert!(s.is_client_error() || s.is_server_error());
    assert!(html.contains("Start sign-in again"));
    assert_eq!(b.up.observations("exchange").len(), 1);
    assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 400);
    assert_eq!(b.up.observations("exchange").len(), 1);
    let fresh = b.begin().await;
    assert_ne!(a, fresh);
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c17() {
    let mut b = BrokerFixture::enabled("brokerc17").await;
    let (app, _) = created(&mut b.admin).await;
    assert!(
        save(
            &mut b.admin,
            &app,
            "1",
            "https://rp.example.test/callback",
            true,
            "admin",
            true
        )
        .await
        .0
        .is_redirection()
    );
    let (s, html, h) = b
        .browser
        .request(
            "GET",
            &authorization(&app, "https://rp.example.test/callback", "openid"),
            &[],
        )
        .await;
    assert_eq!(s, 303, "{html}");
    let login = h["location"].to_str().unwrap();
    let i = login.split_once("?interaction=").unwrap().1;
    sqlx::query("UPDATE bloc.oidc_interaction SET expires_at=now()+interval '2 minutes' WHERE id=$1::text::uuid").bind(i).execute(&b.f.admin).await.unwrap();
    let csrf = b.browser.token(login).await;
    let (s, html, h) = b
        .browser
        .request(
            "POST",
            &format!("/realms/{REALM}/broker/{}/start", b.id),
            &[("csrf", &csrf), ("interaction", i)],
        )
        .await;
    assert_eq!(s, 303, "{html}");
    let a = url::Url::parse(h["location"].to_str().unwrap()).unwrap();
    let cb = b.prepare(&a, "", "synthetic-first");
    let (bounded,protected):(bool,bool)=sqlx::query_as("SELECT a.expires_at=i.expires_at,octet_length(a.verifier_envelope)>43 FROM bloc.realm_broker_attempt a JOIN bloc.oidc_interaction i ON i.id=a.interaction_id").fetch_one(&b.f.admin).await.unwrap();
    assert!(bounded && protected);
    sqlx::query("UPDATE bloc.oidc_interaction SET expires_at=now()")
        .execute(&b.f.admin)
        .await
        .unwrap();
    assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 400);
    assert!(b.up.observations("exchange").is_empty());
    assert_eq!(b.counts().await, (0, 0, 0, 0));
    sqlx::query("UPDATE bloc.realm_broker_attempt SET expires_at=now()")
        .execute(&b.f.admin)
        .await
        .unwrap();
    let a = b.begin().await;
    let cb = b.prepare(&a, "", "synthetic-first");
    assert_eq!(b.browser.request("GET", &cb, &[]).await.0, 303);
    let (rows,erased):(i64,bool)=sqlx::query_as("SELECT count(*),bool_and(verifier_envelope IS NULL AND subject='EmployeeSubject' AND verified_email='EMPLOYEE@example.test') FROM bloc.realm_broker_attempt").fetch_one(&b.f.admin).await.unwrap();
    assert_eq!((rows, erased), (1, true));
    let mut owner = realm_password_browser(&b.f).await;
    let account_csrf = owner
        .token(&format!("/realms/{REALM}/account/profile"))
        .await;
    let account_browser = bloc::request_security::digest(
        &owner.cookies[&format!("__Host-bloc-realm-{REALM}-account")],
    );
    let session =
        bloc::request_security::digest(&owner.cookies[&format!("__Host-bloc-realm-{REALM}")]);
    let state = bloc::request_security::encode(&[61; 32]);
    let digest = bloc::request_security::digest(&state);
    sqlx::query("UPDATE bloc.realm_user_session SET expires_at=now()+interval '2 minutes' WHERE session_digest=$1").bind(session.as_slice()).execute(&b.f.admin).await.unwrap();
    let result:String=sqlx::query_scalar("SELECT bloc.broker_start($1::text::uuid,$2::text::uuid,2,$3,$4,$5,sha256('nonce'::bytea),sha256('envelope'::bytea),NULL,NULL,$6,true)")
        .bind(REALM).bind(&b.id).bind(account_browser.as_slice()).bind(bloc::request_security::decode(&account_csrf).unwrap().as_slice()).bind(digest.as_slice()).bind(session.as_slice()).fetch_one(&b.f.pool("runtime_user").await).await.unwrap();
    assert_eq!(result, "ok");
    let bounded:bool=sqlx::query_scalar("SELECT a.expires_at=s.expires_at FROM bloc.realm_broker_attempt a JOIN bloc.realm_user_session s ON a.initiating_session_id=s.id AND a.realm_id=s.realm_id WHERE a.state_digest=$1").bind(digest.as_slice()).fetch_one(&b.f.admin).await.unwrap();
    assert!(bounded);
    sqlx::query("UPDATE bloc.realm_user_session SET expires_at=now() WHERE session_digest=$1")
        .bind(session.as_slice())
        .execute(&b.f.admin)
        .await
        .unwrap();
    let cb = format!("{}?state={state}&code=synthetic-code", b.callback());
    let before = b.up.observations("exchange").len();
    assert_eq!(owner.request("GET", &cb, &[]).await.0, 400);
    assert_eq!(b.up.observations("exchange").len(), before);
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c18() {
    for (n, sql) in [
        "UPDATE bloc.realm_identity_provider SET enabled=false,version=version+1",
        "UPDATE bloc.realm_identity_provider SET version=version+1",
        "UPDATE bloc.realm SET status='suspended'",
        "DELETE FROM bloc.realm_form_state WHERE purpose='anonymous'",
        "UPDATE bloc.installation SET recovery_required=true",
    ]
    .iter()
    .enumerate()
    {
        let mut b = BrokerFixture::enabled(&format!("brokerc18_{n}")).await;
        let a = b.begin().await;
        let cb = b.prepare(&a, "paused", "synthetic-first");
        b.other.cookies = b.browser.cookies.clone();
        let callback = b.other.request("GET", &cb, &[]);
        let change = async {
            for _ in 0..150 {
                if !b.up.observations("exchange").is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(b.up.observations("exchange").len(), 1);
            sqlx::raw_sql(*sql).execute(&b.f.admin).await.unwrap();
            std::fs::write(b.up.dir.join("resume"), "ok").unwrap();
        };
        let ((status, _, _), ()) = tokio::join!(callback, change);
        assert!(!status.is_redirection());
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
async fn broker_c19() {
    use std::sync::{Arc, Mutex};
    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let b = BrokerFixture::enabled("brokerc19").await;
    let mut b = b;
    let a = b.begin().await;
    let cb = b.prepare(&a, "signature", "synthetic-first");
    let log = Capture(Default::default());
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (status, html, _) = b.browser.request("GET", &cb, &[]).await;
    assert_eq!(status, 400);
    let reference = html
        .split("Reference ")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap();
    assert_eq!(reference.len(), 43);
    let output = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(output.contains("broker return refused"));
    assert!(output.contains(reference));
    for value in [
        "synthetic-code",
        "synthetic-first",
        "discarded-fixture-access-token",
        "/callback?",
        &cb,
    ] {
        assert!(!output.contains(value));
        assert!(!html.contains(value));
    }
}

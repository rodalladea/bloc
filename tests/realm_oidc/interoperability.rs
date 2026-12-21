#[tokio::test]
#[ignore = "two confidential clients, PostgreSQL TLS, Chromium and Keycloak"]
async fn browser_oidc_two_clients() {
    interop_browser("oidctwoclients", false).await;
}

#[tokio::test]
#[ignore = "two replicas, PostgreSQL TLS, Chromium and disposable Keycloak providers"]
async fn browser_oidc_provider_cutoff() {
    interop_browser("oidccutoff", true).await;
}

async fn interop_browser(name: &str, cutoff: bool) {
    let mut t = token_fixture(name, "openid").await;
    let mut run = std::process::Command::new(std::env::var("BLOC_BROWSER_PYTHON").unwrap());
    run.arg("tests/support/oidc_interop_browser.py")
        .env("BLOC_TEST_REALM", REALM)
        .env("BLOC_TEST_DATABASE", &t.f.database)
        .env("BLOC_TEST_CUTOFF", if cutoff { "1" } else { "0" });
    for (suffix, host, mode) in [
        ("", "a.example.test:4454", "user"),
        ("2", "b.example.test:4445", "admin"),
    ] {
        let callback = format!("https://{host}/callback");
        let (status, html) = register(&mut t.b, &callback).await;
        assert_eq!(status, 200);
        let id = value(&html, "client-id");
        let secret = value(&html, "client-secret");
        assert_eq!(
            save(&mut t.b, id, "1", &callback, true, mode, true).await.0,
            303
        );
        run.env(format!("BLOC_TEST_CLIENT{suffix}"), id)
            .env(format!("BLOC_TEST_SECRET{suffix}"), secret);
    }
    for (id, label, var) in [
        (WORKFORCE, "Workforce", "BLOC_TEST_WORKFORCE_ISSUER"),
        (
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "Alternate",
            "BLOC_TEST_Q_ISSUER",
        ),
    ] {
        if label == "Alternate" && !cutoff {
            continue;
        }
        sqlx::query("INSERT INTO bloc.realm_identity_provider(realm_id,id,display_name,issuer,client_id,enabled,ever_enabled,binding_revision,first_login_mode) VALUES($1::text::uuid,$2::text::uuid,$3,$4,'bloc-broker',true,true,1,'create_on_first_login')")
            .bind(REALM).bind(id).bind(label).bind(std::env::var(var).unwrap())
            .execute(&t.f.admin).await.unwrap();
    }
    let _ = enrolled_totp_browser(&t.f, USER).await;
    sqlx::query("UPDATE bloc.realm_authentication_settings SET mfa_mode='required',mfa_recovery_codes_enabled=false,registration_enabled=false WHERE realm_id=$1::text::uuid")
        .bind(REALM).execute(&t.f.admin).await.unwrap();
    let services = service_fixture::services_on_ports(
        &t.f,
        service_fixture::Logs::Discard,
        Some(&t.dir.join("keyring.json")),
        [31011, 31012],
    )
    .await;
    let output = tokio::task::spawn_blocking(move || run.output().unwrap())
        .await
        .unwrap();
    drop(services);
    let _ = std::fs::remove_dir_all(t.dir);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    if cutoff {
        assert_eq!(
            result["order"],
            serde_json::json!(["snapshot", "disable", "commit refused"])
        );
        assert_eq!(result["independent_sessions"], 2);
    } else {
        assert_eq!(result["distinct_sectors"], true);
        assert_eq!(result["replay_exchanges"], 0);
    }
}

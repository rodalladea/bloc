include!("broker_fixture.rs");
fn providers() -> String {
    format!("/admin/realms/{REALM}/identity-providers")
}

async fn draft(b: &mut Browser, name: &str, issuer: &str) -> String {
    let path = providers();
    let csrf = b.token(&path).await;
    let (status, body, headers) = b
        .request(
            "POST",
            &path,
            &[
                ("csrf", &csrf),
                ("name", name),
                ("issuer", issuer),
                ("client_id", "bloc-client"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    let path = headers["location"].to_str().unwrap();
    assert!(path.starts_with(&format!("{}/", providers())));
    path.to_owned()
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c01() {
    let (_, mut b) = start("brokerc01").await;
    let (status, html, _) = b.request("GET", &providers(), &[]).await;
    assert_eq!(status, 200);
    assert!(html.contains("No identity providers"));
    assert!(html.contains("Create provider"));
    let (status, html, _) = b
        .request("GET", &format!("/realms/{REALM}/login"), &[])
        .await;
    assert_eq!(status, 200);
    assert!(html.contains("name=\"password\""));
    assert!(!html.contains("/broker/"));
    draft(&mut b, "Corporate", "https://id.example.test/realm").await;
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c02() {
    let (f, mut b) = start("brokerc02").await;
    let path = draft(&mut b, "Corporate", "https://id.example.test/realm").await;
    let provider = path.rsplit('/').next().unwrap();
    let (status, html, _) = b.request("GET", &path, &[]).await;
    assert_eq!(status, 200);
    for value in [
        "Corporate",
        "https://id.example.test/realm",
        "bloc-client",
        "Not provisioned",
        "Disabled",
        "existing_only",
        &format!("https://bloc.example.test/realms/{REALM}/broker/{provider}/callback"),
    ] {
        assert!(html.contains(value), "{value}");
    }
    let row: (bool,String) = sqlx::query_as("SELECT enabled,first_login_mode FROM bloc.realm_identity_provider WHERE realm_id=$1::text::uuid AND id=$2::text::uuid").bind(REALM).bind(provider).fetch_one(&f.admin).await.unwrap();
    assert_eq!(row, (false, "existing_only".into()));
    let (_, login, _) = b
        .request("GET", &format!("/realms/{REALM}/login"), &[])
        .await;
    assert!(!login.contains("Corporate"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c06() {
    let (_, mut b) = start("brokerc06").await;
    let path = draft(&mut b, "Before", "https://id.example.test").await;
    let csrf = b.token(&path).await;
    for (name, expected) in [("Newer", 303), ("Stale", 409)] {
        let (status, _, _) = b
            .request(
                "POST",
                &path,
                &[
                    ("csrf", &csrf),
                    ("version", "1"),
                    ("action", "save"),
                    ("name", name),
                    ("issuer", "https://id.example.test"),
                    ("client_id", "bloc-client"),
                    ("first_login_mode", "existing_only"),
                ],
            )
            .await;
        assert_eq!(status, expected);
    }
    let (_, html, _) = b.request("GET", &path, &[]).await;
    assert!(html.contains("Newer"));
    assert!(!html.contains("value=\"Stale\""));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn broker_c07() {
    let (f, mut b) = start("brokerc07").await;
    let fields = [
        ("name", "Unauthorized"),
        ("issuer", "https://id.example.test"),
        ("client_id", "test"),
    ];
    assert_eq!(b.request("POST", &providers(), &fields).await.0, 403);
    let mut realm_user = realm_password_browser(&f).await;
    let (_, _, location) = realm_user.request("POST", &providers(), &fields).await;
    assert_eq!(location["location"], "/admin/login?expired=1");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.realm_identity_provider")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

include!("broker_returns.rs");

include!("broker_failures.rs");

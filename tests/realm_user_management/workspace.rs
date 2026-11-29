#[tokio::test]
#[ignore = "TLS fixture"]
async fn directory_workspace_navigation() {
    let (f, mut b) = signed("workspace_navigation").await;
    let (s, _, h) = b.request("GET", "/admin", &[]).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], "/admin/realms");
    create_realm(&mut b, REALM, "Acme").await;
    let (_, _, h) = b.request("GET", "/admin", &[]).await;
    assert_eq!(h["location"], format!("/admin/realms/{REALM}/users"));
    create_realm(&mut b, OTHER, "Acme").await;
    let (_, _, h) = b.request("GET", "/admin", &[]).await;
    assert_eq!(h["location"], "/admin/realms");
    let (s, html, h) = b
        .request("GET", &format!("/admin/realms/{OTHER}/users"), &[])
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("aria-label=\"Workspace menu\""));
    assert!(html.contains(&format!("href=\"/admin/realms/{REALM}/users\"")));
    assert!(html.contains(&format!("href=\"/admin/realms/{OTHER}/authentication\"")));
    assert!(
        h.get_all("set-cookie")
            .iter()
            .any(|v| v.to_str().unwrap().contains("__Host-bloc-workspace="))
    );
    let (_, _, h) = b.request("GET", "/admin", &[]).await;
    assert_eq!(h["location"], format!("/admin/realms/{OTHER}/users"));
    let (s, _, h) = raw(
        &b,
        "GET",
        "/admin",
        String::new(),
        &[("hx-request", "true")],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["hx-redirect"], format!("/admin/realms/{OTHER}/users"));
    sqlx::query("UPDATE bloc.realm SET status='suspended' WHERE id=$1::text::uuid")
        .bind(OTHER)
        .execute(&f.admin)
        .await
        .unwrap();
    let (s, html, _) = b
        .request("GET", &format!("/admin/realms/{OTHER}/users"), &[])
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("Realm · Suspended"));
    let (_, _, h) = b.request("GET", "/admin", &[]).await;
    assert_eq!(h["location"], format!("/admin/realms/{OTHER}/users"));
    let (s, html, _) = b.request("GET", "/admin?installation=1", &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("Installation details"));
    for preference in ["https://example.test", "../../login", USER] {
        b.cookies
            .insert("__Host-bloc-workspace".into(), preference.into());
        let (_, _, h) = b.request("GET", "/admin", &[]).await;
        assert_eq!(h["location"], "/admin/realms");
    }
    b.cookies
        .insert("__Host-bloc-workspace".into(), OTHER.into());
    b.cookies.remove("__Host-bloc-admin");
    let (_, _, h) = b.request("GET", "/admin", &[]).await;
    assert_eq!(h["location"], "/admin/login?expired=1");
}

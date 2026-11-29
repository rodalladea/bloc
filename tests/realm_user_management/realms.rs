#[tokio::test]
#[ignore = "TLS fixture"]
async fn directory_c01() {
    let (f, mut b) = signed("directoryc01").await;
    let (s, h, _) = b.request("GET", "/admin/realms", &[]).await;
    assert_eq!(s, 200, "{h}");
    assert!(h.contains("No realms yet"));
    assert!(h.contains("Create realm"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.realm")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn directory_c02() {
    let (f, mut b) = signed("directoryc02").await;
    let lower = database_time(&f).await;
    create_realm(&mut b, REALM, " Acme ").await;
    let (s, h, _) = b
        .request("GET", &format!("/admin/realms/{REALM}"), &[])
        .await;
    assert_eq!(s, 200);
    assert!(h.contains("Acme"));
    assert!(h.contains(REALM));
    assert!(h.contains("Active"));
    let row: (String, String, i64, bool) = sqlx::query_as(
        "SELECT name,status,version,created_at=updated_at FROM bloc.realm WHERE id=$1::text::uuid",
    )
    .bind(REALM)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(row, ("Acme".into(), "active".into(), 1, true));
    metadata(&f, &h, false, lower, true).await;
}
check!(directory_c03, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    create_realm(&mut b, OTHER, "Acme").await;
    let (_, h, _) = b.request("GET", "/admin/realms", &[]).await;
    assert!(h.contains(REALM) && h.contains(OTHER));
    assert_eq!(events(&f).await, 2);
});
check!(directory_c04, f, b, {
    let csrf = b.token("/admin/realms/new").await;
    let (status, _, _) = b
        .request(
            "POST",
            "/admin/realms",
            &[("csrf", &csrf), ("creation_id", REALM)],
        )
        .await;
    assert_eq!(status, 422);
    for name in [
        "".into(),
        "  ".into(),
        "bad\nname".into(),
        "a".repeat(129),
        "😀".repeat(129),
    ] {
        let (s, h, _) = b
            .request(
                "POST",
                "/admin/realms",
                &[("csrf", &csrf), ("creation_id", REALM), ("name", &name)],
            )
            .await;
        assert_eq!(s, 422, "{h}");
        assert!(h.contains("control characters"));
        if !name.contains('\n') {
            assert!(h.contains(&format!("value=\"{name}\"")));
        }
    }
    assert_eq!(events(&f).await, 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bloc.realm")
            .fetch_one(&f.admin)
            .await
            .unwrap(),
        0
    );
    create_realm(&mut b, REALM, &"😀".repeat(128)).await;
});
check!(directory_c05, f, b, {
    let csrf = b.token("/admin/realms/new").await;
    let mut c = Browser::new(&f).await;
    c.cookies = b.cookies.clone();
    let fields = [
        ("csrf", csrf.as_str()),
        ("creation_id", REALM),
        ("name", "Acme"),
    ];
    let (a, z) = tokio::join!(
        b.request("POST", "/admin/realms", &fields),
        c.request("POST", "/admin/realms", &fields)
    );
    let mut codes = [a.0.as_u16(), z.0.as_u16()];
    codes.sort();
    assert_eq!(codes, [303, 409]);
    assert!((a.1 + &z.1).contains("Review existing realm"));
    assert_eq!(events(&f).await, 1);
    let original = realm_row(&f).await;
    assert_eq!((original.0.as_str(), original.2), ("Acme", 1));
    let (s, h, _) = b
        .request(
            "POST",
            "/admin/realms",
            &[
                ("csrf", &csrf),
                ("creation_id", REALM),
                ("name", "Replacement"),
            ],
        )
        .await;
    assert_eq!(s, 409);
    assert!(h.contains(&format!("href=\"{}\">Review existing realm", realm_path())));
    assert_eq!(realm_row(&f).await, original);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bloc.realm")
            .fetch_one(&f.admin)
            .await
            .unwrap(),
        1
    );
    assert_eq!(events(&f).await, 1);
});
check!(directory_c06, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    assert_eq!(
        user(&mut b, REALM, USER, "Alice@example.com", "").await.0,
        303
    );
    let old = realm_row(&f).await;
    let lower = database_time(&f).await;
    assert_eq!(
        edit(
            &mut b,
            &realm_path(),
            &[("name", "Renamed"), ("version", "1")]
        )
        .await
        .0,
        303
    );
    let new = realm_row(&f).await;
    assert_eq!((new.0, new.2), ("Renamed".into(), 2));
    assert_ne!(old.3, new.3);
    let parent: String = sqlx::query_scalar("SELECT realm_id::text FROM bloc.realm_user")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(parent, REALM);
    let (_, html, _) = b.request("GET", &realm_path(), &[]).await;
    metadata(&f, &html, false, lower, false).await;
});
check!(directory_c07, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let old = user_row(&f).await;
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("status", "suspended"), ("version", "1")]
        )
        .await
        .0,
        303
    );
    assert_eq!(user_row(&f).await, old);
    assert_eq!(realm_row(&f).await.1, "suspended");
    let (_, h, _) = b.request("GET", &realm_path(), &[]).await;
    assert!(h.contains("user statuses"));
    assert!(h.contains(">Suspended</span>"));
});
check!(directory_c08, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", user_path()),
            &[("status", "suspended"), ("version", "1")]
        )
        .await
        .0,
        303
    );
    for (v, s) in [("1", "suspended"), ("2", "active")] {
        assert_eq!(
            edit(
                &mut b,
                &format!("{}/status", realm_path()),
                &[("status", s), ("version", v)]
            )
            .await
            .0,
            303
        );
    }
    assert_eq!(realm_row(&f).await.1, "active");
    assert_eq!(user_row(&f).await.2, "suspended");
    let (s, h, _) = b.request("GET", &realm_path(), &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains(">Active</span>"));
});
check!(directory_c09, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    edit(
        &mut b,
        &format!("{}/status", realm_path()),
        &[("status", "suspended"), ("version", "1")],
    )
    .await;
    assert_eq!(
        user(&mut b, REALM, USER, "Alice@example.com", "").await.0,
        303
    );
    assert_eq!(
        edit(
            &mut b,
            &user_path(),
            &[("email", "Bob@example.com"), ("version", "1")]
        )
        .await
        .0,
        303
    );
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", user_path()),
            &[("status", "suspended"), ("version", "2")]
        )
        .await
        .0,
        303
    );
    assert_eq!(
        edit(
            &mut b,
            &realm_path(),
            &[("name", "Renamed"), ("version", "2")]
        )
        .await
        .0,
        303
    );
    let (_, h, _) = b.request("GET", &user_path(), &[]).await;
    assert!(h.contains("This realm is suspended"));
    assert_eq!(realm_row(&f).await.1, "suspended");
    let (s, h, _) = b.request("GET", "/admin/realms", &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains(REALM));
    assert!(h.contains("Renamed"));
    assert!(h.contains("Suspended"));
});
check!(directory_c10, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    let csrf = b.token(&realm_path()).await;
    let mut c = Browser::new(&f).await;
    c.cookies = b.cookies.clone();
    let a = [("csrf", csrf.as_str()), ("name", "One"), ("version", "1")];
    let z = [("csrf", csrf.as_str()), ("name", "Two"), ("version", "1")];
    let path = realm_path();
    let (a, z) = tokio::join!(b.request("POST", &path, &a), c.request("POST", &path, &z));
    let mut codes = [a.0.as_u16(), z.0.as_u16()];
    codes.sort();
    assert_eq!(codes, [303, 409]);
    let winner = if a.0 == 303 { "One" } else { "Two" };
    let snapshot = realm_row(&f).await;
    assert_eq!(
        (snapshot.0.as_str(), snapshot.1.as_str(), snapshot.2),
        (winner, "active", 2)
    );
    assert!((a.1 + &z.1).contains("Reload current record"));
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("status", "suspended"), ("version", "1")]
        )
        .await
        .0,
        409
    );
    assert_eq!(events(&f).await, 2);
    assert_eq!(realm_row(&f).await, snapshot);
});
check!(directory_c11, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    let old = realm_row(&f).await;
    assert_eq!(
        edit(
            &mut b,
            &realm_path(),
            &[("name", " Acme "), ("version", "1")]
        )
        .await
        .0,
        303
    );
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("status", "active"), ("version", "1")]
        )
        .await
        .0,
        303
    );
    assert_eq!(old, realm_row(&f).await);
    assert_eq!(events(&f).await, 1);
});
check!(directory_c12, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    edit(
        &mut b,
        &realm_path(),
        &[("name", "Renamed"), ("version", "1")],
    )
    .await;
    let mut c = Browser::new(&f).await;
    c.cookies = b.cookies.clone();
    let (s, h, _) = c.request("GET", &realm_path(), &[]).await;
    assert_eq!(s, 200);
    assert!(h.contains("Renamed"));
    assert!(h.contains(REALM));
    assert!(h.contains(">2<"));
    assert!(h.contains(">Active</span>"));
    let mut processes = services(&f, Logs::Discard).await;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: bloc.example.test:4443\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 192.0.2.4\r\nCookie: __Host-bloc-admin={}\r\nConnection: close\r\n\r\n",
        realm_path(),
        b.cookies["__Host-bloc-admin"]
    );
    let read = |request: &str| {
        use std::io::{Read, Write};
        let mut socket = std::net::TcpStream::connect(("127.0.0.1", 31001)).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        socket.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    let first = read(&request);
    assert!(first.starts_with("HTTP/1.1 200"));
    assert!(first.contains("Renamed"));
    processes.children[0].kill().unwrap();
    processes.children[0].wait().unwrap();
    processes.children[0] = spawn_service(&f, &processes.directory, 31001, Logs::Discard);
    for attempt in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", 31001)).is_ok() {
            break;
        }
        assert!(attempt < 99);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let restarted = read(&request);
    assert!(restarted.starts_with("HTTP/1.1 200"));
    assert!(restarted.contains("Renamed"));
    assert!(restarted.contains(REALM));
    assert!(restarted.contains(">2<"));
    assert!(restarted.contains(">Active</span>"));
});
async fn seed_realms(b: &mut Browser, n: usize) {
    for i in 1..=n {
        create_realm(b, &format!("00000000-0000-4000-8000-{i:012}"), "Repeated").await;
    }
}
fn next(html: &str) -> String {
    html.split("rel=\"next\" href=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .replace("&amp;", "&")
}
check!(directory_c13, f, b, {
    seed_realms(&mut b, 51).await;
    sqlx::query("UPDATE bloc.realm SET created_at='2026-01-01T00:00:00Z'")
        .execute(&f.admin)
        .await
        .unwrap();
    let (_, h, _) = b.request("GET", "/admin/realms", &[]).await;
    assert_eq!(h.matches("<tr data-record=").count(), 50);
    let (_, last, _) = b.request("GET", &next(&h), &[]).await;
    assert_eq!(last.matches("<tr data-record=").count(), 1);
    assert!(h.contains("50 realms on this page"));
    assert!(last.contains("1 realm on this page"));
    assert!(last.contains(r#"href="/admin/realms">First page</a>"#));
    let (_, end, _) = b
        .request(
            "GET",
            &format!("/admin/realms?cursor={}.{REALM}", i64::MAX),
            &[],
        )
        .await;
    assert!(end.contains("No more realms"));
    assert!(!end.contains("No realms yet"));
    for i in 1..=50 {
        let id = format!("00000000-0000-4000-8000-{i:012}");
        assert!(h.contains(&id));
        assert!(!row_ids(&last).contains(&id));
    }
    assert!(last.contains("00000000-0000-4000-8000-000000000051"));
    assert!(!last.contains("rel=\"next\""));
    assert!(!h.contains("Search"));
    assert_eq!(events(&f).await, 51);
    no_extra_list_controls(&h);
    assert_eq!(
        row_ids(&h),
        (1..=50)
            .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
            .collect::<Vec<_>>()
    );
    sqlx::query("UPDATE bloc.realm SET created_at='2026-01-01T00:00:00Z'::timestamptz + (substring(id::text,25)::bigint % 7)*interval '1 second'").execute(&f.admin).await.unwrap();
    let expected: Vec<String> =
        sqlx::query_scalar("SELECT id::text FROM bloc.realm ORDER BY created_at,id")
            .fetch_all(&f.admin)
            .await
            .unwrap();
    let (_, first, _) = b.request("GET", "/admin/realms", &[]).await;
    let (_, last, _) = b.request("GET", &next(&first), &[]).await;
    assert_eq!(row_ids(&first), expected[..50]);
    assert_eq!(row_ids(&last), expected[50..]);
    assert!(!last.contains("rel=\"next\""));
    no_extra_list_controls(&last);
});
check!(directory_c14, f, b, {
    let (_, h, _) = b.request("GET", "/admin/realms/new", &[]).await;
    assert!(h.contains(">Cancel</a>"));
    assert_eq!(events(&f).await, 0);
    create_realm(&mut b, REALM, "Acme").await;
    let (_, h, _) = b
        .request(
            "GET",
            &format!("{}/status?status=suspended&version=1", realm_path()),
            &[],
        )
        .await;
    assert!(h.contains("Suspend this realm?"));
    assert!(h.contains(REALM));
    assert!(h.contains("name=\"version\" value=\"1\""));
    assert_eq!(events(&f).await, 1);
});

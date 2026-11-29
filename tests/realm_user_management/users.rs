check!(directory_c15, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    let (s, h, _) = b
        .request("GET", &format!("{}/users", realm_path()), &[])
        .await;
    assert_eq!(s, 200);
    for text in ["No users yet", "Create user", "Acme", REALM] {
        assert!(h.contains(text));
    }
    assert_eq!(events(&f).await, 1);
});
check!(directory_c16, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    let lower = database_time(&f).await;
    let (s, h, r) = user(&mut b, REALM, USER, " Alice@EXAMPLE.com ", " Alice ").await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(r["location"], user_path());
    let row = user_row(&f).await;
    assert_eq!(
        (row.0, row.1, row.2, row.3),
        (
            "Alice@example.com".into(),
            Some("Alice".into()),
            "active".into(),
            1
        )
    );
    let (_, h, _) = b.request("GET", &user_path(), &[]).await;
    for text in [
        USER,
        REALM,
        "Unverified",
        "Sign-in also requires credentials and an active realm. Suspension ends sessions and access links.",
    ] {
        assert!(h.contains(text));
    }
    let equal: bool = sqlx::query_scalar("SELECT created_at=updated_at FROM bloc.realm_user")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert!(equal);
    assert!(h.contains(">Active</span>"));
    let lifecycle = h
        .split("<h2>User status</h2>")
        .nth(1)
        .unwrap()
        .split("<dl>")
        .next()
        .unwrap();
    assert!(lifecycle.contains(">Active</span>"));
    metadata(&f, &h, true, lower, true).await;
});
check!(directory_c17, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    create_realm(&mut b, OTHER, "Contoso").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    assert_eq!(
        user(&mut b, OTHER, OTHER, "Alice@example.com", "").await.0,
        303
    );
    let changed = edit(
        &mut b,
        &user_path(),
        &[("email", "Bob@example.com"), ("version", "1")],
    )
    .await;
    assert_eq!(changed.0, 303);
    assert_eq!(changed.2["location"], user_path());
    assert_eq!(user_row(&f).await.0, "Bob@example.com");
    let other_name: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM bloc.realm_user WHERE id=$1::text::uuid")
            .bind(OTHER)
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(other_name, None);
    let row: (String, i64, String) =
        sqlx::query_as("SELECT email,version,status FROM bloc.realm_user WHERE id=$1::text::uuid")
            .bind(OTHER)
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(row, ("Alice@example.com".into(), 1, "active".into()));
});
check!(directory_c18, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    edit(
        &mut b,
        &format!("{}/status", user_path()),
        &[("status", "suspended"), ("version", "1")],
    )
    .await;
    for email in ["Alice@EXAMPLE.com", " Alice@example.com "] {
        assert_eq!(user(&mut b, REALM, OTHER, email, "").await.0, 409);
    }
    assert_eq!(
        user(&mut b, REALM, OTHER, "alice@example.com", "").await.0,
        303
    );
    assert_eq!(events(&f).await, 4);
});
check!(directory_c19, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    for email in [
        "Alice@",
        "é@example.com",
        "a b@example.com",
        "a..b@example.com",
    ] {
        assert!(bloc::credentials::normalize_email(email).is_err());
        assert_eq!(user(&mut b, REALM, USER, email, "").await.0, 422);
    }
    for email in [
        format!("{}@example.com", "a".repeat(65)),
        format!("a@{}.test", "b".repeat(64)),
        ".a@example.com".into(),
        "a.@example.com".into(),
        "a@-example.com".into(),
        "a@example-.com".into(),
        "a@example..com".into(),
        format!(
            "{}@{}.{}.{}",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        ),
    ] {
        assert!(bloc::credentials::normalize_email(&email).is_err());
        assert_eq!(user(&mut b, REALM, USER, &email, "").await.0, 422);
    }
    assert_eq!(events(&f).await, 1);
    assert_eq!(
        user(&mut b, REALM, USER, "Alice+tag@EXAMPLE.com", "")
            .await
            .0,
        303
    );
    assert_eq!(user_row(&f).await.0, "Alice+tag@example.com");
    let maximum = format!(
        "{}@{}.{}.{}",
        "a".repeat(64),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(maximum.len(), 254);
    assert_eq!(user(&mut b, REALM, OTHER, &maximum, "").await.0, 303);
    let old = user_row(&f).await;
    let n = events(&f).await;
    let (status, html, _) = edit(
        &mut b,
        &user_path(),
        &[("email", "bad email"), ("version", "1")],
    )
    .await;
    assert_eq!(status, 422);
    assert!(html.contains("id=\"email-error\""));
    assert!(html.contains("Enter a valid ASCII email address, up to 254 bytes."));
    assert_eq!(user_row(&f).await, old);
    assert_eq!(events(&f).await, n);
});
check!(directory_c20, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    for name in ["bad\nname".into(), "a".repeat(129), "😀".repeat(129)] {
        let (s, h, _) = user(&mut b, REALM, USER, "Alice@example.com", &name).await;
        assert_eq!(s, 422);
        assert!(h.contains("Control characters"));
        if !name.contains('\n') {
            assert!(h.contains(&format!("name=\"display_name\" value=\"{name}\"")));
        }
    }
    assert_eq!(events(&f).await, 1);
    assert_eq!(
        user(&mut b, REALM, USER, "Alice@example.com", "  ").await.0,
        303
    );
    assert_eq!(user_row(&f).await.1, None);
    let maximum = "😀".repeat(128);
    assert_eq!(
        edit(
            &mut b,
            &user_path(),
            &[
                ("email", "Alice@example.com"),
                ("display_name", &maximum),
                ("version", "1")
            ]
        )
        .await
        .0,
        303
    );
    assert_eq!(user_row(&f).await.1, Some(maximum));
});
check!(directory_c21, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "Alice").await;
    let old = user_row(&f).await;
    let original_targets: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id::text,realm_id::text,realm_user_id::text FROM bloc.security_audit_event ORDER BY id",
    )
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let lower = database_time(&f).await;
    assert_eq!(
        edit(
            &mut b,
            &user_path(),
            &[
                ("email", " Alice@EXAMPLE.com "),
                ("display_name", " Alice "),
                ("version", "1")
            ]
        )
        .await
        .0,
        303
    );
    assert_eq!(old, user_row(&f).await);
    assert_eq!(events(&f).await, 2);
    assert_eq!(
        edit(
            &mut b,
            &user_path(),
            &[
                ("email", "Bob@example.com"),
                ("display_name", "Bob"),
                ("version", "1")
            ]
        )
        .await
        .0,
        303
    );
    let new = user_row(&f).await;
    assert_eq!(new.3, 2);
    assert_ne!(old.4, new.4);
    assert_eq!(
        (&new.0, &new.1, &new.2),
        (
            &"Bob@example.com".to_string(),
            &Some("Bob".to_string()),
            &old.2
        )
    );
    let parent: String =
        sqlx::query_scalar("SELECT realm_id::text FROM bloc.realm_user WHERE id=$1::text::uuid")
            .bind(USER)
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(parent, REALM);
    let preserved:Vec<(String,Option<String>,Option<String>)>=sqlx::query_as("SELECT id::text,realm_id::text,realm_user_id::text FROM bloc.security_audit_event WHERE id::text=ANY($1) ORDER BY id").bind(original_targets.iter().map(|r|r.0.clone()).collect::<Vec<_>>()).fetch_all(&f.admin).await.unwrap();
    assert_eq!(preserved, original_targets);
    let (_, h, _) = b.request("GET", &user_path(), &[]).await;
    metadata(&f, &h, true, lower, false).await;
});
check!(directory_c22, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let parent = realm_row(&f).await;
    for (v, s) in [("1", "suspended"), ("2", "active"), ("3", "active")] {
        let before = user_row(&f).await;
        assert_eq!(
            edit(
                &mut b,
                &format!("{}/status", user_path()),
                &[("status", s), ("version", v)]
            )
            .await
            .0,
            303
        );
        let after = user_row(&f).await;
        assert_eq!(after.2, s);
        if v == "3" {
            assert_eq!(before, after);
        }
        let (_, h, _) = b.request("GET", &user_path(), &[]).await;
        assert!(h.contains(USER));
        let expected = if s == "active" { "Active" } else { "Suspended" };
        assert!(h.contains(&format!(">{expected}</span>")));
    }
    assert_eq!(user_row(&f).await.3, 3);
    assert_eq!(events(&f).await, 4);
    assert_eq!(parent, realm_row(&f).await);
});
check!(directory_c23, _f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    for (tv, uv, text) in [
        ("1", "1", "Active"),
        ("1", "1", "Realm suspended"),
        ("2", "1", "Realm suspended and user suspended"),
    ] {
        let (_, h, _) = b.request("GET", &user_path(), &[]).await;
        assert!(h.contains("Combined directory status"));
        assert_eq!(record_value(&h, "Combined directory status"), text);
        assert!(h.contains("Sign-in also requires credentials and an active realm. Suspension ends sessions and access links."));
        if tv == "1" && uv == "1" && text == "Active" {
            edit(
                &mut b,
                &format!("{}/status", realm_path()),
                &[("version", tv), ("status", "suspended")],
            )
            .await;
        } else if text == "Realm suspended" {
            assert!(h.contains(text));
            edit(
                &mut b,
                &format!("{}/status", user_path()),
                &[("version", uv), ("status", "suspended")],
            )
            .await;
        } else {
            assert!(h.contains(text));
        }
    }
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", realm_path()),
            &[("version", "2"), ("status", "active")]
        )
        .await
        .0,
        303
    );
    let (_, h, _) = b.request("GET", &user_path(), &[]).await;
    assert_eq!(record_value(&h, "Realm status"), "Active");
    assert_eq!(
        record_value(&h, "Combined directory status"),
        "User suspended"
    );
    assert!(h.contains("Sign-in also requires credentials and an active realm. Suspension ends sessions and access links."));
});
check!(directory_c24, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    for field in ["realm_id", "roles", "verified", "password"] {
        assert_eq!(
            edit(
                &mut b,
                &user_path(),
                &[
                    ("email", "Bob@example.com"),
                    ("version", "1"),
                    (field, OTHER)
                ]
            )
            .await
            .0,
            422
        );
    }
    let csrf = b.token(&user_path()).await;
    for path in [
        "/admin/realms".into(),
        realm_path(),
        format!("{}/status", realm_path()),
        format!("{}/users", realm_path()),
        user_path(),
        format!("{}/status", user_path()),
    ] {
        let (status, _, _) = b
            .request(
                "POST",
                &path,
                &[
                    ("csrf", &csrf),
                    ("creation_id", OTHER),
                    ("name", "Changed"),
                    ("email", "Bob@example.com"),
                    ("version", "1"),
                    ("status", "suspended"),
                    ("roles", "owner"),
                ],
            )
            .await;
        assert_eq!(status, 422);
    }
    assert_eq!(user_row(&f).await.3, 1);
    assert_eq!(events(&f).await, 2);
});
check!(directory_c25, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    create_realm(&mut b, OTHER, "Contoso").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let csrf = b.token(&user_path()).await;
    for target in [USER, OTHER] {
        let path = format!("/admin/realms/{OTHER}/users/{target}");
        for (method, suffix, fields) in [
            ("GET", "", vec![]),
            (
                "POST",
                "",
                vec![
                    ("csrf", csrf.as_str()),
                    ("email", "Bob@example.com"),
                    ("version", "1"),
                ],
            ),
            (
                "POST",
                "/status",
                vec![
                    ("csrf", csrf.as_str()),
                    ("status", "suspended"),
                    ("version", "1"),
                ],
            ),
        ] {
            let (s, h, _) = b.request(method, &format!("{path}{suffix}"), &fields).await;
            assert_eq!(s, 404, "{h}");
            assert!(!h.contains("Alice@example.com"));
        }
    }
    let pool = f.pool("runtime_user").await;
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("SELECT set_config('bloc.realm_id',$1,false)")
        .bind(REALM)
        .execute(&mut *connection)
        .await
        .unwrap();
    let session = sec::digest(&b.cookies["__Host-bloc-admin"]);
    let rows = sqlx::query(
        "SELECT * FROM bloc.directory_users($1,$2::text::uuid,$3::text::uuid,NULL,NULL)",
    )
    .bind(session.as_slice())
    .bind(OTHER)
    .bind(USER)
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    assert!(rows.is_empty());
    for operation in ["user_update", "user_status"] {
        let outcome:String=sqlx::query_scalar("SELECT bloc.directory_mutate($1,$2,$3::text::uuid,$4::text::uuid,1,'Wrong@example.com',NULL,'suspended')").bind(session.as_slice()).bind(operation).bind(OTHER).bind(USER).fetch_one(&mut *connection).await.unwrap();
        assert_eq!(outcome, "missing");
    }
    for (method, suffix) in [("GET", ""), ("POST", ""), ("POST", "/status")] {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("csrf", csrf.as_str()),
                ("email", "Wrong@example.com"),
                ("version", "1"),
                ("status", "suspended"),
            ])
            .finish();
        let a = format!("/admin/realms/{OTHER}/users/{USER}{suffix}");
        let z = format!("/admin/realms/{OTHER}/users/{OTHER}{suffix}");
        let (ac, ah, _) = raw(&b, method, &a, body.clone(), &[("hx-request", "true")]).await;
        let (zc, zh, _) = raw(&b, method, &z, body, &[("hx-request", "true")]).await;
        assert_eq!(ac, 404);
        assert_eq!(zc, 404);
        assert_eq!(ah, zh);
        assert!(!ah.contains("Alice@example.com"));
    }
    assert_eq!(events(&f).await, 3);
});
check!(directory_c26, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    let csrf = b.token(&format!("{}/users/new", realm_path())).await;
    let mut c = Browser::new(&f).await;
    c.cookies = b.cookies.clone();
    let a = [
        ("csrf", csrf.as_str()),
        ("creation_id", USER),
        ("email", "Alice@EXAMPLE.com"),
    ];
    let z = [
        ("csrf", csrf.as_str()),
        ("creation_id", OTHER),
        ("email", " Alice@example.com "),
    ];
    let path = format!("{}/users", realm_path());
    let (a, z) = tokio::join!(b.request("POST", &path, &a), c.request("POST", &path, &z));
    let mut codes = [a.0.as_u16(), z.0.as_u16()];
    codes.sort();
    assert_eq!(codes, [303, 409]);
    let first: String = sqlx::query_scalar("SELECT id::text FROM bloc.realm_user")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    let second = "44444444-4444-4444-8444-444444444444";
    assert_eq!(
        user(&mut b, REALM, second, "Second@example.com", "")
            .await
            .0,
        303
    );
    let left = format!("{}/users/{first}", realm_path());
    let right = format!("{}/users/{second}", realm_path());
    let csrf = b.token(&left).await;
    c.cookies = b.cookies.clone();
    let a = [
        ("csrf", csrf.as_str()),
        ("email", "Shared@EXAMPLE.com"),
        ("email_confirmed", "true"),
        ("version", "1"),
    ];
    let z = [
        ("csrf", csrf.as_str()),
        ("email", " Shared@example.com "),
        ("email_confirmed", "true"),
        ("version", "1"),
    ];
    let (a, z) = tokio::join!(b.request("POST", &left, &a), c.request("POST", &right, &z));
    let mut codes = [a.0.as_u16(), z.0.as_u16()];
    codes.sort();
    assert_eq!(codes, [303, 409]);
    assert_eq!(events(&f).await, 4);
});
check!(directory_c27, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    create_realm(&mut b, OTHER, "Contoso").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let original = user_row(&f).await;
    let (s, h, _) = user(&mut b, REALM, USER, "Bob@example.com", "Replacement").await;
    assert_eq!(s, 409);
    assert!(h.contains("Review existing user"));
    assert!(h.contains(&format!("href=\"{}\">Review existing user", user_path())));
    assert_eq!(user_row(&f).await, original);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bloc.realm_user")
            .fetch_one(&f.admin)
            .await
            .unwrap(),
        1
    );
    let (s, h, _) = user(&mut b, OTHER, USER, "Bob@example.com", "").await;
    assert_eq!(s, 409);
    assert!(!h.contains("Review existing user"));
    assert!(!h.contains(USER));
    assert!(!h.contains("Alice@example.com"));
    assert_eq!(events(&f).await, 3);
});
check!(directory_c28, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let csrf = b.token(&user_path()).await;
    let mut c = Browser::new(&f).await;
    c.cookies = b.cookies.clone();
    let a = [
        ("csrf", csrf.as_str()),
        ("email", "Bob@example.com"),
        ("email_confirmed", "true"),
        ("version", "1"),
    ];
    let z = [
        ("csrf", csrf.as_str()),
        ("status", "suspended"),
        ("version", "1"),
    ];
    let p = user_path();
    let status = format!("{p}/status");
    let (a, z) = tokio::join!(b.request("POST", &p, &a), c.request("POST", &status, &z));
    let mut codes = [a.0.as_u16(), z.0.as_u16()];
    codes.sort();
    assert_eq!(codes, [303, 409]);
    assert_eq!(events(&f).await, 3);
});
check!(directory_c29, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    create_realm(&mut b, OTHER, "Contoso").await;
    user(&mut b, OTHER, OTHER, "Other@example.com", "").await;
    for i in 1..=51 {
        assert_eq!(
            user(
                &mut b,
                REALM,
                &format!("00000000-0000-4000-8000-{i:012}"),
                &format!("User{i}@example.com"),
                ""
            )
            .await
            .0,
            303
        );
    }
    let path = format!("{}/users", realm_path());
    let (_, h, _) = b.request("GET", &path, &[]).await;
    assert_eq!(h.matches("<tr data-record=").count(), 50);
    assert!(!h.contains("Other@example.com"));
    let (_, last, _) = b.request("GET", &next(&h), &[]).await;
    assert_eq!(last.matches("<tr data-record=").count(), 1);
    assert_eq!(events(&f).await, 54);
    sqlx::query("UPDATE bloc.realm_user SET created_at='2026-01-01T00:00:00Z'::timestamptz + (substring(id::text,25)::bigint % 7)*interval '1 second' WHERE realm_id=$1::text::uuid").bind(REALM).execute(&f.admin).await.unwrap();
    let expected: Vec<String> = sqlx::query_scalar(
        "SELECT id::text FROM bloc.realm_user WHERE realm_id=$1::text::uuid ORDER BY created_at,id",
    )
    .bind(REALM)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let (_, first, _) = b.request("GET", &path, &[]).await;
    let (_, last, _) = b.request("GET", &next(&first), &[]).await;
    assert_eq!(row_ids(&first), expected[..50]);
    assert_eq!(row_ids(&last), expected[50..]);
    assert!(!first.split("<main").nth(1).unwrap().contains(OTHER));
    assert!(!last.split("<main").nth(1).unwrap().contains(OTHER));
    assert!(!last.contains("rel=\"next\""));
    no_extra_list_controls(&first);
    no_extra_list_controls(&last);
});

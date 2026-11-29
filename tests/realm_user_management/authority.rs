check!(directory_c30, f, b, {
    create_realm(&mut b, REALM, "Private").await;
    user(&mut b, REALM, USER, "Private@example.com", "").await;
    let mut unauth = Browser::new(&f).await;
    for path in [
        "/admin/realms".into(),
        "/admin/realms/new".into(),
        realm_path(),
        format!("{}/status", realm_path()),
        format!("{}/users", realm_path()),
        format!("{}/users/new", realm_path()),
        user_path(),
        format!("{}/status", user_path()),
    ] {
        for method in ["GET", "POST"] {
            let (s, h, r) = unauth.request(method, &path, &[]).await;
            assert_eq!(s, 303, "{path}: {h}");
            assert_eq!(r["location"], "/admin/login?expired=1");
            assert!(!h.contains("Private"));
        }
    }
    for path in [
        "/admin/realms".into(),
        "/admin/realms/new".into(),
        realm_path(),
        format!("{}/status", realm_path()),
        format!("{}/users", realm_path()),
        format!("{}/users/new", realm_path()),
        user_path(),
        format!("{}/status", user_path()),
    ] {
        for method in ["GET", "POST"] {
            let (status, html, headers) = raw(
                &unauth,
                method,
                &path,
                String::new(),
                &[("hx-request", "true")],
            )
            .await;
            assert_eq!(status, 401);
            assert_eq!(headers["hx-redirect"], "/admin/login?expired=1");
            assert!(!html.contains("Private"));
        }
    }
    let snapshot = user_row(&f).await;
    let n = events(&f).await;
    sqlx::query("UPDATE bloc.administrator_session SET last_activity_at=clock_timestamp()-interval '30 minutes'").execute(&f.admin).await.unwrap();
    for method in ["GET", "POST"] {
        for enhanced in [false, true] {
            let extra = if enhanced {
                vec![("hx-request", "true")]
            } else {
                vec![]
            };
            let (code, h, headers) = raw(&b, method, &user_path(), String::new(), &extra).await;
            assert_eq!(code, if enhanced { 401 } else { 303 });
            assert_eq!(
                headers[if enhanced { "hx-redirect" } else { "location" }],
                "/admin/login?expired=1"
            );
            assert!(!h.contains("Private"));
        }
    }
    assert_eq!(user_row(&f).await, snapshot);
    assert_eq!(events(&f).await, n);
    b.login().await;
    f.operator.invalidate_access().await.unwrap();
    let (s, h, _) = b.request("GET", &realm_path(), &[]).await;
    assert_eq!(s, 303);
    assert!(!h.contains("Private"));
});
#[tokio::test]
#[ignore = "TLS fixture"]
async fn directory_c31() {
    for mode in ["signout", "password", "restore"] {
        for before in [false, true] {
            let f = Fixture::new(&format!("directoryorder{mode}{before}")).await;
            let code = sec::digest(&sec::encode(&[1; 32]));
            f.operator.issue_setup_code(&code).await.unwrap();
            f.runtime
                .claim_owner(&code, common::EMAIL, common::HASH)
                .await
                .unwrap();
            assert!(
                f.runtime
                    .authenticate(&[9; 32], 1, &[8; 32], &[7; 32], None)
                    .await
                    .unwrap()
            );
            let mut lock = f.admin.begin().await.unwrap();
            sqlx::query("SELECT id FROM bloc.installation WHERE id=1 FOR UPDATE")
                .execute(&mut *lock)
                .await
                .unwrap();
            let runtime = f.pool("runtime_user").await;
            if before {
                let outcome:String=sqlx::query_scalar("SELECT bloc.directory_mutate($1,'realm_create',$2::text::uuid,NULL,0,'Acme',NULL,NULL)").bind(&[9u8;32][..]).bind(REALM).fetch_one(&mut *lock).await.unwrap();
                assert_eq!(outcome, "ok");
            }
            let revoke = match mode {
                "signout" => "SELECT bloc.sign_out($1)",
                "password" => {
                    "SELECT bloc.replace_password($1,1,'synthetic-replacement-hash',false)"
                }
                _ => "SELECT bloc.invalidate_access()",
            };
            // Revoke while holding the same installation lock, then let a separate runtime connection contend.
            if mode == "restore" {
                sqlx::query(revoke).execute(&mut *lock).await.unwrap();
            } else {
                sqlx::query(revoke)
                    .bind(&[9u8; 32][..])
                    .execute(&mut *lock)
                    .await
                    .unwrap();
            }
            let job = tokio::spawn(async move {
                sqlx::query_scalar::<_,String>("SELECT bloc.directory_mutate($1,'realm_create',$2::text::uuid,NULL,0,'Wrong',NULL,NULL)").bind(&[9u8;32][..]).bind(OTHER).fetch_one(&runtime).await
            });
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            assert!(!job.is_finished());
            lock.commit().await.unwrap();
            let error = job.await.unwrap().unwrap_err();
            assert_eq!(
                error.as_database_error().unwrap().code().as_deref(),
                Some("28000")
            );
            assert_eq!(events(&f).await, if before { 1 } else { 0 });
        }
    }
}
check!(directory_c32, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let csrf = b.token(&realm_path()).await;
    let valid = format!("csrf={csrf}&name=Wrong&version=1");
    let routes = [
        "/admin/realms".into(),
        realm_path(),
        format!("{}/status", realm_path()),
        format!("{}/users", realm_path()),
        user_path(),
        format!("{}/status", user_path()),
    ];
    for path in routes {
        for (body, headers, expected) in [
            (
                valid.clone(),
                vec![("origin", "https://foreign.example")],
                403,
            ),
            (
                valid.clone(),
                vec![("content-type", "application/json")],
                415,
            ),
            ("x".repeat(16385), vec![], 413),
            (format!("{valid}&csrf={csrf}"), vec![], 400),
            ("bad=%GG".into(), vec![], 400),
            ("csrf=invalid".into(), vec![], 403),
        ] {
            let (status, html, _) = raw(&b, "POST", &path, body, &headers).await;
            assert_eq!(status, expected, "{path}: {html}");
        }
    }
    let (s, _, _) = b
        .request(
            "POST",
            &realm_path(),
            &[("csrf", "wrong"), ("name", "Wrong"), ("version", "1")],
        )
        .await;
    assert_eq!(s, 403);
    let csrf = b.token(&realm_path()).await;
    let second_session = sec::encode(&[12; 32]);
    let second_browser = sec::encode(&[13; 32]);
    assert!(
        f.runtime
            .authenticate(
                &sec::digest(&second_session),
                1,
                &sec::digest(&second_browser),
                &[14; 32],
                None
            )
            .await
            .unwrap()
    );
    let wrong_session = format!(
        "__Host-bloc-admin={second_session}; __Host-bloc-csrf={}",
        b.cookies["__Host-bloc-csrf"]
    );
    assert_eq!(
        raw(
            &b,
            "POST",
            &realm_path(),
            format!("csrf={csrf}&name=Wrong&version=1"),
            &[("cookie", &wrong_session)]
        )
        .await
        .0,
        403
    );
    let wrong_browser = format!(
        "__Host-bloc-admin={}; __Host-bloc-csrf={second_browser}",
        b.cookies["__Host-bloc-admin"]
    );
    assert_eq!(
        raw(
            &b,
            "POST",
            &realm_path(),
            format!("csrf={csrf}&name=Wrong&version=1"),
            &[("cookie", &wrong_browser)]
        )
        .await
        .0,
        403
    );
    sqlx::query("UPDATE bloc.administrator_form_state SET created_at=statement_timestamp()-interval '31 minutes',expires_at=statement_timestamp()-interval '1 minute'").execute(&f.admin).await.unwrap();
    assert_eq!(
        b.request(
            "POST",
            &realm_path(),
            &[("csrf", &csrf), ("name", "Wrong"), ("version", "1")]
        )
        .await
        .0,
        403
    );
    sqlx::query("DELETE FROM bloc.administrator_admission_bucket WHERE scope='form_issue_source'")
        .execute(&f.admin)
        .await
        .unwrap();
    let cookie = format!("__Host-bloc-admin={}", b.cookies["__Host-bloc-admin"]);
    for _ in 0..10 {
        assert_eq!(
            raw(
                &b,
                "GET",
                "/admin/realms/new",
                String::new(),
                &[("cookie", &cookie)]
            )
            .await
            .0,
            200
        );
    }
    let (status, html, headers) = raw(
        &b,
        "GET",
        "/admin/realms/new",
        String::new(),
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, 429);
    assert!(
        headers["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u32>()
            .unwrap()
            > 0
    );
    assert!(html.contains("Reload form"));
    let _services = services(&f, Logs::Discard).await;
    use std::io::{Read, Write};
    let mut socket = std::net::TcpStream::connect(("127.0.0.1", 31001)).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: bloc.example.test:4443\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 192.0.2.4\r\nOrigin: https://bloc.example.test:4443\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: __Host-bloc-admin={}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        realm_path(),
        b.cookies["__Host-bloc-admin"]
    );
    socket.write_all(head.as_bytes()).unwrap();
    for size in [8192, 8192, 1] {
        socket
            .write_all(format!("{size:X}\r\n").as_bytes())
            .unwrap();
        socket.write_all(&vec![b'x'; size]).unwrap();
        socket.write_all(b"\r\n").unwrap();
    }
    socket.write_all(b"0\r\n\r\n").unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    assert_eq!(events(&f).await, 2);
});
check!(directory_c33, f, b, {
    create_realm(&mut b, REALM, "Acme").await;
    user(&mut b, REALM, USER, "Alice@example.com", "").await;
    let original = user_row(&f).await;
    let csrf = b.token(&realm_path()).await;
    f.fail_audit(true).await;
    let (s, h, _) = b
        .request(
            "POST",
            &realm_path(),
            &[("csrf", &csrf), ("name", "Wrong"), ("version", "1")],
        )
        .await;
    assert_eq!(s, 503);
    assert!(!h.contains("Acme"));
    assert_eq!(realm_row(&f).await.0, "Acme");
    assert_eq!(
        edit(
            &mut b,
            &user_path(),
            &[("email", "Wrong@example.com"), ("version", "1")]
        )
        .await
        .0,
        503
    );
    assert_eq!(
        edit(
            &mut b,
            &format!("{}/status", user_path()),
            &[("status", "suspended"), ("version", "1")]
        )
        .await
        .0,
        503
    );
    assert_eq!(
        user(&mut b, REALM, OTHER, "New@example.com", "").await.0,
        503
    );
    assert_eq!(user_row(&f).await, original);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.realm_user")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(users, 1);
    assert_eq!(events(&f).await, 2);
    f.fail_audit(false).await;
    let root = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(Fixture::options("probe", "probe"))
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE {} ALLOW_CONNECTIONS false",
        f.database
    )))
    .execute(&root)
    .await
    .unwrap();
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND usename='runtime_user'").bind(&f.database).execute(&f.admin).await.unwrap();
    for method in ["GET", "POST"] {
        let (status, h, _) = b
            .request(
                method,
                &realm_path(),
                &[
                    ("csrf", &csrf),
                    ("name", "Unavailable change"),
                    ("version", "1"),
                ],
            )
            .await;
        assert_eq!(status, 503);
        assert!(!h.contains("No realms yet"));
        assert!(!h.contains("Acme"));
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE {} ALLOW_CONNECTIONS true",
        f.database
    )))
    .execute(&root)
    .await
    .unwrap();
    assert_eq!(realm_row(&f).await.0, "Acme");
    assert_eq!(user_row(&f).await, original);
    assert_eq!(events(&f).await, 2);
    sqlx::query("UPDATE public._sqlx_migrations SET checksum='invalid'::bytea WHERE version=3")
        .execute(&f.admin)
        .await
        .unwrap();
    let (s, h, _) = b.request("GET", "/admin/realms", &[]).await;
    assert_eq!(s, 503);
    assert!(!h.contains("No realms yet"));
});

#[tokio::test]
#[ignore = "TLS fixture"]
async fn shared_admission() {
    let f = Fixture::new("accessadmit").await;
    for _ in 0..10 {
        assert_eq!(
            f.runtime
                .reserve(&[("credential_source", [1; 32], 1)])
                .await
                .unwrap(),
            0
        );
    }
    assert!(
        f.runtime
            .reserve(&[("credential_source", [1; 32], 1)])
            .await
            .unwrap()
            > 0
    );
    assert_eq!(
        f.runtime
            .reserve(&[("password_change", [2; 32], 2)])
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        f.runtime
            .reserve(&[("password_change", [2; 32], 2)])
            .await
            .unwrap(),
        0
    );
    assert!(
        f.runtime
            .reserve(&[("password_change", [2; 32], 2)])
            .await
            .unwrap()
            > 0
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn admission_races() {
    let f = Fixture::new("accessadmitrace").await;
    for _ in 0..9 {
        assert_eq!(
            f.runtime
                .reserve(&[("credential_source", [1; 32], 1)])
                .await
                .unwrap(),
            0
        )
    }
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        f.runtime.reserve(&[("credential_source", [1; 32], 1)]),
        other.reserve(&[("credential_source", [1; 32], 1)])
    );
    let values = [a.unwrap(), b.unwrap()];
    assert_eq!(values.iter().filter(|&&x| x == 0).count(), 1);
    assert_eq!(values.iter().filter(|&&x| x > 0).count(), 1);
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bloc.administrator_admission_bucket")
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert!(
        f.runtime
            .reserve(&[
                ("credential_source", [1; 32], 1),
                ("login_identifier", [8; 32], 1)
            ])
            .await
            .unwrap()
            > 0
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM bloc.administrator_admission_bucket")
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(before, after);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn admission_capacity() {
    let f = Fixture::new("accesscapacity").await;
    sqlx::query("INSERT INTO bloc.administrator_admission_bucket SELECT 'credential_source',sha256(i::text::bytea),ARRAY[clock_timestamp()],clock_timestamp()+interval '2 minutes' FROM generate_series(1,10000) i").execute(&f.admin).await.unwrap();
    assert_eq!(
        f.runtime
            .reserve(&[("credential_source", [9; 32], 1)])
            .await
            .unwrap(),
        -1
    );
    let existing: Vec<u8> = sqlx::query_scalar(
        "SELECT subject_digest FROM bloc.administrator_admission_bucket LIMIT 1",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(
        f.runtime
            .reserve(&[("credential_source", existing.try_into().unwrap(), 1)])
            .await
            .unwrap(),
        0
    );
    sqlx::query("UPDATE bloc.administrator_admission_bucket SET expires_at=clock_timestamp()-interval '1 second'").execute(&f.admin).await.unwrap();
    assert_eq!(
        f.runtime
            .reserve(&[("credential_source", [9; 32], 1)])
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn hash_backpressure() {
    let worker = PasswordWorker::new();
    let worker2 = worker.clone();
    let first = tokio::spawn(async move { worker2.hash("a synthetic password".into()).await });
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(
        worker.hash("another synthetic password".into()).await,
        Err(bloc::credentials::Error::Capacity)
    );
    assert!(first.await.unwrap().is_ok());
    let f = Fixture::new("accesshashunavail").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let csrf = b.token("/admin/login").await;
    sqlx::query("ALTER FUNCTION bloc.reserve_admission(text[],bytea[],integer[]) RENAME TO disabled_admission").execute(&f.admin).await.unwrap();
    let (s, _, _) = b
        .request(
            "POST",
            "/admin/login",
            &[
                ("csrf", &csrf),
                ("email", "Owner@example.test"),
                ("password", "a synthetic password"),
            ],
        )
        .await;
    assert_eq!(s, 503);
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn admission_full_contract() {
    let f = Fixture::new("accessfullbounds").await;
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    for (scope, limit) in [
        ("credential_source", 10),
        ("login_identifier", 10),
        ("operator_code", 10),
        ("password_change", 5),
        ("hash_work", 30),
    ] {
        for i in 0..limit {
            assert_eq!(
                if i % 2 == 0 {
                    f.runtime.reserve(&[(scope, [61; 32], 1)]).await
                } else {
                    other.reserve(&[(scope, [61; 32], 1)]).await
                }
                .unwrap(),
                0,
                "{scope} {i}"
            );
        }
        assert!(
            other.reserve(&[(scope, [61; 32], 1)]).await.unwrap() > 0,
            "{scope}"
        );
        let bounded:bool=sqlx::query_scalar("SELECT cardinality(admitted_at)=$2 AND expires_at-admitted_at[cardinality(admitted_at)]=interval '2 minutes' FROM bloc.administrator_admission_bucket WHERE scope=$1").bind(scope).bind(limit).fetch_one(&f.admin).await.unwrap();
        assert!(bounded);
        sqlx::query("UPDATE bloc.administrator_admission_bucket SET admitted_at=array_fill(clock_timestamp()-interval '59 seconds',ARRAY[$2::integer]) WHERE scope=$1").bind(scope).bind(limit).execute(&f.admin).await.unwrap();
        assert!(other.reserve(&[(scope, [61; 32], 1)]).await.unwrap() > 0);
        sqlx::query("UPDATE bloc.administrator_admission_bucket SET admitted_at=array_fill(clock_timestamp()-interval '60 seconds',ARRAY[$2::integer]) WHERE scope=$1").bind(scope).bind(limit).execute(&f.admin).await.unwrap();
        assert_eq!(other.reserve(&[(scope, [61; 32], 1)]).await.unwrap(), 0);
    }
    let f = Fixture::new("accesspwunits").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    b.setup(&f).await;
    b.login().await;
    let csrf = b.token("/admin/password").await;
    sqlx::query("DELETE FROM bloc.administrator_admission_bucket")
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(
        b.request(
            "POST",
            "/admin/password",
            &[
                ("csrf", &csrf),
                ("current_password", "wrong"),
                ("password", "replacement password"),
                ("password_confirmation", "replacement password")
            ]
        )
        .await
        .0,
        400
    );
    let rows:Vec<(String,i32)>=sqlx::query_as("SELECT scope,cardinality(admitted_at) FROM bloc.administrator_admission_bucket ORDER BY scope").fetch_all(&f.admin).await.unwrap();
    assert_eq!(
        rows,
        vec![
            ("credential_source".into(), 1),
            ("hash_work".into(), 2),
            ("password_change".into(), 1)
        ]
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn admission_http_retry_capacity() {
    let f = Fixture::new("accessretryhttp").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let token = b.token("/admin/login").await;
    let cfg = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32]).unwrap();
    let source = sec::keyed(&cfg, "source", "192.0.2.4").unwrap();
    let identifier = sec::keyed(&cfg, "identifier", "Owner@example.test").unwrap();
    let body = format!("csrf={token}&email=Owner%40example.test&password=wrong");
    for remaining in [50.25f64, 0.9f64] {
        sqlx::query("DELETE FROM bloc.administrator_admission_bucket")
            .execute(&f.admin)
            .await
            .unwrap();
        sqlx::query("INSERT INTO bloc.administrator_admission_bucket VALUES ('credential_source',$1,array_fill(clock_timestamp()-(60-$3::float8/2)*interval '1 second',ARRAY[10]),clock_timestamp()+interval '2 minutes'),('login_identifier',$2,array_fill(clock_timestamp()-(60-$3::float8)*interval '1 second',ARRAY[10]),clock_timestamp()+interval '2 minutes')").bind(source.to_vec()).bind(identifier.to_vec()).bind(remaining).execute(&f.admin).await.unwrap();
        let before:f64=sqlx::query_scalar("SELECT greatest(1,ceil(extract(epoch from max(e)+interval '60 seconds'-clock_timestamp())))::float8 FROM bloc.administrator_admission_bucket CROSS JOIN LATERAL unnest(admitted_at) e").fetch_one(&f.admin).await.unwrap();
        let (status, _, h) = custom(&b, "POST", "/admin/login", &body, &[], "127.0.0.1:1").await;
        assert_eq!(status, 429);
        let retry: f64 = h["retry-after"].to_str().unwrap().parse().unwrap();
        let after:f64=sqlx::query_scalar("SELECT greatest(1,ceil(extract(epoch from max(e)+interval '60 seconds'-clock_timestamp())))::float8 FROM bloc.administrator_admission_bucket CROSS JOIN LATERAL unnest(admitted_at) e").fetch_one(&f.admin).await.unwrap();
        if remaining < 1.0 {
            assert_eq!(retry, 1.0);
        }
        assert!(
            retry >= after && retry <= before && retry >= 1.0,
            "{after} <= {retry} <= {before}"
        );
    }
    sqlx::query("DELETE FROM bloc.administrator_admission_bucket")
        .execute(&f.admin)
        .await
        .unwrap();
    sqlx::query("INSERT INTO bloc.administrator_admission_bucket SELECT 'credential_source',sha256(i::text::bytea),ARRAY[clock_timestamp()-interval '90 seconds'],clock_timestamp()+interval '30 seconds' FROM generate_series(1,10000) i").execute(&f.admin).await.unwrap();
    let preserved:String=sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(b) ORDER BY subject_digest)::text FROM bloc.administrator_admission_bucket b").fetch_one(&f.admin).await.unwrap();
    let (status, _, h) = custom(&b, "POST", "/admin/login", &body, &[], "127.0.0.1:1").await;
    assert_eq!(status, 503);
    assert_eq!(h["retry-after"], "60");
    assert_eq!(sqlx::query_scalar::<_,String>("SELECT jsonb_agg(to_jsonb(b) ORDER BY subject_digest)::text FROM bloc.administrator_admission_bucket b").fetch_one(&f.admin).await.unwrap(),preserved);
    sqlx::query("UPDATE bloc.administrator_admission_bucket SET expires_at=clock_timestamp()")
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(
        custom(&b, "POST", "/admin/login", &body, &[], "127.0.0.1:1")
            .await
            .0,
        401
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn throttled_post_forms_remain_usable() {
    for hx in [false, true] {
        for (index, path) in [
            "/admin/setup",
            "/admin/login",
            "/admin/recovery",
            "/admin/password",
        ]
        .iter()
        .enumerate()
        {
            let f = Fixture::new(&format!("throttlepost{index}{}", u8::from(hx))).await;
            let mut b = Browser::with_storage(f.runtime.clone()).await;
            let code = sec::encode(&[2; 32]);
            if *path == "/admin/setup" {
                f.operator
                    .issue_setup_code(&sec::digest(&code))
                    .await
                    .unwrap();
            } else {
                b.setup(&f).await;
                if *path == "/admin/recovery" {
                    f.operator
                        .issue_recovery_code(&sec::digest(&code))
                        .await
                        .unwrap();
                } else if *path == "/admin/password" {
                    b.login().await;
                }
            }
            let token = b.token(path).await;
            let password = if *path == "/admin/login" {
                "a synthetic password"
            } else {
                "replacement synthetic password"
            };
            let fields = [
                ("csrf", token.as_str()),
                ("email", "Owner@example.test"),
                ("code", code.as_str()),
                ("password", password),
                ("password_confirmation", password),
                ("current_password", "a synthetic password"),
            ];
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(fields)
                .finish();
            let cfg = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32]).unwrap();
            let source = sec::keyed(&cfg, "source", "192.0.2.4").unwrap();
            sqlx::query("INSERT INTO bloc.administrator_admission_bucket VALUES ('credential_source',$1,array_fill(clock_timestamp(),ARRAY[10]),clock_timestamp()+interval '2 minutes') ON CONFLICT (scope,subject_digest) DO UPDATE SET admitted_at=EXCLUDED.admitted_at,expires_at=EXCLUDED.expires_at").bind(source.to_vec()).execute(&f.admin).await.unwrap();
            let changes = if hx {
                vec![("hx-request", Some("true"))]
            } else {
                vec![]
            };
            let (status, html, headers) =
                custom(&b, "POST", path, &body, &changes, "127.0.0.1:1").await;
            assert_eq!(status, 429, "{path} hx={hx}: {html}");
            assert!(
                headers["retry-after"]
                    .to_str()
                    .unwrap()
                    .parse::<u32>()
                    .unwrap()
                    > 0
            );
            let returned_token = html
                .split("name=\"csrf\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            assert!(!returned_token.is_empty(), "{path} hx={hx}");
            assert_eq!(returned_token, token);
            assert!(html.contains("Too many attempts."));
            assert_eq!(html.contains("<!doctype html>"), !hx);
            assert!(html.contains("id=\"content\""));
            if matches!(*path, "/admin/setup" | "/admin/login") {
                assert!(html.contains("value=\"Owner@example.test\""));
            }
            for secret in [code.as_str(), password, "a synthetic password"] {
                assert!(!html.contains(secret), "refilled secret for {path}");
            }
            sqlx::query("UPDATE bloc.administrator_admission_bucket SET admitted_at=array_fill(clock_timestamp()-interval '61 seconds',ARRAY[cardinality(admitted_at)])").execute(&f.admin).await.unwrap();
            let retry_body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(fields.map(|(name, value)| {
                    (
                        name,
                        if name == "csrf" {
                            returned_token
                        } else {
                            value
                        },
                    )
                }))
                .finish();
            let (status, html, headers) =
                custom(&b, "POST", path, &retry_body, &changes, "127.0.0.1:1").await;
            assert_eq!(status, if hx { 200 } else { 303 }, "{path} hx={hx}: {html}");
            let destination = if *path == "/admin/login" {
                "/admin"
            } else {
                "/admin/login"
            };
            assert_eq!(
                headers[if hx { "hx-redirect" } else { "location" }],
                destination
            );
            if *path != "/admin/login" {
                let csrf = b.token("/admin/login").await;
                let (status, html, _) = b
                    .request(
                        "POST",
                        "/admin/login",
                        &[
                            ("csrf", &csrf),
                            ("email", "Owner@example.test"),
                            ("password", password),
                        ],
                    )
                    .await;
                assert_eq!(status, 303, "new credential must work: {html}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn throttled_form_issuance_requires_reload() {
    for hx in [false, true] {
        for (index, path) in [
            "/admin/setup",
            "/admin/login",
            "/admin/recovery",
            "/admin/password",
            "/admin?installation=1",
        ]
        .iter()
        .enumerate()
        {
            let f = Fixture::new(&format!("throttleissue{index}{}", u8::from(hx))).await;
            let mut b = Browser::with_storage(f.runtime.clone()).await;
            if matches!(*path, "/admin/password" | "/admin?installation=1") {
                b.setup(&f).await;
                b.login().await;
            }
            b.cookies.remove("__Host-bloc-csrf");
            let cfg = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32]).unwrap();
            let source = sec::keyed(&cfg, "source", "192.0.2.4").unwrap();
            sqlx::query("INSERT INTO bloc.administrator_admission_bucket VALUES ('form_issue_source',$1,array_fill(clock_timestamp(),ARRAY[30]),clock_timestamp()+interval '2 minutes') ON CONFLICT (scope,subject_digest) DO UPDATE SET admitted_at=EXCLUDED.admitted_at,expires_at=EXCLUDED.expires_at").bind(source.to_vec()).execute(&f.admin).await.unwrap();
            let changes = if hx {
                vec![("hx-request", Some("true"))]
            } else {
                vec![]
            };
            let (status, html, headers) =
                custom(&b, "GET", path, "", &changes, "127.0.0.1:1").await;
            assert_eq!(status, 429, "{path} hx={hx}: {html}");
            assert!(
                headers["retry-after"]
                    .to_str()
                    .unwrap()
                    .parse::<u32>()
                    .unwrap()
                    > 0
            );
            assert!(!html.contains("<form"), "{path}: {html}");
            assert!(!html.contains("name=\"csrf\""));
            assert!(html.contains("role=\"alert\""));
            assert!(html.contains("Too many attempts."));
            assert!(
                html.contains(&format!("href=\"{path}\">Reload form</a>")),
                "{path}: {html}"
            );
            sqlx::query("UPDATE bloc.administrator_admission_bucket SET admitted_at=array_fill(clock_timestamp()-interval '61 seconds',ARRAY[cardinality(admitted_at)])").execute(&f.admin).await.unwrap();
            let token = b.token(path).await;
            assert!(!token.is_empty());
            let post_path = if *path == "/admin?installation=1" {
                "/admin/logout"
            } else {
                path
            };
            let (status, _, _) = b.request("POST", post_path, &[("csrf", &token)]).await;
            assert_eq!(
                status,
                if *path == "/admin?installation=1" {
                    303
                } else {
                    422
                }
            );
        }
    }
}

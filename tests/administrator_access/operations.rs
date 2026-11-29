#[tokio::test]
#[ignore = "TLS fixture"]
async fn readiness_liveness() {
    let f = Fixture::new("accessready").await;
    let mut b = Browser::ready(&f).await;
    assert_eq!(b.request("GET", "/readyz", &[]).await.0, 200);
    sqlx::query("UPDATE public._sqlx_migrations SET checksum=decode('00','hex') WHERE version=2")
        .execute(&f.admin)
        .await
        .unwrap();
    let (s, body, _) = b.request("GET", "/readyz", &[]).await;
    assert_eq!(s, 503);
    assert_eq!(body, "unavailable\n");
    let (s, body, _) = b.request("GET", "/healthz", &[]).await;
    assert_eq!(s, 200);
    assert_eq!(body, "ok\n");
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn authority_outage() {
    let (f, s) = seeded("accessoutage").await;
    f.runtime.sign_out(&s).await.unwrap();
    sqlx::query(
        "ALTER FUNCTION bloc.authorize_session(bytea) RENAME TO disabled_authorize_session",
    )
    .execute(&f.admin)
    .await
    .unwrap();
    assert!(f.runtime.authorize(&s).await.is_err());
    sqlx::query(
        "ALTER FUNCTION bloc.disabled_authorize_session(bytea) RENAME TO authorize_session",
    )
    .execute(&f.admin)
    .await
    .unwrap();
    assert!(f.runtime.authorize(&s).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn operator_code_boundaries() {
    let f = Fixture::new("accessboundcode").await;
    f.operator.issue_setup_code(&[1; 32]).await.unwrap();
    f.operator.issue_setup_code(&[2; 32]).await.unwrap();
    assert!(!f.runtime.code_usable("setup", &[1; 32]).await.unwrap());
    assert!(!f.runtime.code_usable("recovery", &[2; 32]).await.unwrap());
    sqlx::query("UPDATE bloc.operator_code SET issued_at=statement_timestamp()-interval '15 minutes',expires_at=statement_timestamp()").execute(&f.admin).await.unwrap();
    assert!(!f.runtime.code_usable("setup", &[2; 32]).await.unwrap());
    let other = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
        .await
        .unwrap();
    f.operator.issue_setup_code(&[3; 32]).await.unwrap();
    assert!(other.code_usable("setup", &[3; 32]).await.unwrap());
    assert_eq!(
        other
            .claim_owner(&[3; 32], common::EMAIL, common::HASH)
            .await
            .unwrap(),
        bloc::storage::Claim::Created
    );
    assert!(!f.runtime.code_usable("setup", &[3; 32]).await.unwrap());
    assert!(!other.code_usable("setup", &[3; 32]).await.unwrap());
    assert!(!other.code_usable("recovery", &[3; 32]).await.unwrap());
    f.operator.issue_recovery_code(&[4; 32]).await.unwrap();
    assert!(other.code_usable("recovery", &[4; 32]).await.unwrap());
    assert!(
        other
            .replace_password(&[4; 32], 0, common::HASH, true)
            .await
            .unwrap()
    );
    assert!(!f.runtime.code_usable("recovery", &[4; 32]).await.unwrap());
    assert!(!other.code_usable("recovery", &[4; 32]).await.unwrap());
    let lifetime: bool = sqlx::query_scalar(
        "SELECT bool_and(expires_at-issued_at=interval '15 minutes') FROM bloc.operator_code",
    )
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert!(lifetime);
}

#[test]
fn startup_configuration() {
    for name in [
        "BLOC_DATABASE_URL_FILE",
        "BLOC_DATABASE_CA_FILE",
        "BLOC_CANONICAL_ORIGIN",
        "BLOC_TRUSTED_PROXY_CIDRS",
        "BLOC_ABUSE_KEY_FILE",
    ] {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_bloc"));
        for key in [
            "BLOC_DATABASE_URL_FILE",
            "BLOC_DATABASE_CA_FILE",
            "BLOC_CANONICAL_ORIGIN",
            "BLOC_TRUSTED_PROXY_CIDRS",
            "BLOC_ABUSE_KEY_FILE",
        ] {
            cmd.env_remove(key);
        }
        cmd.env(name, "redaction-sentinel");
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(
            String::from_utf8(out.stderr).unwrap(),
            "bloc: invalid server configuration\n"
        );
        assert!(out.stdout.is_empty());
    }
    for origin in [
        "http://bloc.example.test",
        "https://user@bloc.example.test",
        "https://bloc.example.test/path",
        "https://bloc.example.test?query",
    ] {
        assert!(Config::new(origin, "127.0.0.1/32", [1; 32]).is_err());
    }
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn setup_cli_contract() {
    let f = Fixture::new("accessclicontract").await;
    let directory = std::env::temp_dir().join(format!("bloc-access-cli-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("url"), f.url("operator_user")).unwrap();
    let invoke = || {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_bloc"));
        c.args(["admin", "setup-code"])
            .env("BLOC_DATABASE_URL_FILE", directory.join("url"))
            .env("BLOC_DATABASE_CA_FILE", &f.ca);
        c
    };
    let mut c = invoke();
    let output = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<_> = text.lines().collect();
    assert_eq!(rows.len(), 2);
    let code = rows[0].strip_prefix("code=").unwrap();
    assert!(sec::decode(code).is_some());
    assert!(rows[1].starts_with("expires_at="));
    assert!(rows[1].ends_with('Z'));
    assert!(
        f.runtime
            .code_usable("setup", &sec::digest(code))
            .await
            .unwrap()
    );
    f.fail_audit(true).await;
    let mut c = invoke();
    let output = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    std::fs::remove_dir_all(directory).unwrap();
}

fn wire(port: u16, cookie: Option<&str>) -> String {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let request = format!(
        "GET /admin?installation=1 HTTP/1.1\r\nHost: bloc.example.test:4443\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 192.0.2.4\r\nConnection: close\r\nCookie: __Host-bloc-admin={}\r\n\r\n",
        cookie.unwrap_or("")
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[tokio::test]
#[ignore = "real service and TLS fixture"]
async fn two_instance_service() {
    let (f, _) = seeded("accesstwoservice").await;
    let mut services = services(&f, Logs::Discard).await;
    let raw = sec::encode(&[3; 32]);
    for port in [31001, 31002] {
        let response = wire(port, Some(&raw));
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains(common::EMAIL));
    }
    services.children[0].kill().unwrap();
    services.children[0].wait().unwrap();
    assert!(wire(31002, Some(&raw)).starts_with("HTTP/1.1 200"));
    f.runtime.sign_out(&sec::digest(&raw)).await.unwrap();
    assert!(wire(31002, Some(&raw)).starts_with("HTTP/1.1 303"));
    services.children[0] = spawn_service(&f, &services.directory, 31001, Logs::Discard);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while std::net::TcpStream::connect(("127.0.0.1", 31001)).is_err() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(wire(31001, Some(&raw)).starts_with("HTTP/1.1 303"));
}

#[tokio::test]
#[ignore = "real service and TLS fixture"]
async fn restore_two_instances() {
    let (f, _) = seeded("accessrestoretwo").await;
    let container = std::env::var("BLOC_SETUP_CONTAINER")
        .expect("actual disposable database container required for backup/restore proof");
    let database = f.database.clone();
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
    assert!(dump.status.success());
    f.operator.issue_recovery_code(&[90; 32]).await.unwrap();
    assert!(
        f.runtime
            .replace_password(&[90; 32], 0, "post-backup-credential", true)
            .await
            .unwrap()
    );
    let database = f.database.clone();
    let restored = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = std::process::Command::new("docker")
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
        child.stdin.take().unwrap().write_all(&dump.stdout).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(restored.status.success(), "physical fixture restore failed");
    assert_eq!(f.runtime.owner().await.unwrap().unwrap().version, 1);

    let _services = services(&f, Logs::Discard).await;
    let raw = sec::encode(&[3; 32]);
    f.operator.issue_recovery_code(&[8; 32]).await.unwrap();
    f.operator.invalidate_access().await.unwrap();
    for port in [31001, 31002] {
        assert!(wire(port, Some(&raw)).starts_with("HTTP/1.1 303"));
    }
    assert!(!f.runtime.code_usable("recovery", &[8; 32]).await.unwrap());
    assert!(
        f.runtime
            .form(&[4; 32], Some(&sec::digest(&raw)), None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(f.runtime.owner().await.unwrap().unwrap().recovery_required);
}

#[test]
fn deployment_contract() {
    let helm = std::env::var("BLOC_HELM").unwrap_or_else(|_| "helm".into());
    let output = std::process::Command::new(helm)
        .args([
            "template",
            "test",
            "charts/bloc",
            "--set",
            "image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "--set",
            "access.operatorPod=true",
            "--set",
            "access.migrationJob=true",
            "--set",
            "access.maintenanceJob=true",
        ])
        .output()
        .expect("Helm required for deployment proof");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    for required in [
        "/readyz",
        "/healthz",
        "runtime-url",
        "operator-url",
        "migrator-url",
        "maintenance-url",
        "abuse-key",
        "MALLOC_MMAP_THRESHOLD_",
        "131072",
        "512Mi",
        "kind: CronJob",
        "kind: Job",
        "kind: Pod",
    ] {
        assert!(text.contains(required), "{required}");
    }
}

#[test]
fn operational_documentation() {
    let text = include_str!("../../docs/administrator-access.md");
    for required in [
        "Fence ingress",
        "invalidate-access",
        "recovery-code",
        "setup-code",
        "both replicas",
        "Keep",
        "MFA",
        "90 days",
        "7 days",
        "16 KiB",
        "1 CPU/512 MiB",
        "384 MiB",
        "p95",
    ] {
        assert!(text.contains(required), "{required}");
    }
    assert!(
        include_str!("../../docs/adr/0004-initial-administrator-access.md")
            .contains("Status: accepted — 2026-10-21")
    );
}

#[test]
#[ignore = "explicit native capacity proof; requires paired amd64 and arm64 evidence"]
fn native_service_capacity() {
    let Some(path) = std::env::var_os("BLOC_NATIVE_SERVICE_EVIDENCE") else {
        panic!(
            "BLOCKED: native full-service amd64+arm64 evidence is not available; no capacity pass"
        );
    };
    let output = std::process::Command::new("python3")
        .arg("tests/support/native_service_evidence.py")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn authority_http_matrix() {
    let (f, s) = seeded("accesshttpauthority").await;
    let mut b = Browser::ready(&f).await;
    b.cookies
        .insert("__Host-bloc-admin".into(), sec::encode(&[3; 32]));
    f.runtime.sign_out(&s).await.unwrap();
    for version in [1i64, 2] {
        let checksum: Vec<u8> =
            sqlx::query_scalar("SELECT checksum FROM public._sqlx_migrations WHERE version=$1")
                .bind(version)
                .fetch_one(&f.admin)
                .await
                .unwrap();
        for column in ["checksum", "success", "version"] {
            let change = match column {
                "checksum" => {
                    "UPDATE public._sqlx_migrations SET checksum=decode('00','hex') WHERE version=$1"
                }
                "success" => "UPDATE public._sqlx_migrations SET success=false WHERE version=$1",
                _ => "UPDATE public._sqlx_migrations SET version=version+100 WHERE version=$1",
            };
            sqlx::query(change)
                .bind(version)
                .execute(&f.admin)
                .await
                .unwrap();
            assert_probe(&mut b, 503, "unavailable\n").await;
            sqlx::query("UPDATE public._sqlx_migrations SET version=$1,checksum=$2,success=true WHERE version IN ($1,$1+100)").bind(version).bind(&checksum).execute(&f.admin).await.unwrap();
            assert_probe(&mut b, 200, "ready\n").await;
        }
    }
    sqlx::query("INSERT INTO public._sqlx_migrations(version,description,success,checksum,execution_time) VALUES(999,'unexpected',true,decode('00','hex'),0)").execute(&f.admin).await.unwrap();
    assert_probe(&mut b, 503, "unavailable\n").await;
    sqlx::query("DELETE FROM public._sqlx_migrations WHERE version=999")
        .execute(&f.admin)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE {} SET default_transaction_read_only=on",
        f.database
    )))
    .execute(&f.admin)
    .await
    .unwrap();
    disconnect_runtime(&f).await;
    assert_probe(&mut b, 503, "unavailable\n").await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE {} RESET default_transaction_read_only",
        f.database
    )))
    .execute(&f.admin)
    .await
    .unwrap();
    disconnect_runtime(&f).await;
    assert_probe(&mut b, 200, "ready\n").await;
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
    disconnect_runtime(&f).await;
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 503);
    assert_probe(&mut b, 503, "unavailable\n").await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE {} ALLOW_CONNECTIONS true",
        f.database
    )))
    .execute(&root)
    .await
    .unwrap();
    assert_probe(&mut b, 200, "ready\n").await;
    assert_eq!(b.request("GET", "/admin?installation=1", &[]).await.0, 303);
    assert!(f.runtime.authorize(&s).await.unwrap().is_none());
}

async fn disconnect_runtime(f: &Fixture) {
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND usename='runtime_user'").bind(&f.database).execute(&f.admin).await.unwrap();
}

async fn assert_probe(b: &mut Browser, status: u16, body: &str) {
    let response = b.request("GET", "/readyz", &[]).await;
    assert_eq!(response.0, status);
    assert_eq!(response.1, body);
    let response = b.request("GET", "/healthz", &[]).await;
    assert_eq!(response.0, 200);
    assert_eq!(response.1, "ok\n");
}

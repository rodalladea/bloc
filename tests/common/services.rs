use crate::common::Fixture;

#[derive(Clone, Copy)]
pub enum Logs {
    Capture,
    Discard,
}

pub struct Services {
    pub children: Vec<std::process::Child>,
    pub directory: std::path::PathBuf,
}
impl Drop for Services {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
pub fn spawn_service(
    f: &Fixture,
    directory: &std::path::Path,
    port: u16,
    logs: Logs,
) -> std::process::Child {
    let output = |stream| match logs {
        Logs::Capture => std::fs::File::create(directory.join(format!("service-{port}.{stream}")))
            .unwrap()
            .into(),
        Logs::Discard => std::process::Stdio::null(),
    };
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_bloc"));
    let oidc = directory.join("oidc-keyring");
    if oidc.exists() {
        command.env("BLOC_OIDC_KEYRING_FILE", oidc);
    }
    command
        .env("BLOC_DATABASE_URL_FILE", directory.join("runtime"))
        .env("BLOC_DATABASE_CA_FILE", &f.ca)
        .env("BLOC_ABUSE_KEY_FILE", directory.join("abuse"))
        .env("BLOC_MFA_KEYRING_FILE", directory.join("mfa-keyring"))
        .env("BLOC_CANONICAL_ORIGIN", "https://bloc.example.test:4443")
        .env("BLOC_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
        .env("BLOC_BIND_ADDR", format!("127.0.0.1:{port}"))
        .stdout(output("stdout"))
        .stderr(output("stderr"))
        .spawn()
        .unwrap()
}
pub async fn services(f: &Fixture, logs: Logs) -> Services {
    services_on_ports(f, logs, None, [31001, 31002]).await
}
pub async fn services_with_oidc(
    f: &Fixture,
    logs: Logs,
    oidc_keyring: &std::path::Path,
) -> Services {
    services_on_ports(f, logs, Some(oidc_keyring), [31001, 31002]).await
}
pub async fn services_on_ports(
    f: &Fixture,
    logs: Logs,
    oidc_keyring: Option<&std::path::Path>,
    ports: [u16; 2],
) -> Services {
    let directory = std::env::temp_dir().join(format!(
        "bloc-services-{}-{}",
        std::process::id(),
        f.database
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("runtime"), f.url("runtime_user")).unwrap();
    std::fs::write(directory.join("operator"), f.url("operator_user")).unwrap();
    std::fs::write(directory.join("abuse"), [7; 32]).unwrap();
    f.mfa_service_keyring(&directory).await;
    if let Some(source) = oidc_keyring {
        std::fs::copy(source, directory.join("oidc-keyring")).unwrap();
    }
    let mut children = Vec::new();
    for port in ports {
        let child = spawn_service(f, &directory, port, logs);
        children.push(child);
    }
    let services = Services {
        children,
        directory,
    };
    for port in ports {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "service did not listen"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    services
}

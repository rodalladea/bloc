async fn browser_proof(mode: &str) {
    let f = Fixture::new(&format!("accessbrowser{}", mode.replace('_', ""))).await;
    let services = services(&f, Logs::Discard).await;
    let python = std::env::var("BLOC_BROWSER_PYTHON").expect("explicit Playwright Python required");
    let spki = std::env::var("BLOC_TEST_SPKI").expect("explicit synthetic TLS SPKI required");
    let mut command = std::process::Command::new(python);
    command
        .args(["tests/support/administrator_browser.py", mode])
        .env("BLOC_TEST_ORIGIN", "https://bloc.example.test:4443")
        .env("BLOC_TEST_SPKI", spki)
        .env("BLOC_TEST_BINARY", env!("CARGO_BIN_EXE_bloc"))
        .env(
            "BLOC_DATABASE_URL_FILE",
            services.directory.join("operator"),
        )
        .env("BLOC_DATABASE_CA_FILE", &f.ca);
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    println!("{}", String::from_utf8_lossy(&output.stdout));
}

#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn browser_no_javascript() {
    browser_proof("no_javascript").await;
}

#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn browser_validation() {
    browser_proof("validation").await;
}

#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn browser_loading_network() {
    browser_proof("loading_network").await;
}

#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn browser_session_expiry() {
    browser_proof("session_expiry").await;
}

#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn browser_preview() {
    browser_proof("preview").await;
}

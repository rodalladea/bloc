async fn browser_proof(mode: &str) {
    let f = Fixture::new(&format!("directorybrowser{}", mode.replace('_', ""))).await;
    let services = services(&f, Logs::Discard).await;
    let python = std::env::var("BLOC_BROWSER_PYTHON").expect("explicit Playwright Python required");
    let spki = std::env::var("BLOC_TEST_SPKI").expect("explicit synthetic TLS SPKI required");
    let mut command = std::process::Command::new(python);
    command
        .args(["tests/support/directory_browser.py", mode])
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
async fn directory_screen_t1() {
    browser_proof("t1").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_screen_t2() {
    browser_proof("t2").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_screen_t3() {
    browser_proof("t3").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_screen_u1() {
    browser_proof("u1").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_screen_u2() {
    browser_proof("u2").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_screen_u3() {
    browser_proof("u3").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_browser_interactions() {
    browser_proof("interactions").await;
}
#[tokio::test]
#[ignore = "real browser and TLS proxy"]
async fn directory_browser_workspace() {
    browser_proof("workspace").await;
}

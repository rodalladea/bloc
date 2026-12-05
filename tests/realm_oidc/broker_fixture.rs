use std::path::PathBuf;
use std::time::Duration;

struct Upstream {
    dir: PathBuf,
    origin: String,
    case_url: String,
}
impl Upstream {
    fn new() -> Self {
        let origin = std::env::var("BLOC_BROKER_FIXTURE_ORIGIN").expect("use tests/run_storage.py");
        let case = bloc::request_security::encode(&bloc::request_security::random().unwrap()[..16]);
        let root = PathBuf::from(std::env::var_os("BLOC_SETUP_CA").unwrap());
        let dir = root.parent().unwrap().join("broker-cases").join(&case);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("control.json"), "{}").unwrap();
        Self {
            dir,
            case_url: format!("{origin}/{case}"),
            origin,
        }
    }
    fn state(&self, values: serde_json::Value) {
        std::fs::write(self.dir.join("control.tmp"), values.to_string()).unwrap();
        std::fs::rename(self.dir.join("control.tmp"), self.dir.join("control.json")).unwrap();
    }
    fn observations(&self, event: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.dir.join("observations.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|r| serde_json::from_str::<serde_json::Value>(r).unwrap())
            .filter(|r| r["event"] == event)
            .collect()
    }
    fn config(&self, registrations: &[(&str, &str, i64, &str)]) -> bloc::config::Config {
        let cert = std::fs::read_to_string(std::env::var_os("BLOC_SETUP_CA").unwrap()).unwrap();
        let entries:Vec<_>=registrations.iter().map(|(id,issuer,rev,secret)|serde_json::json!({
            "realm":REALM,"provider":id,"issuer":issuer,"revision":rev,"client_id":"bloc-client","secret":secret,
            "authorization_endpoint":format!("{issuer}/authorize"),"token_endpoint":format!("{issuer}/token"),"jwks_uri":format!("{issuer}/keys"),
            "addresses":{self.origin.as_str():["127.0.0.1"]},"ca_pem":cert,
        })).collect();
        let path = self.dir.join("bindings.json");
        std::fs::write(&path,serde_json::json!({"verifier_key":bloc::request_security::encode(&[19;32]),"bindings":entries}).to_string()).unwrap();
        bloc::config::Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
            .unwrap()
            .with_broker_bindings(&path)
            .unwrap()
    }
}
impl Drop for Upstream {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
struct BrokerFixture {
    f: Fixture,
    admin: Browser,
    browser: Browser,
    other: Browser,
    up: Upstream,
    id: String,
    path: String,
    issuer: String,
}
impl BrokerFixture {
    async fn new(name: &str) -> Self {
        let (f, mut admin) = start(name).await;
        let up = Upstream::new();
        let issuer = format!("{}/realm", up.case_url);
        let path = draft(&mut admin, "Corp <work>", &issuer).await;
        let id = path.rsplit('/').next().unwrap().to_owned();
        let cfg = up.config(&[
            (&id, &issuer, 1, "synthetic-first"),
            (&id, &issuer, 2, "synthetic-second"),
        ]);
        let mut reborn = Browser::with_config(f.runtime.clone(), cfg.clone()).await;
        reborn.cookies = admin.cookies;
        let browser = Browser::with_config(f.runtime.clone(), cfg.clone()).await;
        let other = Browser::with_config(f.runtime.clone(), cfg).await;
        Self {
            f,
            admin: reborn,
            browser,
            other,
            up,
            id,
            path,
            issuer,
        }
    }
    async fn save(&mut self, version: &str, op: &str, rev: &str) -> (StatusCode, String) {
        let csrf = self.admin.token(&self.path).await;
        let (s, h, _) = self
            .admin
            .request(
                "POST",
                &self.path,
                &[
                    ("csrf", &csrf),
                    ("version", version),
                    ("action", op),
                    ("name", "Corp <work>"),
                    ("issuer", &self.issuer),
                    ("client_id", "bloc-client"),
                    ("first_login_mode", "existing_only"),
                    ("binding_revision", rev),
                    ("confirmed", "true"),
                ],
            )
            .await;
        (s, h)
    }
    async fn enabled(name: &str) -> Self {
        let mut b = Self::new(name).await;
        let (s, h) = b.save("1", "enable", "1").await;
        assert_eq!(s, 303, "{h}");
        b
    }
    fn callback(&self) -> String {
        format!("/realms/{REALM}/broker/{}/callback", self.id)
    }
    async fn begin(&mut self) -> url::Url {
        let csrf = self.browser.token(&format!("/realms/{REALM}/login")).await;
        let (s, h, resp) = self
            .browser
            .request(
                "POST",
                &format!("/realms/{REALM}/broker/{}/start", self.id),
                &[("csrf", &csrf)],
            )
            .await;
        assert_eq!(s, 303, "{h}");
        url::Url::parse(resp["location"].to_str().unwrap()).unwrap()
    }
    fn prepare(&self, auth: &url::Url, mode: &str, secret: &str) -> String {
        let args: std::collections::HashMap<_, _> = auth.query_pairs().collect();
        self.up.state(serde_json::json!({"mode":mode,"nonce":args["nonce"],"challenge":args["code_challenge"],"callback":format!("https://bloc.example.test{}",self.callback()),"secret":secret}));
        let q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("state", args["state"].as_ref()),
                ("iss", self.issuer.as_str()),
                ("code", "synthetic-code"),
            ])
            .finish();
        format!("{}?{q}", self.callback())
    }
    async fn counts(&self) -> (i64, i64, i64, i64) {
        sqlx::query_as("SELECT (SELECT count(*) FROM bloc.realm_user),(SELECT count(*) FROM bloc.realm_user_session),(SELECT count(*) FROM bloc.oidc_authorization_code),(SELECT count(*) FROM bloc.realm_external_identity)").fetch_one(&self.f.admin).await.unwrap()
    }
}

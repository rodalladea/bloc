use super::Fixture;
use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use bloc::{
    administrator::{Application, router},
    config::Config,
    request_security as sec,
};
use std::collections::BTreeMap;
use tower::ServiceExt;

pub struct Browser {
    pub app: axum::Router,
    pub cookies: BTreeMap<String, String>,
}
impl Browser {
    pub async fn new(f: &Fixture) -> Self {
        let storage = bloc::storage::Storage::connect(&f.url("runtime_user"), &f.ca)
            .await
            .unwrap();
        Self::with_storage(storage).await
    }

    pub async fn with_storage(storage: bloc::storage::Storage) -> Self {
        let config = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32]).unwrap();
        Self::with_config(storage, config).await
    }

    pub async fn with_config(storage: bloc::storage::Storage, config: Config) -> Self {
        Self {
            app: router(Application::new(storage, config).await.unwrap()),
            cookies: BTreeMap::new(),
        }
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        fields: &[(&str, &str)],
    ) -> (StatusCode, String, axum::http::HeaderMap) {
        self.request_headers(method, path, fields, &[]).await
    }
    pub async fn request_headers(
        &mut self,
        method: &str,
        path: &str,
        fields: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> (StatusCode, String, axum::http::HeaderMap) {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish();
        self.request_encoded(method, path, encoded, headers).await
    }

    pub async fn request_encoded(
        &mut self,
        method: &str,
        path: &str,
        encoded: String,
        headers: &[(&str, &str)],
    ) -> (StatusCode, String, axum::http::HeaderMap) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "bloc.example.test")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "192.0.2.4")
            .header("origin", "https://bloc.example.test")
            .header("content-type", "application/x-www-form-urlencoded")
            .header(
                "cookie",
                self.cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
            .body(Body::from(encoded))
            .unwrap();
        for (name, value) in headers {
            request.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:54321".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        for cookie in headers.get_all("set-cookie") {
            let (key, value) = cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .split_once('=')
                .unwrap();
            if value.is_empty() {
                self.cookies.remove(key);
            } else {
                self.cookies.insert(key.into(), value.into());
            }
        }
        let html = String::from_utf8(
            to_bytes(response.into_body(), 100000)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        (status, html, headers)
    }
    pub async fn token(&mut self, path: &str) -> String {
        let (status, html, _) = self.request("GET", path, &[]).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        html.split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .into()
    }
    pub async fn setup(&mut self, f: &Fixture) -> String {
        let code = sec::encode(&[1; 32]);
        f.operator
            .issue_setup_code(&sec::digest(&code))
            .await
            .unwrap();
        let csrf = self.token("/admin/setup").await;
        let (s, html, headers) = self
            .request(
                "POST",
                "/admin/setup",
                &[
                    ("csrf", &csrf),
                    ("code", &code),
                    ("email", " Owner@EXAMPLE.test "),
                    ("password", "a synthetic password"),
                    ("password_confirmation", "a synthetic password"),
                ],
            )
            .await;
        assert_eq!(s, StatusCode::SEE_OTHER, "{html}");
        assert_eq!(headers["location"], "/admin/login");
        code
    }
    pub async fn login(&mut self) {
        let csrf = self.token("/admin/login").await;
        let (s, html, headers) = self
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
        assert_eq!(s, StatusCode::SEE_OTHER, "{html}");
        assert_eq!(headers["location"], "/admin");
    }
}

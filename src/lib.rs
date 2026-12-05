//! bloc's HTTP application. Identity protocols are planned, not implemented.

#[cfg(test)]
extern crate self as bloc;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_common;

pub mod administrator;
mod assets;
mod broker;
pub mod config;
pub mod credentials;
mod directory;
mod mfa;
mod oidc_keys;
pub mod operator;
mod realm_authentication;
pub mod request_security;
pub mod storage;
mod workspace;

use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::{Redirect, Response},
    routing::{get, post},
};

use crate::{config::Config, credentials::PasswordWorker, storage::Storage};

/// Shared state for administrator and realm requests.
#[derive(Clone)]
pub struct Application {
    pub storage: Storage,
    pub config: Config,
    pub(crate) worker: PasswordWorker,
    pub(crate) dummy: String,
}
impl Application {
    pub async fn new(storage: Storage, config: Config) -> Result<Self, credentials::Error> {
        let worker = PasswordWorker::new();
        let dummy = worker
            .hash("unknown administrator dummy password".into())
            .await?;
        Ok(Self {
            storage,
            config,
            worker,
            dummy,
        })
    }
}

/// Build the configured production application without opening a socket.
pub fn app(application: Application) -> Router {
    use administrator::handler;

    assets::routes()
        .route("/", get(|| async { Redirect::to("/admin/login") }))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(readiness))
        .route("/admin", get(handler))
        .route("/admin/setup", get(handler).post(handler))
        .route("/admin/login", get(handler).post(handler))
        .route("/admin/recovery", get(handler).post(handler))
        .route("/admin/password", get(handler).post(handler))
        .route("/admin/logout", post(handler))
        .route(
            "/admin/realms",
            get(directory::handler).post(directory::handler),
        )
        .route(
            "/admin/realms/{*resource}",
            get(directory::handler).post(directory::handler),
        )
        .route(
            "/realms/{*resource}",
            get(realm_authentication::handler).post(realm_authentication::handler),
        )
        .with_state(application)
        .layer(axum::middleware::from_fn(security_headers))
}

async fn readiness(State(app): State<Application>) -> (StatusCode, &'static str) {
    if app
        .storage
        .mfa_ready(app.config.mfa_keyring.as_ref())
        .await
        .is_ok()
    {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable\n")
    }
}

#[derive(Clone)]
pub(crate) struct OidcFormOrigin(pub(crate) String);

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let oidc_origin = response
        .extensions()
        .get::<OidcFormOrigin>()
        .map(|value| value.0.clone());
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
        ("cache-control", "no-store"),
        ("x-frame-options", "DENY"),
    ] {
        if name != "referrer-policy" || !response.headers().contains_key(name) {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
    }
    if let Some(origin) = oidc_origin {
        let policy = format!(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self' {origin}; frame-ancestors 'none'"
        );
        if let Ok(value) = HeaderValue::from_str(&policy) {
            response
                .headers_mut()
                .insert("content-security-policy", value);
        }
    }
    response
}

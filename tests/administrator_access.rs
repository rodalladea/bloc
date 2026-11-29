mod common;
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
use common::Fixture;
use std::collections::BTreeMap;
use tower::ServiceExt;

use bloc::credentials::{PasswordWorker, normalize_email, validate_password};
#[path = "common/services.rs"]
pub mod service_fixture;
use common::browser::Browser;
use service_fixture::{Logs, services, spawn_service};

impl Browser {
    async fn ready(f: &Fixture) -> Self {
        let directory = std::env::temp_dir().join(format!("bloc-ready-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        f.mfa_service_keyring(&directory).await;
        let cfg = Config::new("https://bloc.example.test", "127.0.0.1/32", [7; 32])
            .unwrap()
            .with_mfa_keyring(&directory.join("mfa-keyring"))
            .unwrap();
        std::fs::remove_dir_all(directory).unwrap();
        Self {
            app: router(Application::new(f.runtime.clone(), cfg).await.unwrap()),
            cookies: BTreeMap::new(),
        }
    }
}

include!("administrator_access/credentials.rs");
include!("administrator_access/owner.rs");
include!("administrator_access/sessions.rs");
include!("administrator_access/admission.rs");
include!("administrator_access/request_security.rs");
include!("administrator_access/authority.rs");
include!("administrator_access/operations.rs");
include!("administrator_access/browser.rs");

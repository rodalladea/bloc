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
#[path = "common/services.rs"]
pub mod service_fixture;
use common::browser::Browser;
use common::realm::{OTHER, REALM, USER, create_realm, signed};
use service_fixture::{Logs, Services, services};

#[test]
fn administrator_policy_unchanged() {
    assert!(bloc::credentials::validate_password("abcdefghijklmno", "abcdefghijklmno").is_ok());
    assert!(bloc::credentials::validate_password("abcdefghijklmn", "abcdefghijklmn").is_err());
}
#[tokio::test]
#[ignore = "TLS fixture"]
async fn realm_auth_c01() {
    let (f, mut b) = signed("realmauthc01").await;
    create_realm(&mut b, REALM, "Acme").await;
    let (status, html, _) = b
        .request("GET", &format!("/admin/realms/{REALM}/authentication"), &[])
        .await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Authentication"));
    let row: (bool, i16, bool, bool, bool, bool, i32, i32, i32, i32, i16) = sqlx::query_as("SELECT registration_enabled,password_min_length,require_uppercase,require_lowercase,require_number,require_special,activation_ttl_seconds,reset_ttl_seconds,session_idle_seconds,session_absolute_seconds,session_limit FROM bloc.realm_authentication_settings WHERE realm_id=$1::text::uuid").bind(REALM).fetch_one(&f.admin).await.unwrap();
    assert_eq!(
        row,
        (
            false, 16, false, false, false, false, 86400, 1800, 1800, 43200, 10
        )
    );
    sqlx::query("UPDATE bloc.realm SET status='suspended' WHERE id=$1::text::uuid")
        .bind(REALM)
        .execute(&f.admin)
        .await
        .unwrap();
    let (status, html, _) = b
        .request("GET", &format!("/admin/realms/{REALM}/authentication"), &[])
        .await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Authentication"));
}

include!("realm_authentication/contracts.rs");

include!("realm_authentication/security.rs");

include!("realm_authentication/runtime.rs");

include!("realm_authentication/mfa/operations.rs");

include!("realm_authentication/mfa/webauthn.rs");

include!("realm_authentication/mfa/account.rs");

include!("realm_authentication/mfa/policy_flow.rs");
include!("realm_authentication/mfa/totp.rs");

include!("realm_authentication/mfa/recovery.rs");

include!("realm_authentication/mfa/privileges.rs");

include!("realm_authentication/mfa/security.rs");
include!("realm_authentication/mfa/screens.rs");

include!("realm_authentication/mfa/cleanup.rs");

include!("realm_authentication/mfa/native_capacity.rs");

include!("realm_authentication/mfa/ownership.rs");

include!("realm_authentication/mfa/verification_supplement.rs");

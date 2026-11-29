mod common;
use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use bloc::request_security as sec;
use common::Fixture;
use std::collections::BTreeMap;
use tower::ServiceExt;
#[path = "common/services.rs"]
pub mod service_fixture;
use common::browser::Browser;
use common::realm::{OTHER, REALM, USER, create_realm, signed};
use service_fixture::{Logs, services, spawn_service};

async fn user(
    b: &mut Browser,
    realm: &str,
    id: &str,
    email: &str,
    name: &str,
) -> (StatusCode, String, axum::http::HeaderMap) {
    let path = format!("/admin/realms/{realm}/users");
    let csrf = b.token(&format!("{path}/new")).await;
    b.request(
        "POST",
        &path,
        &[
            ("csrf", &csrf),
            ("creation_id", id),
            ("email", email),
            ("display_name", name),
        ],
    )
    .await
}
async fn edit(
    b: &mut Browser,
    path: &str,
    fields: &[(&str, &str)],
) -> (StatusCode, String, axum::http::HeaderMap) {
    let csrf = b.token(path.trim_end_matches("/status")).await;
    let mut fields = fields.to_vec();
    fields.push(("csrf", &csrf));
    if path.contains("/users/") && fields.iter().any(|(name, _)| *name == "email") {
        fields.push(("email_confirmed", "true"));
    }
    let result = b.request("POST", path, &fields).await;
    if result.0 == StatusCode::SEE_OTHER {
        assert_eq!(result.2["location"], path.trim_end_matches("/status"));
    }
    result
}
async fn events(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM bloc.security_audit_event WHERE action LIKE 'realm%'")
        .fetch_one(&f.admin)
        .await
        .unwrap()
}
async fn realm_row(f: &Fixture) -> (String, String, i64, String) {
    sqlx::query_as(
        "SELECT name,status,version,updated_at::text FROM bloc.realm WHERE id=$1::text::uuid",
    )
    .bind(REALM)
    .fetch_one(&f.admin)
    .await
    .unwrap()
}
async fn user_row(f: &Fixture) -> (String, Option<String>, String, i64, String) {
    sqlx::query_as("SELECT email,display_name,status,version,updated_at::text FROM bloc.realm_user WHERE id=$1::text::uuid").bind(USER).fetch_one(&f.admin).await.unwrap()
}
fn realm_path() -> String {
    format!("/admin/realms/{REALM}")
}
fn user_path() -> String {
    format!("/admin/realms/{REALM}/users/{USER}")
}

async fn database_time(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint")
        .fetch_one(&f.admin)
        .await
        .unwrap()
}
fn record_value<'a>(html: &'a str, label: &str) -> &'a str {
    let tail = html.split(&format!("<dt>{label}</dt>")).nth(1).unwrap();
    tail.split_once('>')
        .unwrap()
        .1
        .split("</dd>")
        .next()
        .unwrap()
}
async fn metadata(f: &Fixture, html: &str, user: bool, lower: i64, initial: bool) {
    let table = if user { "realm_user" } else { "realm" };
    let id = if user { USER } else { REALM };
    let sql = format!(
        "SELECT version,(extract(epoch FROM created_at)*1000000)::bigint,(extract(epoch FROM updated_at)*1000000)::bigint,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM bloc.{table} WHERE id=$1::text::uuid"
    );
    let (version, created, updated, created_text, updated_text): (i64, i64, i64, String, String) =
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_one(&f.admin)
            .await
            .unwrap();
    let upper = database_time(f).await;
    assert!(updated >= lower && updated <= upper);
    if initial {
        assert_eq!(created, updated);
        assert!(created >= lower);
    }
    assert_eq!(record_value(html, "Version"), version.to_string());
    assert_eq!(record_value(html, "Created"), created_text);
    assert_eq!(record_value(html, "Updated"), updated_text);
}
fn row_ids(html: &str) -> Vec<String> {
    html.split("<tr data-record=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().to_string())
        .collect()
}
fn no_extra_list_controls(html: &str) {
    for absent in [
        "Search",
        "Filter",
        "total",
        "Total",
        "Count",
        "type=\"search\"",
    ] {
        assert!(!html.contains(absent), "{absent}");
    }
}

macro_rules! check {
    ($name:ident,$f:ident,$b:ident,$body:block) => {
        #[tokio::test]
        #[ignore = "TLS fixture"]
        async fn $name() {
            let ($f, mut $b) = signed(stringify!($name)).await;
            $body
        }
    };
}

include!("realm_user_management/realms.rs");
include!("realm_user_management/users.rs");
include!("realm_user_management/authority.rs");
include!("realm_user_management/audit_and_schema.rs");
include!("realm_user_management/http.rs");
include!("realm_user_management/workspace.rs");
include!("realm_user_management/browser.rs");

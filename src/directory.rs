//! Installation-administrator directory management and lifecycle control.

mod applications;
mod forms;
mod providers;
mod read;
mod resource;
mod submission;
mod view;

use crate::{
    Application,
    administrator::{cookie, expired},
    request_security as sec,
};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
};
use forms::{TokenError, token};
use resource::Resource;
use std::{collections::BTreeMap, net::SocketAddr};
use view::{Page, failure, render};

fn field<'a>(f: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    f.get(name).map(String::as_str).unwrap_or("")
}
pub(crate) fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
fn new_uuid() -> Result<String, ()> {
    let mut b = sec::random().map_err(|_| ())?;
    b[6] = (b[6] & 15) | 64;
    b[8] = (b[8] & 63) | 128;
    let h = b[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}
pub(crate) fn name(value: &str, optional: bool) -> Result<String, ()> {
    if value.chars().any(char::is_control) {
        return Err(());
    }
    let value = value.trim();
    if (!optional && value.is_empty()) || value.chars().count() > 128 || value.len() > 512 {
        Err(())
    } else {
        Ok(value.into())
    }
}
fn version(value: &str) -> Option<i64> {
    value.parse::<i64>().ok().filter(|v| *v > 0)
}

pub(crate) async fn handler(State(app): State<Application>, request: Request) -> Response {
    if request.uri().path().split('/').nth(4) == Some("identity-providers") {
        return providers::handler(app, request).await;
    }
    if request.uri().path().split('/').nth(4) == Some("applications") {
        return applications::handler(app, request).await;
    }
    if request.uri().path().ends_with("/authentication")
        || request.uri().path().ends_with("/access-links")
        || request.uri().path().ends_with("/mfa-recovery")
    {
        return crate::realm_authentication::admin_handler(State(app), request).await;
    }
    let category = if request.uri().path().contains("/users") {
        "realm_user_management"
    } else {
        "realm_management"
    };
    let mut response = handle(&app, request).await;
    let expired_redirect = response
        .headers()
        .get(header::LOCATION)
        .is_some_and(|v| v == "/admin/login?expired=1");
    if response.status().is_client_error()
        || response.status().is_server_error()
        || expired_redirect
    {
        let reason = match response.status() {
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => "malformed",
            StatusCode::FORBIDDEN => "authority",
            StatusCode::CONFLICT => "conflict",
            StatusCode::PAYLOAD_TOO_LARGE => "oversized",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "media_type",
            StatusCode::UNAUTHORIZED => "credentials",
            StatusCode::TOO_MANY_REQUESTS => "admission",
            StatusCode::SEE_OTHER => "authority",
            _ => "storage",
        };
        if app.storage.deny(category, reason).await.is_err() {
            tracing::warn!("directory denial observation unavailable");
        }
    }
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    response
}
async fn handle(app: &Application, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let headers = request.headers().clone();
    let hx = sec::one(&headers, "hx-request") == Some("true");
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
    else {
        return failure(&path, StatusCode::FORBIDDEN, hx);
    };
    let source = match sec::source(&app.config, &headers, peer) {
        Ok(s) => s.to_string(),
        Err(s) => return failure(&path, s, hx),
    };
    let Some(session) = sec::cookie(&headers, "__Host-bloc-admin").map(|v| sec::digest(&v)) else {
        return expired(hx);
    };
    let owner = match app.storage.authorize(&session).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return expired(hx),
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    let Some(route) = Resource::parse(&path) else {
        return failure(&path, StatusCode::NOT_FOUND, hx);
    };
    let is_get = request.method() == Method::GET || request.method() == Method::HEAD;
    let submission = if is_get {
        None
    } else {
        match forms::read_submission(app, request, &session).await {
            Ok(form) => Some(form),
            Err(status) => return failure(&path, status, hx),
        }
    };
    let mut p = Page::new();
    p.email = owner.email;
    p.user = route.user;
    p.create = route.create;
    p.list = route.list;
    p.realm_path = route
        .realm_id
        .map(|id| format!("/admin/realms/{id}"))
        .unwrap_or_default();
    p.list_path = if p.user {
        format!("{}/users", p.realm_path)
    } else {
        "/admin/realms".into()
    };
    p.detail_path = if p.user {
        route
            .user_id
            .map(|id| format!("{}/{id}", p.list_path))
            .unwrap_or_default()
    } else {
        p.realm_path.clone()
    };
    if let Err(error) = read::load_records(&app.storage, &session, &route, &mut p, hx).await {
        return error.response(&path, hx);
    }
    p.version = p.record.version.to_string();
    p.creation = match new_uuid() {
        Ok(id) => id,
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    p.describe(is_get);
    let result = match submission {
        Some(form) => submission::submit(&app.storage, &session, &route, &mut p, &form, hx).await,
        None => read::populate(&app.storage, &session, &route, &mut p, &query, hx).await,
    };
    let response_status = match result {
        std::ops::ControlFlow::Continue(status) => status,
        std::ops::ControlFlow::Break(response) => return response,
    };
    match token(app, &headers, &session, &source).await {
        Ok((t, browser)) => {
            p.csrf = t;
            let mut r = render(&p, response_status, hx);
            if is_get && response_status == StatusCode::OK && !p.realm.id.is_empty() {
                cookie(&mut r, crate::workspace::COOKIE, &p.realm.id);
            }
            if let Some(browser) = browser {
                cookie(&mut r, "__Host-bloc-csrf", &browser);
            }
            r
        }
        Err(TokenError::Throttled(wait)) => {
            let mut p = Page::new();
            p.hidden = true;
            p.fail(
                &format!("Too many attempts. Wait {wait} seconds, then reload the form."),
                &path,
                "Reload form",
            );
            let mut response = render(&p, StatusCode::TOO_MANY_REQUESTS, hx);
            if let Ok(value) = HeaderValue::from_str(&wait.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
            response
        }
        Err(error) => {
            let mut response = failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx);
            if matches!(error, TokenError::Capacity) {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            }
            response
        }
    }
}

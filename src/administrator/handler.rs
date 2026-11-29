use super::{
    Application,
    access::{Failure, change, login, setup_or_recover},
    expired,
    forms::{
        AdmissionError, Submission, admission, field, form_page, read_submission, throttle_feedback,
    },
    navigation,
    response::{clear, retry},
    view::{Page, render, unavailable},
};
use crate::{credentials, request_security as security, storage::directory::DirectoryError};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::net::SocketAddr;
pub(crate) async fn handler(State(app): State<Application>, request: Request) -> Response {
    let category = action(request.uri().path());
    let response = handle_request(&app, request).await;
    if response.status().is_client_error() || response.status().is_server_error() {
        let reason = match response.status() {
            StatusCode::BAD_REQUEST => "malformed",
            StatusCode::FORBIDDEN => "authority",
            StatusCode::UNAUTHORIZED => "credentials",
            StatusCode::CONFLICT => "conflict",
            StatusCode::UNPROCESSABLE_ENTITY => "malformed",
            StatusCode::PAYLOAD_TOO_LARGE => "oversized",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "media_type",
            StatusCode::TOO_MANY_REQUESTS => "admission",
            _ => "storage",
        };
        if app.storage.deny(category, reason).await.is_err() {
            tracing::warn!("administrator denial observation unavailable");
        }
    }
    response
}

async fn handle_request(app: &Application, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let hx = security::one(request.headers(), "hx-request") == Some("true");
    let headers = request.headers().clone();
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
    else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let source = match security::source(&app.config, &headers, peer) {
        Ok(source) => source.to_string(),
        Err(status) => return status.into_response(),
    };
    let protected = matches!(
        path.as_str(),
        "/admin" | "/admin/password" | "/admin/logout"
    );
    let session = security::cookie(&headers, "__Host-bloc-admin").map(|v| security::digest(&v));
    let owner = if protected {
        match session {
            Some(ref digest) => match app.storage.authorize(digest).await {
                Ok(Some(owner)) => Some(owner),
                Ok(None) => return expired(hx),
                Err(_) => return unavailable(&path, hx),
            },
            None => return expired(hx),
        }
    } else {
        None
    };
    let mut page = Page::new(&path);
    if let Some(ref owner) = owner {
        page.email = owner.email.clone();
    }
    if path == "/admin/setup" {
        match app.storage.owner().await {
            Ok(Some(_)) => {
                return page.setup_closed(hx);
            }
            Ok(None) => {}
            Err(_) => return unavailable(&path, hx),
        }
    }
    if protected {
        let Some(ref session) = session else {
            return expired(hx);
        };
        page.workspace = match crate::workspace::Workspace::load(
            &app.storage,
            session,
            Default::default(),
        )
        .await
        {
            Ok(workspace) => workspace,
            Err(DirectoryError::Authority) => return expired(hx),
            Err(_) => return unavailable(&path, hx),
        };
        if request.method() == Method::GET
            && path == "/admin"
            && request.uri().query() != Some("installation=1")
        {
            return match page.workspace.entry(&app.storage, session, &headers).await {
                Ok(target) => navigation(&target, hx),
                Err(DirectoryError::Authority) => expired(hx),
                Err(_) => unavailable(&path, hx),
            };
        }
    }
    let form_session = session.as_ref().filter(|_| protected);
    let render_form =
        |page, status| form_page(app, page, &headers, form_session, &source, status, hx);
    if request.method() == Method::GET {
        if request.uri().query() == Some("expired=1") {
            page.feedback = "Your session ended. Sign in again.".into()
        }
        return render_form(page, StatusCode::OK).await;
    }
    let Submission {
        fields: form,
        browser,
    } = match read_submission(app, request, form_session).await {
        Ok(submission) => submission,
        Err(StatusCode::SERVICE_UNAVAILABLE) => return unavailable(&path, hx),
        Err(status) => return status.into_response(),
    };
    if path == "/admin/logout" {
        let mut response = match app
            .storage
            .sign_out(session.as_ref().unwrap_or(&[0; 32]))
            .await
        {
            Ok(true) => navigation("/admin/login", hx),
            Ok(false) => expired(hx),
            Err(_) => {
                let mut p = Page::new(&path);
                p.feedback = "Sign-out could not be confirmed. Try again shortly.".into();
                render(&p, StatusCode::SERVICE_UNAVAILABLE, hx)
            }
        };
        clear(&mut response);
        return response;
    }
    let source_key = match security::keyed(&app.config, "source", &source) {
        Ok(k) => k,
        Err(_) => return unavailable(&path, hx),
    };
    let email = credentials::normalize_email(field(&form, "email"));
    if matches!(path.as_str(), "/admin/setup" | "/admin/login") && email.is_err() {
        page.invalid = "email";
        page.field_error = "Enter an email address.";
        return render_form(page, StatusCode::UNPROCESSABLE_ENTITY).await;
    }
    if let Ok(ref email) = email {
        page.email = email.clone();
    }
    if path != "/admin/login"
        && credentials::validate_password(
            field(&form, "password"),
            field(&form, "password_confirmation"),
        )
        .is_err()
    {
        page.invalid = "password";
        page.field_error = "Choose a password with 15–128 characters and matching confirmation.";
        return render_form(page, StatusCode::UNPROCESSABLE_ENTITY).await;
    }
    let mut buckets = vec![
        ("credential_source", source_key, 1),
        (
            "hash_work",
            [0; 32],
            if path == "/admin/password" { 2 } else { 1 },
        ),
    ];
    if path == "/admin/login" {
        match security::keyed(&app.config, "identifier", email.as_deref().unwrap_or("")) {
            Ok(key) => buckets.push(("login_identifier", key, 1)),
            Err(_) => return unavailable(&path, hx),
        }
    } else if path == "/admin/password" {
        buckets.push(("password_change", [0; 32], 1))
    } else {
        buckets.push(("operator_code", [0; 32], 1))
    }
    match admission(app, &buckets).await {
        Ok(()) => {}
        Err(AdmissionError::Throttled(wait)) => {
            page.feedback = throttle_feedback(wait);
            return retry(render_form(page, StatusCode::TOO_MANY_REQUESTS).await, wait);
        }
        Err(error) => return error.response(&path, hx),
    }
    if matches!(path.as_str(), "/admin/setup" | "/admin/recovery") {
        let code = field(&form, "code");
        if security::decode(code).is_none() {
            page.feedback = "This code cannot be used. Generate a new code and try again.".into();
            return render_form(page, StatusCode::BAD_REQUEST).await;
        }
        match app
            .storage
            .code_usable(
                if path == "/admin/setup" {
                    "setup"
                } else {
                    "recovery"
                },
                &security::digest(code),
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                if path == "/admin/setup" {
                    match app.storage.owner().await {
                        Ok(Some(_)) => {
                            return page.setup_closed(hx);
                        }
                        Ok(None) => {}
                        Err(_) => return unavailable(&path, hx),
                    }
                }
                page.feedback =
                    "This code cannot be used. Generate a new code and try again.".into();
                return render_form(page, StatusCode::BAD_REQUEST).await;
            }
            Err(_) => return unavailable(&path, hx),
        }
    }
    let result = if path == "/admin/login" {
        login(
            app,
            &form,
            email.as_deref().unwrap_or(""),
            &security::digest(&browser),
        )
        .await
    } else if path == "/admin/password" {
        change(
            app,
            &form,
            session.as_ref().unwrap_or(&[0; 32]),
            owner.as_ref(),
        )
        .await
    } else {
        setup_or_recover(app, &form, &path, email.as_deref().unwrap_or("")).await
    };
    match result {
        Ok(mut response) => {
            if matches!(path.as_str(), "/admin/password" | "/admin/recovery") {
                clear(&mut response)
            }
            if hx && response.status() == StatusCode::SEE_OTHER {
                let location = response.headers().get(header::LOCATION).cloned();
                if let Some(location) = location {
                    *response.status_mut() = StatusCode::OK;
                    response.headers_mut().insert("hx-redirect", location);
                }
            }
            response
        }
        Err(Failure::Status(status, message)) => {
            page.feedback = message.into();
            render_form(page, status).await
        }
        Err(Failure::Storage) => unavailable(&path, hx),
        Err(Failure::Capacity) => retry(unavailable(&path, hx), 1),
    }
}
fn action(path: &str) -> &'static str {
    match path {
        "/admin/setup" => "setup",
        "/admin/login" => "sign_in",
        "/admin/logout" => "sign_out",
        "/admin/password" => "password_change",
        _ => "recovery",
    }
}

use super::{field, forms, name, new_uuid, uuid, version, view::failure};
use crate::{
    Application, administrator::cookie, broker, request_security as sec, storage::broker::Provider,
    workspace::Workspace,
};
use askama::Template;
use axum::{
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};

#[derive(Default)]
struct Page {
    workspace: Workspace,
    email: String,
    realm: String,
    csrf: String,
    title: String,
    list: bool,
    confirm: bool,
    callback: String,
    rows: Vec<Provider>,
    provider: Provider,
    revisions: Vec<i64>,
    bound: bool,
    error: String,
}
#[derive(Template)]
#[template(path = "providers/page.html")]
struct Full<'a> {
    p: &'a Page,
}
#[derive(Template)]
#[template(path = "providers/content.html")]
struct Fragment<'a> {
    p: &'a Page,
}
pub(super) async fn handler(app: Application, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let h = request.headers().clone();
    let hx = sec::one(&h, "hx-request") == Some("true");
    let (r, id) = match parts.as_slice() {
        ["admin", "realms", r, "identity-providers"] if uuid(r) => (*r, None),
        ["admin", "realms", r, "identity-providers", p] if uuid(r) && uuid(p) => (*r, Some(*p)),
        _ => return failure(&path, StatusCode::NOT_FOUND, hx),
    };
    let (session, workspace, email, source) =
        match forms::workspace(&app, &path, &h, forms::peer(&request), r, hx).await {
            Ok(v) => v,
            Err(response) => return *response,
        };
    let get = matches!(*request.method(), Method::GET | Method::HEAD);
    let mut p = Page {
        workspace,
        email,
        realm: r.into(),
        list: id.is_none(),
        title: if id.is_none() {
            "Identity providers"
        } else {
            "Provider settings"
        }
        .into(),
        ..Default::default()
    };
    let mut status = StatusCode::OK;
    let rows = match app.storage.broker_providers(Some(&session), r, id).await {
        Ok(rows) => rows,
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    if let Some(id) = id {
        let Some(provider) = rows.into_iter().next() else {
            return failure(&path, StatusCode::NOT_FOUND, hx);
        };
        p.callback = format!(
            "{}/broker/{id}/callback",
            app.config.realm_issuer(&p.workspace.current.id)
        );
        p.revisions = app.config.broker_bindings.revisions(r, id);
        p.bound = app.config.broker_bindings.get(r, &provider).is_some();
        p.provider = provider;
    } else {
        p.rows = rows;
    }
    if !get {
        let f = match forms::read_submission(&app, request, &session).await {
            Ok(f) => f,
            Err(s) => return failure(&path, s, hx),
        };
        let op = if id.is_none() {
            "create"
        } else {
            field(&f, "action")
        };
        let expected = version(field(&f, "version"));
        if id.is_some() && expected != Some(p.provider.version) {
            p.error = "These settings changed. Reload before continuing.".into();
            status = StatusCode::CONFLICT;
        } else if op == "disable" && field(&f, "confirmed") != "true" {
            p.confirm = true;
            p.title = "Disable identity provider?".into();
        } else {
            if !matches!(op, "create" | "save" | "enable" | "disable")
                || (op == "create") != id.is_none()
            {
                return failure(&path, StatusCode::BAD_REQUEST, hx);
            }
            if op != "disable" {
                let provider = &mut p.provider;
                let label = name(field(&f, "name"), false);
                let client = field(&f, "client_id");
                let issuer = field(&f, "issuer");
                let mode = if op == "create" {
                    "existing_only"
                } else {
                    field(&f, "first_login_mode")
                };
                if label.is_err() {
                    p.error = "Enter a display name of up to 128 characters.".into();
                } else if broker::endpoint(issuer).is_none() {
                    p.error = "Enter the exact HTTPS issuer without a query or fragment.".into();
                } else if client.is_empty()
                    || client.len() > 512
                    || client.chars().any(char::is_control)
                {
                    p.error = "Enter a client ID of up to 512 bytes.".into();
                } else if !matches!(mode, "existing_only" | "create_on_first_login") {
                    p.error = "Choose a first sign-in policy.".into();
                }
                if op == "create" {
                    provider.id = match new_uuid() {
                        Ok(id) => id,
                        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
                    };
                }
                provider.name = label.unwrap_or_default();
                provider.issuer = issuer.into();
                provider.client_id = client.into();
                provider.mode = mode.into();
                let revision = field(&f, "binding_revision");
                provider.revision = version(revision);
                if !revision.is_empty()
                    && (provider.revision.is_none()
                        || app.config.broker_bindings.get(r, provider).is_none())
                {
                    p.error = "Select a provisioned binding revision for this registration.".into();
                }
                if p.error.is_empty() && (op == "enable" || provider.enabled) {
                    match app.config.broker_bindings.get(r, provider) {
                        None => {
                            p.error = "Provision a matching secret binding on each replica, then select its revision.".into();
                        }
                        Some(binding) => {
                            if binding.metadata().await.is_err() {
                                p.error = "Check the issuer, approved endpoints and supported provider metadata before enabling.".into();
                            }
                        }
                    }
                }
            }
            if !p.error.is_empty() {
                status = StatusCode::UNPROCESSABLE_ENTITY;
            } else {
                match app
                    .storage
                    .broker_change(&session, r, op, expected, &p.provider)
                    .await
                    .as_deref()
                {
                    Ok("ok") => {
                        return Redirect::to(&format!(
                            "/admin/realms/{r}/identity-providers/{}",
                            p.provider.id
                        ))
                        .into_response();
                    }
                    Ok("stale") => {
                        p.error = "These settings changed. Reload before continuing.".into();
                        status = StatusCode::CONFLICT;
                    }
                    Ok("duplicate") => {
                        p.error = "This realm already has a registration for that issuer.".into();
                        status = StatusCode::UNPROCESSABLE_ENTITY;
                    }
                    Ok("pinned") => {
                        p.error="Create a separate registration to change the issuer or client ID after enablement.".into();
                        status = StatusCode::UNPROCESSABLE_ENTITY;
                    }
                    Ok("missing") => return failure(&path, StatusCode::NOT_FOUND, hx),
                    _ => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
                }
            }
        }
    }
    let (token, browser) = match forms::token(&app, &h, &session, &source).await {
        Ok(t) => t,
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    p.csrf = token;
    let html = if hx {
        Fragment { p: &p }.render()
    } else {
        Full { p: &p }.render()
    };
    let Ok(html) = html else {
        return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx);
    };
    let mut response = (status, Html(html)).into_response();
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    if let Some(browser) = browser {
        cookie(&mut response, "__Host-bloc-csrf", &browser);
    }
    response
}

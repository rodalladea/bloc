use super::{forms, new_uuid, uuid, view::failure};
use crate::{
    Application,
    administrator::{cookie, expired},
    request_security as sec,
    storage::oidc_applications::{Client, ClientChange},
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Request},
    http::{HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use std::net::SocketAddr;

#[derive(Default)]
struct Page {
    workspace: crate::workspace::Workspace,
    email: String,
    realm: String,
    issuer: String,
    csrf: String,
    list: bool,
    new: bool,
    confirm: bool,
    setup: bool,
    secret: String,
    client: Client,
    rows: Vec<Client>,
    redirect_text: String,
    redirect_error: String,
    feedback: String,
    title: String,
}
#[derive(Template)]
#[template(path = "applications/page.html")]
struct Full<'a> {
    p: &'a Page,
}
#[derive(Template)]
#[template(path = "applications/content.html")]
struct Fragment<'a> {
    p: &'a Page,
}
fn render(p: &Page, status: StatusCode, hx: bool) -> Response {
    let result = if hx {
        Fragment { p }.render()
    } else {
        Full { p }.render()
    };
    let mut r = match result {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    r.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    r
}
fn callbacks(value: &str) -> Option<(Vec<String>, String)> {
    let mut uris = Vec::new();
    let mut host = None;
    for line in value.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > 2048 || s.chars().any(char::is_control) || s.contains('*') || s.contains(' ') {
            return None;
        }
        let u = url::Url::parse(s).ok()?;
        if u.scheme() != "https"
            || !u.username().is_empty()
            || u.password().is_some()
            || u.fragment().is_some()
        {
            return None;
        }
        let h = u.host_str()?.to_owned();
        if host.as_ref().is_some_and(|v| v != &h) || uris.iter().any(|v| v == s) {
            return None;
        }
        host = Some(h);
        uris.push(s.to_owned());
    }
    if uris.is_empty() || uris.len() > 32 {
        return None;
    }
    Some((uris, host?))
}
fn value<'a>(fields: &'a std::collections::BTreeMap<String, String>, name: &str) -> &'a str {
    fields.get(name).map(String::as_str).unwrap_or("")
}
fn checked(value: &str) -> Option<bool> {
    match value {
        "" | "false" => Some(false),
        "true" | "on" => Some(true),
        _ => None,
    }
}

pub(super) async fn handler(app: Application, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let hx = sec::one(request.headers(), "hx-request") == Some("true");
    let pieces: Vec<_> = path.trim_matches('/').split('/').collect();
    let (realm, item, view) = match pieces.as_slice() {
        ["admin", "realms", realm, "applications"] => (*realm, None, None),
        ["admin", "realms", realm, "applications", item] if *item == "new" || uuid(item) => {
            (*realm, Some(*item), None)
        }
        [
            "admin",
            "realms",
            realm,
            "applications",
            item,
            view @ ("setup" | "configuration.json"),
        ] if uuid(item) => (*realm, Some(*item), Some(*view)),
        _ => return failure(&path, StatusCode::NOT_FOUND, hx),
    };
    if !uuid(realm) {
        return failure(&path, StatusCode::NOT_FOUND, hx);
    }
    let id = item.filter(|v| *v != "new");
    let is_get = request.method() == Method::GET || request.method() == Method::HEAD;
    if !is_get && (item == Some("new") || view.is_some()) {
        return failure(&path, StatusCode::NOT_FOUND, hx);
    }
    let headers = request.headers().clone();
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
    else {
        return failure(&path, StatusCode::FORBIDDEN, hx);
    };
    let source = match sec::source(&app.config, &headers, peer) {
        Ok(s) => s.to_string(),
        Err(status) => return failure(&path, status, hx),
    };
    let Some(session) = sec::cookie(&headers, "__Host-bloc-admin").map(|s| sec::digest(&s)) else {
        return expired(hx);
    };
    let owner = match app.storage.authorize(&session).await {
        Ok(Some(v)) => v,
        Ok(None) => return expired(hx),
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    let current = match app
        .storage
        .directory_realms(&session, Some(realm), None)
        .await
    {
        Ok(v) => v.into_iter().next(),
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    let Some(current) = current else {
        return failure(&path, StatusCode::NOT_FOUND, hx);
    };
    let workspace = match crate::workspace::Workspace::load(&app.storage, &session, current).await {
        Ok(w) => w,
        Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    };
    let mut p = Page {
        issuer: app.config.realm_issuer(&workspace.current.id),
        workspace,
        email: owner.email,
        realm: realm.into(),
        list: item.is_none() && is_get,
        new: item == Some("new"),
        setup: view == Some("setup"),
        ..Page::default()
    };
    p.title = if p.list {
        "Applications"
    } else if p.setup {
        "Client setup"
    } else if p.new || id.is_none() {
        "Register application"
    } else {
        "Application settings"
    }
    .into();
    if let Some(id) = id {
        p.client = match app.storage.oidc_clients(&session, realm, Some(id)).await {
            Ok(mut v) if !v.is_empty() => v.remove(0),
            Ok(_) => return failure(&path, StatusCode::NOT_FOUND, hx),
            Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
        };
        if view == Some("configuration.json") {
            let settings = serde_json::json!({
                "issuer": p.issuer,
                "discovery_url": format!("{}/.well-known/openid-configuration", p.issuer),
                "client_id": p.client.id,
                "redirect_uris": p.client.redirects,
                "scope": "openid",
                "response_type": "code",
                "grant_type": "authorization_code",
                "code_challenge_method": "S256",
                "token_endpoint_auth_method": "client_secret_basic"
            });
            return (
                [(
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"bloc-oidc.json\"",
                )],
                axum::Json(settings),
            )
                .into_response();
        }
        p.redirect_text = p.client.redirects.join("\n");
    } else if p.list {
        p.rows = match app.storage.oidc_clients(&session, realm, None).await {
            Ok(v) => v,
            Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
        };
    }
    let mut status = StatusCode::OK;
    if !is_get {
        let form = match forms::read_submission(&app, request, &session).await {
            Ok(v) => v,
            Err(s) => return failure(&path, s, hx),
        };
        let action = value(&form, "action");
        let create = id.is_none();
        p.new = create;
        let new_id = if create {
            match new_uuid() {
                Ok(v) => v,
                Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
            }
        } else {
            id.unwrap_or("").to_owned()
        };
        let rotation = action == "rotate";
        let expected = if create {
            None
        } else {
            match value(&form, "version").parse::<i64>() {
                Ok(v) if v > 0 => Some(v),
                _ => return failure(&path, StatusCode::UNPROCESSABLE_ENTITY, hx),
            }
        };
        let mut name = String::new();
        let mut uris = Vec::new();
        let mut host = String::new();
        let mut scopes = vec!["openid".to_owned()];
        let mut enabled = false;
        let mut mode = "user";
        if !rotation {
            name = match super::name(value(&form, "name"), false) {
                Ok(v) if v.chars().count() <= 80 => v,
                _ => String::new(),
            };
            p.redirect_text = value(&form, "redirect_uris").to_owned();
            if let Some((u, h)) = callbacks(&p.redirect_text) {
                uris = u;
                host = h;
            } else {
                p.redirect_error = "Enter 1–32 distinct HTTPS URLs on the same host. Omit fragments, wildcards and credentials.".into();
            }
            enabled = checked(value(&form, "enabled")).unwrap_or(false);
            mode = if create {
                "user"
            } else {
                value(&form, "approval_mode")
            };
            let profile = checked(value(&form, "profile"));
            let email = checked(value(&form, "email"));
            if profile == Some(true) {
                scopes.push("profile".into())
            }
            if email == Some(true) {
                scopes.push("email".into())
            }
            if name.is_empty()
                || uris.is_empty()
                || !matches!(mode, "user" | "admin")
                || profile.is_none()
                || email.is_none()
                || checked(value(&form, "enabled")).is_none()
            {
                if name.is_empty() {
                    p.feedback = "Enter an application name of up to 80 characters.".into();
                } else if p.redirect_error.is_empty() {
                    p.feedback = "Review the approval and sign-in settings.".into();
                }
                p.client.name = value(&form, "name").to_owned();
                p.client.enabled = enabled;
                p.client.mode = mode.into();
                p.client.scopes.clone_from(&scopes);
                status = StatusCode::UNPROCESSABLE_ENTITY;
            }
        }
        if status == StatusCode::OK {
            let secret = if create || rotation {
                match sec::random() {
                    Ok(v) => Some(sec::encode(&v)),
                    Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
                }
            } else {
                None
            };
            let digest = secret.as_deref().map(sec::digest);
            let change = ClientChange {
                operation: if create {
                    "create"
                } else if rotation {
                    "rotate"
                } else {
                    "save"
                },
                realm,
                id: &new_id,
                version: expected,
                name: (!rotation).then_some(name.as_str()),
                redirects: (!rotation).then_some(uris.as_slice()),
                host: (!rotation).then_some(host.as_str()),
                enabled: (!rotation).then_some(enabled),
                mode: (!rotation).then_some(mode),
                scopes: (!rotation).then_some(scopes.as_slice()),
                credential: digest.as_ref(),
                confirmed: value(&form, "confirmed") == "true",
            };
            let result = match app.storage.oidc_client_save(&session, change).await {
                Ok(v) => v,
                Err(_) => return failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
            };
            match result.as_str() {
                "ok" if secret.is_some() => {
                    p.secret = secret.unwrap_or_default();
                    p.client.id = new_id;
                    p.client.name = if create { name } else { p.client.name };
                    p.list = false;
                    p.new = false;
                    p.title = if create {
                        "Application registered"
                    } else {
                        "Client secret rotated"
                    }
                    .into();
                }
                "ok" => {
                    return axum::response::Redirect::to(&format!(
                        "/admin/realms/{realm}/applications/{new_id}"
                    ))
                    .into_response();
                }
                "confirm" => {
                    p.confirm = true;
                    p.title = "Confirm application change".into();
                    p.client.name = name;
                    p.client.mode = mode.into();
                    p.client.enabled = enabled;
                    p.client.scopes = scopes;
                    p.redirect_text = uris.join("\n");
                }
                "stale" => {
                    p.feedback = "These settings changed. Reload before continuing.".into();
                    status = StatusCode::CONFLICT;
                }
                "host" | "invalid" => {
                    p.redirect_error =
                        "Enter exact HTTPS redirect addresses on the registered host.".into();
                    p.client.name = name;
                    p.client.enabled = enabled;
                    p.client.mode = mode.into();
                    p.client.scopes = scopes;
                    status = StatusCode::UNPROCESSABLE_ENTITY;
                }
                _ => return failure(&path, StatusCode::NOT_FOUND, hx),
            }
        }
    }
    match forms::token(&app, &headers, &session, &source).await {
        Ok((token, browser)) => {
            p.csrf = token;
            let mut response = render(&p, status, hx && p.secret.is_empty());
            if let Some(browser) = browser {
                cookie(&mut response, "__Host-bloc-csrf", &browser)
            }
            response
        }
        Err(_) => failure(&path, StatusCode::SERVICE_UNAVAILABLE, hx),
    }
}

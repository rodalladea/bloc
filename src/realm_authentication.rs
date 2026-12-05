//! Realm-scoped HTML authentication and own-account controls.
use crate::{
    Application, credentials, directory, request_security as sec,
    storage::realm::{self as realm_storage, Account, Authority, Commit, Policy, Session},
};
use askama::Template;
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use sec::native_origin;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
type Form = BTreeMap<String, String>;
mod failure;
mod request;
use failure::Failure;
use request::{
    clear, cookie, cookie_name, device, form_token, key, nav, post, random, reserve, source, val,
    version,
};

mod access;
mod account;
mod admin;
mod broker;
mod broker_account;
mod broker_ownership;
mod broker_recovery;
mod mfa;
mod oidc;
mod recovery;
mod security;
mod submission;
mod view;
mod webauthn;
pub(crate) use admin::admin_handler;
use view::*;
pub(crate) async fn handler(State(app): State<Application>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let hx = sec::one(request.headers(), "hx-request") == Some("true");
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let realm = parts.get(1).copied().unwrap_or("");
    let action = if path.contains("/recover-mfa") || path.contains("/recovery-code") {
        "mfa_recovery"
    } else if path.contains("/account/security/totp") || path.contains("/account/security/webauthn")
    {
        "mfa_enrollment"
    } else if path.contains("/account/security") {
        "mfa_account"
    } else if path.contains("/mfa") {
        "mfa_proof"
    } else {
        match parts.last().copied().unwrap_or("") {
            "register" => "registration",
            "login" => "sign_in",
            "logout" => "sign_out",
            "exchange" => "link_exchange",
            "activate" => "activation",
            "reset-password" => "reset",
            "profile" => "profile",
            "password" => "password_change",
            "revoke" | "revoke-others" => "session_revoke",
            _ => "form_issue",
        }
    };
    let mut response = match handle(&app, request, &path, hx).await {
        Ok(r) => r,
        Err(f) => f.response(realm, &path, hx),
    };
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if path.ends_with("/logout") && response.status() == StatusCode::SERVICE_UNAVAILABLE {
        clear(&mut response, realm)
    }
    if response.status().is_client_error() || response.status().is_server_error() {
        let reason = match response.status() {
            StatusCode::FORBIDDEN => "authority",
            StatusCode::UNPROCESSABLE_ENTITY => "credentials",
            StatusCode::CONFLICT => "conflict",
            StatusCode::TOO_MANY_REQUESTS => "admission",
            StatusCode::PAYLOAD_TOO_LARGE => "oversized",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "media_type",
            StatusCode::BAD_REQUEST => "malformed",
            _ => "storage",
        };
        if app.storage.realm_deny(action, reason).await.is_err() {
            tracing::warn!("realm denial observation unavailable")
        }
    }
    response
}
struct Flow {
    source: String,
    h: HeaderMap,
    query: String,
    route: String,
    target: Option<String>,
    realm: String,
    get: bool,
    policy: Policy,
    p: Page,
    session: Option<[u8; 32]>,
    form: Form,
    link: Option<[u8; 32]>,
    purpose: &'static str,
    form_purpose: &'static str,
    path: String,
}
async fn handle(
    app: &Application,
    request: Request,
    path: &str,
    hx: bool,
) -> Result<Response, Failure> {
    let source = source(app, &request)?;
    let h = request.headers().clone();
    let query = request.uri().query().unwrap_or("").to_owned();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    if parts.len() < 3 || !directory::uuid(parts[1]) {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "This realm is unavailable.",
        ));
    }
    let r = parts[1];
    let route = parts[2..].join("/");
    if parts[2] == "broker" {
        return broker::handle(app, request, r, &parts[3..], hx).await;
    }
    if matches!(
        route.as_str(),
        ".well-known/openid-configuration" | "oidc/jwks"
    ) {
        return oidc::metadata(app, request, r, route == "oidc/jwks").await;
    }
    if route == "oidc/authorize" {
        return oidc::authorize(app, request, r).await;
    }
    if route == "oidc/token" {
        return oidc::token(app, request, r).await;
    }
    if route == "oidc/userinfo" {
        return oidc::userinfo(app, request, r).await;
    }
    if let Some(interaction) = route.strip_prefix("oidc/interaction/")
        && directory::uuid(interaction)
    {
        return oidc::interaction(app, request, r, interaction).await;
    }
    if route == "account/linked-accounts" || route.starts_with("account/linked-accounts/") {
        return broker_account::handle(app, request, r, &route, hx).await;
    }
    let application_revoke = route
        .strip_prefix("account/applications/")
        .and_then(|s| s.strip_suffix("/revoke"))
        .filter(|s| directory::uuid(s));
    if route == "account/applications" || application_revoke.is_some() {
        return oidc::account(app, request, r, application_revoke, &source, hx).await;
    }
    if route == "mfa"
        || route.starts_with("mfa/")
        || route == "account/security"
        || route.starts_with("account/security/")
        || route.starts_with("recover-mfa")
    {
        let factor_callback = if request.method() == Method::GET
            && let Some(bearer) = mfa::bearer(request.headers(), r)
            && let Some(browser) =
                sec::cookie(request.headers(), &cookie_name(r, Some("anonymous")))
        {
            app.storage
                .broker_form_callback(r, None, Some(&bearer), &sec::digest(&browser))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let scoped_browser =
            if request.method() == Method::GET && (route == "mfa" || route.starts_with("mfa/")) {
                sec::cookie(request.headers(), &cookie_name(r, Some("oidc")))
                    .map(|value| sec::digest(&value))
            } else {
                None
            };
        let mut response = mfa::handle(app, request, r, &route, hx).await?;
        if response.status().is_success()
            && let Some(callback) = factor_callback
        {
            oidc::attach_callback_origin(&mut response, &callback);
        } else if response.status().is_success()
            && let Some(browser) = scoped_browser
            && let Ok(Some(callback)) = app.storage.oidc_browser_callback(r, &browser).await
        {
            oidc::attach_callback_origin(&mut response, &callback);
        }
        return Ok(response);
    }
    let target = if parts.len() == 6
        && parts[2] == "account"
        && parts[3] == "sessions"
        && parts[5] == "revoke"
        && directory::uuid(parts[4])
    {
        Some(parts[4])
    } else {
        None
    };
    if !matches!(
        route.as_str(),
        "login"
            | "register"
            | "activate"
            | "reset-password"
            | "activate/exchange"
            | "reset-password/exchange"
            | "logout"
            | "account"
            | "account/profile"
            | "account/password"
            | "account/sessions"
            | "account/sessions/revoke-others"
    ) && target.is_none()
    {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "This page is unavailable.",
        ));
    }
    let get = request.method() == Method::GET || request.method() == Method::HEAD;
    let allowed = if get && (route == "logout" || route.ends_with("/exchange")) {
        Some("POST")
    } else if !get && matches!(route.as_str(), "account" | "account/sessions") {
        Some("GET, HEAD")
    } else {
        None
    };
    if let Some(allowed) = allowed {
        let mut response = Failure::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Use the page link or form to continue.",
        )
        .response(r, path, hx);
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(allowed));
        return Ok(response);
    }
    let policy = app.storage.realm_policy(r, None).await?.ok_or(Failure {
        status: StatusCode::NOT_FOUND,
        state: "unavailable",
        message: "Check the address or contact your administrator.",
        retry: None,
    })?;
    let mut p = Page::new(r, path);
    p.name = app.storage.realm_name(r).await?.unwrap_or_default();
    p.registration = policy.registration;
    p.protected = route.starts_with("account") || route == "logout";
    let session = sec::cookie(&h, &cookie_name(r, None)).map(|x| sec::digest(&x));
    if p.protected {
        p.account = match session.as_ref() {
            Some(s) => app.storage.realm_account(r, s, get).await?,
            None => None,
        }
        .unwrap_or_default();
        if p.account.user.is_empty() {
            if !get && mfa::bearer(&h, r).is_some() {
                return Err(Failure::new(
                    StatusCode::FORBIDDEN,
                    "Complete the required verification before changing your account.",
                ));
            }
            if !get
                && let Some(s) = session.as_ref()
                && app.storage.realm_mfa_noncompliant(r, s).await?
            {
                return Err(Failure::new(
                    StatusCode::FORBIDDEN,
                    "Your security requirements changed. Sign in again before continuing.",
                ));
            }
            return Ok(nav(&format!("{}/login?expired=1", p.base), hx));
        }
    }
    if route == "account/password" && p.account.credential.is_none() {
        return Err(no_password());
    }
    if route == "account" {
        if let Some(s) = session.as_ref() {
            let original =
                sec::cookie(&h, &cookie_name(r, Some("anonymous"))).map(|b| sec::digest(&b));
            if let Some((kind, target)) = app
                .storage
                .broker_session_continuation(r, s, original.as_ref())
                .await
                .map_err(|_| {
                    Failure::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Sign-in is temporarily unavailable.",
                    )
                })?
            {
                let path = match (kind.as_str(), target) {
                    ("owner", Some(id)) => format!("{}/broker/continue/{id}", p.base),
                    ("interaction", Some(id)) => format!("{}/oidc/interaction/{id}", p.base),
                    _ => format!("{}/account/profile", p.base),
                };
                return Ok(nav(&path, hx));
            }
        }
        if let (Some(session), Some(browser)) = (
            session.as_ref(),
            sec::cookie(&h, &cookie_name(r, Some("oidc"))).map(|b| sec::digest(&b)),
        ) && let Some(interaction) = app
            .storage
            .oidc_pending_for_browser(r, &browser, session)
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?
        {
            return Ok(nav(
                &format!("/realms/{r}/oidc/interaction/{interaction}"),
                hx,
            ));
        }
        let destination = if query == "password-saved=1" {
            "password?saved=1"
        } else {
            "profile"
        };
        return Ok(nav(&format!("{}/account/{destination}", p.base), hx));
    }
    if route == "register" && !policy.registration {
        return Err(Failure {
            status: StatusCode::FORBIDDEN,
            state: "registration-disabled",
            message: "Contact your administrator to get access.",
            retry: None,
        });
    }
    let form = if get {
        Form::new()
    } else {
        post(app, request).await?
    };
    let link_route = route.starts_with("activate") || route.starts_with("reset-password");
    let purpose = if route.starts_with("activate") {
        "activation"
    } else {
        "reset"
    };
    if link_route && !query.is_empty() {
        return Err(Failure::link());
    }
    let mut link = None;
    if link_route
        && !route.ends_with("/exchange")
        && let Some(b) = sec::cookie(&h, &cookie_name(r, Some(purpose)))
    {
        link = app
            .storage
            .realm_form_link(r, purpose, &sec::digest(&b))
            .await?;
    }
    if link_route && !get && !route.ends_with("/exchange") && link.is_none() {
        if let Some(b) = sec::cookie(&h, &cookie_name(r, Some(purpose))) {
            if app
                .storage
                .realm_form_expired(r, purpose, &sec::digest(&b))
                .await?
            {
                return Err(Failure::csrf());
            }
            return Err(Failure::link());
        }
        return Err(Failure::csrf());
    }
    let form_purpose = if p.protected {
        "account"
    } else if link.is_some() {
        purpose
    } else {
        "anonymous"
    };
    p.state = match route.as_str() {
        "register" => "registration",
        "account/profile" => "profile",
        "account/password" => "password",
        "account/sessions" | "account/sessions/revoke-others" => "sessions",
        _ if target.is_some() => "sessions",
        _ if link_route && link.is_none() => "link-entry",
        _ if link_route => purpose,
        _ => "login",
    };
    p.version = if p.state == "profile" {
        p.account.version
    } else {
        policy.version
    };
    let flow = Flow {
        source,
        h,
        query,
        route,
        target: target.map(str::to_owned),
        realm: r.into(),
        get,
        policy,
        p,
        session,
        form,
        link,
        purpose,
        form_purpose,
        path: path.into(),
    };
    if flow.p.protected {
        account::handle(app, flow, hx).await
    } else {
        access::handle(app, flow, hx).await
    }
}
#[cfg(test)]
mod tests;

fn no_password() -> Failure {
    Failure::new(
        StatusCode::FORBIDDEN,
        "This account signs in with an identity provider.",
    )
}

use super::{Failure, Form, view::Page};
use crate::{
    Application, request_security as sec,
    storage::realm::{self as realm_storage, Authority},
};
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use std::net::SocketAddr;

pub(super) fn cookie_name(r: &str, p: Option<&str>) -> String {
    match p {
        Some(p) => format!("__Host-bloc-realm-{r}-{p}"),
        None => format!("__Host-bloc-realm-{r}"),
    }
}
pub(super) fn cookie(response: &mut Response, name: &str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{name}={value}; Secure; HttpOnly; SameSite=Lax; Path=/{}",
        if value.is_empty() { "; Max-Age=0" } else { "" }
    )) {
        response.headers_mut().append(header::SET_COOKIE, v);
    }
}
pub(super) fn clear(response: &mut Response, r: &str) {
    cookie(response, &cookie_name(r, None), "");
    cookie(response, &cookie_name(r, Some("account")), "");
}
pub(super) fn nav(path: &str, hx: bool) -> Response {
    let mut response = crate::administrator::navigation(path, hx);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
pub(super) fn val<'a>(f: &'a Form, n: &str) -> &'a str {
    f.get(n).map(String::as_str).unwrap_or("")
}
pub(super) fn version(f: &Form) -> i64 {
    val(f, "version").parse().unwrap_or(0)
}
pub(super) fn random() -> Result<String, Failure> {
    sec::random()
        .map(|x| sec::encode(&x))
        .map_err(|_| realm_storage::Error::Storage.into())
}
pub(super) fn key(app: &Application, p: &str, v: &str) -> Result<[u8; 32], Failure> {
    sec::keyed(&app.config, p, v).map_err(|_| realm_storage::Error::Storage.into())
}
pub(super) async fn reserve(app: &Application, b: &[(&str, [u8; 32], i32)]) -> Result<(), Failure> {
    match app.storage.realm_reserve(b).await? {
        0 => Ok(()),
        -1 => Err(realm_storage::Error::Capacity.into()),
        s => Err(Failure {
            status: StatusCode::TOO_MANY_REQUESTS,
            state: "throttled",
            message: "Too many attempts. Wait before trying again.",
            retry: Some(s),
        }),
    }
}
pub(super) async fn post(app: &Application, request: Request) -> Result<Form, Failure> {
    if !sec::origin(&app.config, request.headers()) && !sec::native_origin(request.headers()) {
        return Err(Failure::csrf());
    }
    if sec::one(request.headers(), "content-type").and_then(|x| x.split(';').next())
        != Some("application/x-www-form-urlencoded")
    {
        return Err(Failure::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Submit this form using the supported format.",
        ));
    }
    let b = to_bytes(request.into_body(), 16384).await.map_err(|_| {
        Failure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The submitted form is too large.",
        )
    })?;
    sec::form_fields(&b).map_err(|s| Failure::new(s, "The request could not be read."))
}
pub(super) fn source(app: &Application, request: &Request) -> Result<String, Failure> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or_else(Failure::csrf)?;
    sec::source(&app.config, request.headers(), peer.0)
        .map(|x| x.to_string())
        .map_err(|s| Failure::new(s, "The request could not be accepted."))
}
pub(super) async fn form_token(
    app: &Application,
    p: &mut Page,
    h: &HeaderMap,
    purpose: &str,
    session: Option<&[u8; 32]>,
    link: Option<&[u8; 32]>,
    source: &str,
) -> Result<Option<String>, Failure> {
    let name = cookie_name(&p.realm, Some(purpose));
    if let Some(b) = sec::cookie(h, &name)
        && let Some(t) = app
            .storage
            .realm_form(Authority {
                realm: &p.realm,
                purpose,
                browser: &sec::digest(&b),
                token: None,
                session,
                link,
            })
            .await?
    {
        p.csrf = sec::encode(&t);
        return Ok(None);
    }
    if purpose == "anonymous" {
        reserve(
            app,
            &[("form_source", key(app, "realm-form-source", source)?, 1)],
        )
        .await?;
    }
    let b = random()?;
    let token = sec::random().map_err(|_| realm_storage::Error::Storage)?;
    let t = app
        .storage
        .realm_form(Authority {
            realm: &p.realm,
            purpose,
            browser: &sec::digest(&b),
            token: Some(&token),
            session,
            link,
        })
        .await?
        .ok_or_else(Failure::csrf)?;
    p.csrf = sec::encode(&t);
    Ok(Some(b))
}
pub(super) fn device(h: &HeaderMap) -> String {
    let Some(ua) = sec::one(h, "user-agent") else {
        return "Unknown device".into();
    };
    let browser = if ua.contains("Firefox/") {
        "Firefox"
    } else if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("Chrome/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        return "Unknown device".into();
    };
    let os = if ua.contains("iPhone") {
        "iPhone"
    } else if ua.contains("iPad") {
        "iPad"
    } else if ua.contains("Android") {
        "Android"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        "Unknown device"
    };
    format!("{browser} · {os}")
}

use super::{
    Application, cookie,
    response::retry,
    view::{Page, render, unavailable},
};
use crate::request_security as security;
use axum::{
    body::to_bytes,
    extract::Request,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
pub(super) enum AdmissionError {
    Throttled(i32),
    Capacity,
    Storage,
}
impl AdmissionError {
    pub(super) fn response(self, path: &str, hx: bool) -> Response {
        match self {
            Self::Throttled(wait) => {
                let mut page = Page::new(path);
                page.path = path.into();
                page.reload = true;
                page.feedback = throttle_feedback(wait);
                retry(render(&page, StatusCode::TOO_MANY_REQUESTS, hx), wait)
            }
            Self::Capacity => retry(unavailable(path, hx), 60),
            Self::Storage => unavailable(path, hx),
        }
    }
}
pub(super) fn throttle_feedback(wait: i32) -> String {
    format!("Too many attempts. Wait {wait} seconds, then try again.")
}
pub(super) async fn admission(
    app: &Application,
    buckets: &[(&str, [u8; 32], i32)],
) -> Result<(), AdmissionError> {
    match app.storage.reserve(buckets).await {
        Ok(0) => Ok(()),
        Ok(-1) => Err(AdmissionError::Capacity),
        Ok(wait) => Err(AdmissionError::Throttled(wait)),
        Err(_) => Err(AdmissionError::Storage),
    }
}
pub(super) async fn form_page(
    app: &Application,
    mut page: Page,
    headers: &HeaderMap,
    session: Option<&[u8; 32]>,
    source: &str,
    status: StatusCode,
    hx: bool,
) -> Response {
    let existing = security::cookie(headers, "__Host-bloc-csrf");
    if let Some(ref bearer) = existing {
        match app
            .storage
            .form(&security::digest(bearer), session, None)
            .await
        {
            Ok(Some(token)) => {
                page.csrf = security::encode(&token);
                return render(&page, status, hx);
            }
            Ok(None) => {}
            Err(_) => return unavailable(&page.path, hx),
        }
    }
    let source_key = match security::keyed(&app.config, "source", source) {
        Ok(k) => k,
        Err(_) => return unavailable(&page.path, hx),
    };
    if let Err(error) = admission(app, &[("form_issue_source", source_key, 1)]).await {
        return error.response(
            if page.home {
                "/admin?installation=1"
            } else {
                &page.path
            },
            hx,
        );
    }
    let (browser, token) = match (security::random(), security::random()) {
        (Ok(b), Ok(t)) => (security::encode(&b), t),
        _ => return unavailable(&page.path, hx),
    };
    match app
        .storage
        .form(&security::digest(&browser), session, Some(&token))
        .await
    {
        Ok(Some(token)) => {
            page.csrf = security::encode(&token);
            let mut r = render(&page, status, hx);
            cookie(&mut r, "__Host-bloc-csrf", &browser);
            r
        }
        Ok(None) => retry(unavailable(&page.path, hx), 60),
        Err(_) => unavailable(&page.path, hx),
    }
}
pub(super) fn field<'a>(form: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    form.get(name).map(String::as_str).unwrap_or("")
}

pub(super) struct Submission {
    pub(super) fields: BTreeMap<String, String>,
    pub(super) browser: String,
}

pub(super) async fn read_submission(
    app: &Application,
    request: Request,
    session: Option<&[u8; 32]>,
) -> Result<Submission, StatusCode> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let headers = &parts.headers;
    if !security::origin(&app.config, headers)
        && !(path == "/admin/logout" && security::native_origin(headers))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if security::one(headers, "content-type").and_then(|v| v.split(';').next())
        != Some("application/x-www-form-urlencoded")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let bytes = match to_bytes(body, 16384).await {
        Ok(b) => b,
        Err(_) => return Err(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let form = security::form(&bytes)?;
    let Some(browser) = security::cookie(headers, "__Host-bloc-csrf") else {
        return Err(StatusCode::FORBIDDEN);
    };
    let Some(submitted) = security::decode(field(&form, "csrf")) else {
        return Err(StatusCode::FORBIDDEN);
    };
    match app
        .storage
        .form(&security::digest(&browser), session, None)
        .await
    {
        Ok(Some(token)) if bool::from(token.as_slice().ct_eq(&submitted)) => {}
        Ok(_) => return Err(StatusCode::FORBIDDEN),
        Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
    }
    Ok(Submission {
        fields: form,
        browser,
    })
}

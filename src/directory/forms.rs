use super::field;
use crate::{Application, request_security as sec};
use axum::{
    body::to_bytes,
    extract::Request,
    http::{HeaderMap, StatusCode},
};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
pub(super) enum TokenError {
    Storage,
    Capacity,
    Throttled(i32),
}
pub(super) async fn token(
    app: &Application,
    headers: &HeaderMap,
    session: &[u8; 32],
    source: &str,
) -> Result<(String, Option<String>), TokenError> {
    if let Some(browser) = sec::cookie(headers, "__Host-bloc-csrf")
        && let Some(t) = app
            .storage
            .form(&sec::digest(&browser), Some(session), None)
            .await
            .map_err(|_| TokenError::Storage)?
    {
        return Ok((sec::encode(&t), None));
    }
    let key = sec::keyed(&app.config, "source", source).map_err(|_| TokenError::Storage)?;
    match app
        .storage
        .reserve(&[("form_issue_source", key, 1)])
        .await
        .map_err(|_| TokenError::Storage)?
    {
        0 => {}
        -1 => return Err(TokenError::Capacity),
        wait => return Err(TokenError::Throttled(wait)),
    }
    let browser = sec::encode(&sec::random().map_err(|_| TokenError::Storage)?);
    let t = sec::random().map_err(|_| TokenError::Storage)?;
    let t = app
        .storage
        .form(&sec::digest(&browser), Some(session), Some(&t))
        .await
        .map_err(|_| TokenError::Storage)?
        .ok_or(TokenError::Capacity)?;
    Ok((sec::encode(&t), Some(browser)))
}

pub(super) async fn read_submission(
    app: &Application,
    request: Request,
    session: &[u8; 32],
) -> Result<BTreeMap<String, String>, StatusCode> {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;
    if !sec::origin(&app.config, headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if sec::one(headers, "content-type").and_then(|v| v.split(';').next())
        != Some("application/x-www-form-urlencoded")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let bytes = match to_bytes(body, 16384).await {
        Ok(b) => b,
        Err(_) => return Err(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let form = sec::form_fields(&bytes)?;
    let browser = sec::cookie(headers, "__Host-bloc-csrf");
    let submitted = sec::decode(field(&form, "csrf"));
    match (browser, submitted) {
        (Some(browser), Some(submitted)) => match app
            .storage
            .form(&sec::digest(&browser), Some(session), None)
            .await
        {
            Ok(Some(t)) if bool::from(t.as_slice().ct_eq(&submitted)) => {}
            Ok(_) => return Err(StatusCode::FORBIDDEN),
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
        },
        _ => return Err(StatusCode::FORBIDDEN),
    }
    Ok(form)
}

pub(super) fn peer(request: &Request) -> Option<std::net::SocketAddr> {
    request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0)
}
pub(super) async fn workspace(
    app: &Application,
    path: &str,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    realm: &str,
    hx: bool,
) -> Result<([u8; 32], crate::workspace::Workspace, String, String), Box<axum::response::Response>>
{
    use super::view::failure;
    use crate::administrator::expired;
    let Some(peer) = peer else {
        return Err(Box::new(failure(path, StatusCode::FORBIDDEN, hx)));
    };
    let source = match sec::source(&app.config, headers, peer) {
        Ok(s) => s.to_string(),
        Err(status) => return Err(Box::new(failure(path, status, hx))),
    };
    let Some(session) = sec::cookie(headers, "__Host-bloc-admin").map(|s| sec::digest(&s)) else {
        return Err(Box::new(expired(hx)));
    };
    let owner = match app.storage.authorize(&session).await {
        Ok(Some(v)) => v,
        Ok(None) => return Err(Box::new(expired(hx))),
        Err(_) => return Err(Box::new(failure(path, StatusCode::SERVICE_UNAVAILABLE, hx))),
    };
    let current = match app
        .storage
        .directory_realms(&session, Some(realm), None)
        .await
    {
        Ok(v) => v.into_iter().next(),
        Err(_) => return Err(Box::new(failure(path, StatusCode::SERVICE_UNAVAILABLE, hx))),
    };
    let Some(current) = current else {
        return Err(Box::new(failure(path, StatusCode::NOT_FOUND, hx)));
    };
    let workspace = match crate::workspace::Workspace::load(&app.storage, &session, current).await {
        Ok(w) => w,
        Err(_) => return Err(Box::new(failure(path, StatusCode::SERVICE_UNAVAILABLE, hx))),
    };
    Ok((session, workspace, owner.email, source))
}

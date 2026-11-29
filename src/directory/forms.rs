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

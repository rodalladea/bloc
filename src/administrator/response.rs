use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
pub(crate) fn cookie(response: &mut Response, name: &str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{name}={value}; Secure; HttpOnly; SameSite=Strict; Path=/"
    )) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}
pub(super) fn clear(response: &mut Response) {
    for name in ["__Host-bloc-admin", "__Host-bloc-csrf"] {
        if let Ok(value) = HeaderValue::from_str(&format!(
            "{name}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        )) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
}
pub(crate) fn navigation(path: &str, hx: bool) -> Response {
    let mut response = Redirect::to(path).into_response();
    if hx {
        *response.status_mut() = StatusCode::OK;
        response.headers_mut().insert(
            "hx-redirect",
            HeaderValue::from_str(path).unwrap_or(HeaderValue::from_static("/admin/login")),
        );
    }
    response
}
pub(crate) fn expired(hx: bool) -> Response {
    if hx {
        let mut response = (
            StatusCode::UNAUTHORIZED,
            "Your session ended. Sign in again.",
        )
            .into_response();
        response.headers_mut().insert(
            "hx-redirect",
            HeaderValue::from_static("/admin/login?expired=1"),
        );
        response
    } else {
        navigation("/admin/login?expired=1", false)
    }
}
pub(super) fn retry(mut response: Response, seconds: i32) -> Response {
    if let Ok(v) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

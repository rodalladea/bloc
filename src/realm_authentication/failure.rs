use super::view::{Page, render};
use crate::{credentials, storage::realm as realm_storage};
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::Response,
};

#[derive(Debug)]
pub(super) struct Failure {
    pub(super) status: StatusCode,
    pub(super) state: &'static str,
    pub(super) message: &'static str,
    pub(super) retry: Option<i32>,
}
impl Failure {
    pub(super) fn new(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            state: "error",
            message,
            retry: None,
        }
    }
    pub(super) fn csrf() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "This form cannot be submitted. Reload the page to continue. For an access link, reopen the original link or enter its code again.",
        )
    }
    pub(super) fn link() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            state: "link-invalid",
            message: "It may have expired or been replaced. Ask your administrator for a new link.",
            retry: None,
        }
    }
    pub(super) fn response(self, r: &str, path: &str, hx: bool) -> Response {
        let mut p = Page::new(r, path);
        p.hidden = true;
        p.state = self.state;
        let mfa_route = path.contains("/mfa")
            || path.contains("/recover-mfa")
            || path.contains("/account/security");
        p.title = match self.state {
            "link-invalid" => "This link can’t be used",
            "unavailable" => "This realm is unavailable",
            "registration-disabled" => "Registration is unavailable",
            "throttled" if mfa_route => "Try again later",
            "throttled" => "Try again shortly",
            _ => "Temporarily unavailable",
        }
        .into();
        p.feedback = if let Some(seconds) = self.retry {
            format!("{} Try again in {seconds} seconds.", self.message)
        } else {
            self.message.into()
        };
        p.link = if path.contains("/recover-mfa") {
            format!("/realms/{r}/recover-mfa")
        } else if path.contains("/mfa") || path.contains("/account/security/") {
            format!("/realms/{r}/mfa")
        } else {
            path.into()
        };
        p.error = true;
        let mut response = render(&p, self.status, hx);
        if let Some(s) = self.retry
            && let Ok(v) = HeaderValue::from_str(&s.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, v);
        }
        response
    }
}
impl From<realm_storage::Error> for Failure {
    fn from(e: realm_storage::Error) -> Self {
        let known = matches!(
            &e,
            realm_storage::Error::Aborted
                | realm_storage::Error::BeforeCommit
                | realm_storage::Error::Capacity
                | realm_storage::Error::Authority
        );
        if known {
            tracing::warn!("realm authority transition aborted");
        } else {
            tracing::warn!("realm authority outcome unavailable");
        }
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            state: if known {
                "service-unavailable"
            } else {
                "outcome-unconfirmed"
            },
            message: if known {
                "bloc cannot complete this request. No authentication success was recorded."
            } else {
                "bloc cannot confirm the outcome; this response granted no new access. Try again shortly."
            },
            retry: if matches!(e, realm_storage::Error::Capacity) {
                Some(60)
            } else {
                None
            },
        }
    }
}
impl From<credentials::Error> for Failure {
    fn from(e: credentials::Error) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            state: "service-unavailable",
            message: "Try again shortly. Your password has not been changed.",
            retry: if e == credentials::Error::Capacity {
                Some(1)
            } else {
                None
            },
        }
    }
}

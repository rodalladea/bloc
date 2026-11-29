use super::{Application, cookie, forms::field, navigation};
use crate::{
    credentials, request_security as security,
    storage::{Claim, Credentials},
};
use axum::{http::StatusCode, response::Response};
use std::collections::BTreeMap;
pub(super) enum Failure {
    Status(StatusCode, &'static str),
    Storage,
    Capacity,
}
impl From<credentials::Error> for Failure {
    fn from(e: credentials::Error) -> Self {
        if e == credentials::Error::Capacity {
            Self::Capacity
        } else {
            Self::Storage
        }
    }
}
pub(super) async fn login(
    app: &Application,
    form: &BTreeMap<String, String>,
    email: &str,
    old_browser: &[u8; 32],
) -> Result<Response, Failure> {
    let owner = app.storage.owner().await.map_err(|_| Failure::Storage)?;
    let valid = owner
        .as_ref()
        .is_some_and(|o| o.email == email && !o.recovery_required);
    let phc = if valid {
        owner
            .as_ref()
            .map(|o| o.phc.clone())
            .unwrap_or_else(|| app.dummy.clone())
    } else {
        app.dummy.clone()
    };
    let verified = app
        .worker
        .verify(field(form, "password").into(), phc)
        .await?;
    if !valid || !verified {
        return Err(Failure::Status(
            StatusCode::UNAUTHORIZED,
            "Email or password is incorrect.",
        ));
    }
    let (session, browser, token) = (
        security::random().map_err(|_| Failure::Storage)?,
        security::random().map_err(|_| Failure::Storage)?,
        security::random().map_err(|_| Failure::Storage)?,
    );
    let (session, browser) = (security::encode(&session), security::encode(&browser));
    if !app
        .storage
        .authenticate(
            &security::digest(&session),
            owner.map(|o| o.version).unwrap_or(0),
            &security::digest(&browser),
            &token,
            Some(old_browser),
        )
        .await
        .map_err(|_| Failure::Storage)?
    {
        return Err(Failure::Status(
            StatusCode::UNAUTHORIZED,
            "Email or password is incorrect.",
        ));
    }
    let mut response = navigation("/admin", false);
    cookie(&mut response, "__Host-bloc-admin", &session);
    cookie(&mut response, "__Host-bloc-csrf", &browser);
    Ok(response)
}
pub(super) async fn change(
    app: &Application,
    form: &BTreeMap<String, String>,
    session: &[u8; 32],
    owner: Option<&Credentials>,
) -> Result<Response, Failure> {
    let Some(owner) = owner else {
        return Err(Failure::Storage);
    };
    if !app
        .worker
        .verify(field(form, "current_password").into(), owner.phc.clone())
        .await?
    {
        return Err(Failure::Status(
            StatusCode::BAD_REQUEST,
            "Password change was refused. Check your current password.",
        ));
    }
    let phc = app.worker.hash(field(form, "password").into()).await?;
    if !app
        .storage
        .replace_password(session, owner.version, &phc, false)
        .await
        .map_err(|_| Failure::Storage)?
    {
        return Err(Failure::Status(
            StatusCode::CONFLICT,
            "Your credentials changed. Sign in again.",
        ));
    }
    Ok(navigation("/admin/login", false))
}
pub(super) async fn setup_or_recover(
    app: &Application,
    form: &BTreeMap<String, String>,
    path: &str,
    email: &str,
) -> Result<Response, Failure> {
    let phc = app.worker.hash(field(form, "password").into()).await?;
    let digest = security::digest(field(form, "code"));
    if path == "/admin/setup" {
        match app
            .storage
            .claim_owner(&digest, email, &phc)
            .await
            .map_err(|_| Failure::Storage)?
        {
            Claim::Created => {}
            Claim::Closed => {
                return Err(Failure::Status(
                    StatusCode::CONFLICT,
                    "This installation already has an administrator.",
                ));
            }
            Claim::Unusable => {
                return Err(Failure::Status(
                    StatusCode::BAD_REQUEST,
                    "This code cannot be used. Generate a new code and try again.",
                ));
            }
        }
    } else if !app
        .storage
        .replace_password(&digest, 0, &phc, true)
        .await
        .map_err(|_| Failure::Storage)?
    {
        return Err(Failure::Status(
            StatusCode::BAD_REQUEST,
            "This code cannot be used. Generate a new code and try again.",
        ));
    }
    Ok(navigation("/admin/login", false))
}

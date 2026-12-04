use super::{Error, Storage};
use crate::storage::realm::Credential;

pub(crate) struct BrowserDecision<'a> {
    pub realm: &'a str,
    pub attempt: &'a str,
    pub browser: &'a [u8; 32],
    pub csrf: &'a [u8; 32],
    pub session: Option<&'a [u8; 32]>,
}

pub(crate) struct NewAuthority {
    pub bearer: [u8; 32],
    pub account_browser: [u8; 32],
    pub token: [u8; 32],
    pub device: String,
}

impl Storage {
    pub(crate) async fn broker_expired_application(
        &self,
        r: &str,
        p: &str,
        state: &[u8; 32],
        b: &[u8; 32],
    ) -> Result<Option<(String, String, String)>, Error> {
        self.compatible().await?;
        sqlx::query_as(
            "SELECT * FROM bloc.broker_expired_application($1::text::uuid,$2::text::uuid,$3,$4)",
        )
        .bind(r)
        .bind(p)
        .bind(state.as_slice())
        .bind(b.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_form_callback(
        &self,
        r: &str,
        attempt: Option<&str>,
        bearer: Option<&[u8; 32]>,
        b: &[u8; 32],
    ) -> Result<Option<String>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_form_callback($1::text::uuid,$2::text::uuid,$3,$4)")
            .bind(r)
            .bind(attempt)
            .bind(bearer.map(|s| s.as_slice()))
            .bind(b.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn broker_owner_target(
        &self,
        realm: &str,
        attempt: &str,
        browser: &[u8; 32],
        session: &[u8; 32],
    ) -> Result<Option<String>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_owner_target($1::text::uuid,$2::text::uuid,$3,$4)")
            .bind(realm)
            .bind(attempt)
            .bind(browser.as_slice())
            .bind(session.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn broker_session_continuation(
        &self,
        realm: &str,
        session: &[u8; 32],
        browser: Option<&[u8; 32]>,
    ) -> Result<Option<(String, Option<String>)>, Error> {
        self.compatible().await?;
        sqlx::query_as("SELECT * FROM bloc.broker_session_continuation($1::text::uuid,$2,$3)")
            .bind(realm)
            .bind(session.as_slice())
            .bind(browser.map(|b| b.as_slice()))
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn broker_password_proof(
        &self,
        request: &BrowserDecision<'_>,
        user: &Credential,
        fresh: &NewAuthority,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_verify_owner_password($1::text::uuid,$2::text::uuid,$3,$4,$5::text::uuid,$6,$7,$8,$9,$10,$11)")
            .bind(request.realm).bind(request.attempt).bind(request.browser.as_slice()).bind(request.csrf.as_slice())
            .bind(&user.user).bind(user.version).bind(user.user_version).bind(fresh.bearer.as_slice())
            .bind(fresh.account_browser.as_slice()).bind(fresh.token.as_slice()).bind(&fresh.device)
            .fetch_one(&self.pool).await.map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn broker_sign_in(
        &self,
        request: &BrowserDecision<'_>,
        confirmed: bool,
        fresh: &NewAuthority,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.broker_sign_in($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(request.realm)
        .bind(request.attempt)
        .bind(request.browser.as_slice())
        .bind(request.csrf.as_slice())
        .bind(request.session.map(|s| s.as_slice()))
        .bind(confirmed)
        .bind(fresh.bearer.as_slice())
        .bind(fresh.account_browser.as_slice())
        .bind(fresh.token.as_slice())
        .bind(&fresh.device)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
}

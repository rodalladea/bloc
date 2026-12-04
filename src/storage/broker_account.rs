use super::{Error, Storage, broker_ownership::BrowserDecision};
use sqlx::Row;

pub(crate) struct AccountLink {
    pub provider: String,
    pub name: String,
    pub enabled: bool,
    pub linked: bool,
    pub alternative: bool,
}

pub(crate) struct AccountAction<'a> {
    pub realm: &'a str,
    pub session: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub csrf: &'a [u8; 32],
    pub provider: &'a str,
}

impl Storage {
    pub(crate) async fn broker_links(
        &self,
        r: &str,
        session: &[u8; 32],
    ) -> Result<Vec<AccountLink>, Error> {
        self.compatible().await?;
        let rows = sqlx::query("SELECT * FROM bloc.broker_account_links($1::text::uuid,$2)")
            .bind(r)
            .bind(session.as_slice())
            .fetch_all(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(|r| AccountLink {
                provider: r.get("provider"),
                name: r.get("label"),
                enabled: r.get("enabled"),
                linked: r.get("linked"),
                alternative: r.get("alternative"),
            })
            .collect())
    }
    pub(crate) async fn broker_intent(
        &self,
        a: &AccountAction<'_>,
        op: &str,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.broker_account_intent($1::text::uuid,$2,$3,$4,$5::text::uuid,$6)",
        )
        .bind(a.realm)
        .bind(a.session.as_slice())
        .bind(a.browser.as_slice())
        .bind(a.csrf.as_slice())
        .bind(a.provider)
        .bind(op)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_cancel_intent(
        &self,
        a: &AccountAction<'_>,
        id: &str,
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_cancel_intent($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6)")
            .bind(a.realm).bind(id).bind(a.provider).bind(a.session.as_slice()).bind(a.browser.as_slice()).bind(a.csrf.as_slice())
            .fetch_one(&self.pool).await.map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_unlink(
        &self,
        a: &AccountAction<'_>,
        id: &str,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.broker_unlink($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6)",
        )
        .bind(a.realm)
        .bind(a.provider)
        .bind(id)
        .bind(a.session.as_slice())
        .bind(a.browser.as_slice())
        .bind(a.csrf.as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_intent_details(
        &self,
        r: &str,
        s: &[u8; 32],
        b: &[u8; 32],
        op: &str,
    ) -> Result<Option<(String, String, String)>, Error> {
        self.compatible().await?;
        sqlx::query_as("SELECT * FROM bloc.broker_intent_details($1::text::uuid,$2,$3,$4)")
            .bind(r)
            .bind(s.as_slice())
            .bind(b.as_slice())
            .bind(op)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_account_target(
        &self,
        r: &str,
        id: &str,
        b: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<Option<(String, String)>, Error> {
        self.compatible().await?;
        sqlx::query_as(
            "SELECT * FROM bloc.broker_account_target($1::text::uuid,$2::text::uuid,$3,$4)",
        )
        .bind(r)
        .bind(id)
        .bind(b.as_slice())
        .bind(s.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_account_finish(
        &self,
        d: &BrowserDecision<'_>,
        bearer: &[u8; 32],
        token: &[u8; 32],
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.broker_account_finish($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7)",
        )
        .bind(d.realm)
        .bind(d.attempt)
        .bind(d.browser.as_slice())
        .bind(d.csrf.as_slice())
        .bind(d.session.map(|s| s.as_slice()))
        .bind(bearer.as_slice())
        .bind(token.as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
}

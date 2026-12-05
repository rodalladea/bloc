use super::{
    Storage,
    broker::Provider,
    realm::{Error, error, mfa::recovery::AssistedIssue},
};

impl Storage {
    pub(crate) async fn broker_recovery_choices(
        &self,
        r: &str,
        u: &str,
        admin: &[u8; 32],
    ) -> Result<Vec<Provider>, Error> {
        self.compatible().await.map_err(|_| Error::Storage)?;
        let rows=sqlx::query("SELECT p.*,p.id::text AS provider_id FROM bloc.broker_recovery_choices($1::text::uuid,$2::text::uuid,$3) p")
            .bind(r).bind(u).bind(admin.as_slice()).fetch_all(&self.pool).await.map_err(error)?;
        Ok(rows.into_iter().map(Provider::read).collect())
    }

    pub(crate) async fn broker_recovery_issue(
        &self,
        p: AssistedIssue<'_>,
        provider: &str,
    ) -> Result<String, Error> {
        self.compatible().await.map_err(|_| Error::Storage)?;
        sqlx::query_scalar("SELECT bloc.broker_recovery_issue($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6,$7,$8,$9,$10)")
            .bind(p.realm).bind(p.user).bind(provider).bind(p.session.as_slice()).bind(p.browser.as_slice()).bind(p.csrf.as_slice())
            .bind(p.expected).bind(p.admin_version).bind(p.confirmed).bind(p.digest.as_slice()).fetch_one(&self.pool).await.map_err(error)
    }

    pub(crate) async fn broker_recovery_exchange(
        &self,
        r: &str,
        browser: &[u8; 32],
        csrf: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<Option<(String, String)>, Error> {
        self.compatible().await.map_err(|_| Error::Storage)?;
        sqlx::query_as("SELECT * FROM bloc.broker_recovery_exchange($1::text::uuid,$2,$3,$4)")
            .bind(r)
            .bind(browser.as_slice())
            .bind(csrf.as_slice())
            .bind(digest.as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(error)
    }

    pub(crate) async fn broker_recovery_confirm(
        &self,
        r: &str,
        id: &str,
        browser: &[u8; 32],
        csrf: &[u8; 32],
        bearer: &[u8; 32],
        new_csrf: &[u8; 32],
    ) -> Result<bool, Error> {
        self.compatible().await.map_err(|_| Error::Storage)?;
        sqlx::query_scalar(
            "SELECT bloc.broker_recovery_confirm($1::text::uuid,$2::text::uuid,$3,$4,$5,$6)",
        )
        .bind(r)
        .bind(id)
        .bind(browser.as_slice())
        .bind(csrf.as_slice())
        .bind(bearer.as_slice())
        .bind(new_csrf.as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(error)
    }
}

use super::{Error, Storage};
use sqlx::Row;

#[derive(Default, Clone)]
pub(crate) struct Provider {
    pub id: String,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub revision: Option<i64>,
    pub version: i64,
    pub mode: String,
    pub enabled: bool,
    pub pinned: bool,
}

impl Provider {
    pub(super) fn read(row: sqlx::postgres::PgRow) -> Self {
        Self {
            id: row.get("provider_id"),
            name: row.get("display_name"),
            issuer: row.get("issuer"),
            client_id: row.get("client_id"),
            revision: row.get("binding_revision"),
            version: row.get("version"),
            mode: row.get("first_login_mode"),
            enabled: row.get("enabled"),
            pinned: row.get("ever_enabled"),
        }
    }
}

impl Storage {
    pub(crate) async fn broker_providers(
        &self,
        admin: Option<&[u8; 32]>,
        realm: &str,
        id: Option<&str>,
    ) -> Result<Vec<Provider>, Error> {
        self.compatible().await?;
        let rows=if let Some(admin)=admin {
            sqlx::query("SELECT p.*, p.id::text AS provider_id FROM bloc.broker_admin_providers($1,$2::text::uuid,$3::text::uuid) p")
                .bind(admin.as_slice()).bind(realm).bind(id).fetch_all(&self.pool).await
        } else {
            sqlx::query("SELECT p.*, p.id::text AS provider_id FROM bloc.broker_choices($1::text::uuid,$2::text::uuid) p")
                .bind(realm).bind(id).fetch_all(&self.pool).await
        }.map_err(|_|Error::Unavailable)?;
        Ok(rows.into_iter().map(Provider::read).collect())
    }

    pub(crate) async fn broker_change(
        &self,
        admin: &[u8; 32],
        realm: &str,
        operation: &str,
        expected: Option<i64>,
        provider: &Provider,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_provider_change($1,$2::text::uuid,$3::text::uuid,$4,$5,$6,$7,$8,$9,$10)")
            .bind(admin.as_slice()).bind(realm).bind(&provider.id).bind(expected).bind(operation).bind(&provider.name).bind(&provider.issuer)
            .bind(&provider.client_id).bind(provider.revision).bind(&provider.mode).fetch_one(&self.pool).await.map_err(|_|Error::Unavailable)
    }
}
pub(crate) struct Start<'a> {
    pub realm: &'a str,
    pub provider: &'a Provider,
    pub browser: &'a [u8; 32],
    pub csrf: &'a [u8; 32],
    pub state: &'a [u8; 32],
    pub nonce: &'a [u8; 32],
    pub envelope: &'a [u8],
    pub parent: Option<&'a str>,
    pub interaction: Option<&'a str>,
    pub interaction_browser: Option<&'a [u8; 32]>,
    pub session: Option<&'a [u8; 32]>,
    pub operation: Option<&'a str>,
}
pub(crate) struct Claim {
    pub attempt: String,
    pub version: i64,
    pub nonce: Vec<u8>,
    pub envelope: Vec<u8>,
    pub require_iss: bool,
    pub require_fresh: bool,
    pub started: i64,
}
impl Storage {
    pub(crate) async fn broker_interaction(
        &self,
        r: &str,
        browser: &[u8; 32],
        fresh: bool,
    ) -> Result<Option<String>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_interaction($1::text::uuid,$2,$3)")
            .bind(r)
            .bind(browser.as_slice())
            .bind(fresh)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_start(&self, q: Start<'_>) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_start_context($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9::text::uuid,$10,$11,$12,$13::text::uuid,$14)")
          .bind(q.realm).bind(&q.provider.id).bind(q.provider.version).bind(q.browser.as_slice()).bind(q.csrf.as_slice()).bind(q.state.as_slice())
          .bind(q.nonce.as_slice()).bind(q.envelope).bind(q.interaction).bind(q.interaction_browser.map(<[u8;32]>::as_slice))
          .bind(q.session.map(<[u8;32]>::as_slice)).bind(None::<bool>).bind(q.parent).bind(q.operation).fetch_one(&self.pool).await.map_err(|_|Error::Unavailable)
    }
    pub(crate) async fn broker_discovered(
        &self,
        realm: &str,
        provider: &str,
        state: &[u8; 32],
        browser: &[u8; 32],
        requires_iss: Option<bool>,
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_discovered($1::text::uuid,$2::text::uuid,$3,$4,$5)")
            .bind(realm)
            .bind(provider)
            .bind(state.as_slice())
            .bind(browser.as_slice())
            .bind(requires_iss)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_owner_choices(
        &self,
        realm: &str,
        attempt: &str,
        browser: &[u8; 32],
    ) -> Result<Vec<Provider>, Error> {
        self.compatible().await?;
        let rows = sqlx::query("SELECT p.*,p.id::text AS provider_id FROM bloc.broker_owner_choices($1::text::uuid,$2::text::uuid,$3) p")
            .bind(realm).bind(attempt).bind(browser.as_slice()).fetch_all(&self.pool).await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(Provider::read).collect())
    }
    pub(crate) async fn broker_claim(
        &self,
        r: &str,
        p: &str,
        state: &[u8; 32],
        browser: &[u8; 32],
    ) -> Result<Option<Claim>, Error> {
        self.compatible().await?;
        let row =
            sqlx::query("SELECT * FROM bloc.broker_claim($1::text::uuid,$2::text::uuid,$3,$4)")
                .bind(r)
                .bind(p)
                .bind(state.as_slice())
                .bind(browser.as_slice())
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| Error::Unavailable)?;
        Ok(row.map(|row| Claim {
            attempt: row.get("attempt_id"),
            version: row.get("provider_version"),
            nonce: row.get("nonce_digest"),
            envelope: row.get("envelope"),
            require_iss: row.get("require_iss"),
            require_fresh: row.get("require_fresh"),
            started: row.get("started"),
        }))
    }
    pub(crate) async fn broker_verified(
        &self,
        r: &str,
        id: &str,
        browser: &[u8; 32],
        v: &crate::broker::VerifiedIdentity,
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_verified($1::text::uuid,$2::text::uuid,$3,$4,$5,$6)")
            .bind(r)
            .bind(id)
            .bind(browser.as_slice())
            .bind(&v.subject)
            .bind(&v.email)
            .bind(v.auth_time)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn broker_decision(
        &self,
        r: &str,
        id: &str,
        browser: &[u8; 32],
    ) -> Result<Option<(String, String)>, Error> {
        self.compatible().await?;
        sqlx::query_as("SELECT label,disposition FROM bloc.broker_owner_view($1::text::uuid,$2::text::uuid,$3)").bind(r).bind(id).bind(browser.as_slice())
            .fetch_optional(&self.pool).await.map_err(|_|Error::Unavailable)
    }
    pub(crate) async fn broker_cancel(
        &self,
        r: &str,
        id: &str,
        browser: &[u8; 32],
        csrf: &[u8; 32],
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.broker_cancel($1::text::uuid,$2::text::uuid,$3,$4)")
            .bind(r)
            .bind(id)
            .bind(browser.as_slice())
            .bind(csrf.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
}

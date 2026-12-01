use super::{Error, Storage};
use sqlx::Row;

#[derive(Clone, Default)]
pub(crate) struct Client {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub mode: String,
    pub scopes: Vec<String>,
    pub redirects: Vec<String>,
    pub host: String,
    pub frozen: bool,
    pub version: i64,
}

pub(crate) struct ClientChange<'a> {
    pub operation: &'a str,
    pub realm: &'a str,
    pub id: &'a str,
    pub version: Option<i64>,
    pub name: Option<&'a str>,
    pub redirects: Option<&'a [String]>,
    pub host: Option<&'a str>,
    pub enabled: Option<bool>,
    pub mode: Option<&'a str>,
    pub scopes: Option<&'a [String]>,
    pub credential: Option<&'a [u8; 32]>,
    pub confirmed: bool,
}

pub(crate) struct AdministrativeIssue<'a> {
    pub realm: &'a str,
    pub client: &'a str,
    pub callback: &'a str,
    pub scopes: &'a [String],
    pub challenge: &'a str,
    pub state: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub session: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub code: &'a [u8; 32],
}

pub(crate) struct ConsentStart<'a> {
    pub realm: &'a str,
    pub client: &'a str,
    pub callback: &'a str,
    pub scopes: &'a [String],
    pub challenge: &'a str,
    pub state: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub session: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub csrf: &'a [u8; 32],
    pub forced: bool,
}
pub(crate) struct ConsentFinalization<'a> {
    pub realm: &'a str,
    pub interaction: &'a str,
    pub session: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub csrf: &'a [u8; 32],
    pub decision: &'a str,
    pub code: &'a [u8; 32],
}
pub(crate) struct PersonalGrant {
    pub client: String,
    pub name: String,
    pub labels: String,
}
pub(crate) struct LoginStart<'a> {
    pub realm: &'a str,
    pub client: &'a str,
    pub callback: &'a str,
    pub scopes: &'a [String],
    pub challenge: &'a str,
    pub state: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub browser: &'a [u8; 32],
    pub forced: bool,
}
pub(crate) struct LoginResume {
    pub outcome: String,
    pub callback: String,
    pub state: Option<String>,
    pub app_name: Option<String>,
    pub realm_name: Option<String>,
    pub user_email: Option<String>,
    pub scopes: Vec<String>,
}
impl Storage {
    pub(crate) async fn oidc_browser_callback(
        &self,
        realm: &str,
        browser: &[u8; 32],
    ) -> Result<Option<String>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_browser_callback($1::text::uuid,$2)")
            .bind(realm)
            .bind(browser.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_auth_age(
        &self,
        realm: &str,
        session: &[u8; 32],
    ) -> Result<Option<i64>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_auth_age($1::text::uuid,$2)")
            .bind(realm)
            .bind(session.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_cancel_login(
        &self,
        realm: &str,
        browser: &[u8; 32],
    ) -> Result<Option<(String, Option<String>)>, Error> {
        self.compatible().await?;
        sqlx::query_as(
            "SELECT callback, original_state FROM bloc.oidc_cancel_login($1::text::uuid,$2)",
        )
        .bind(realm)
        .bind(browser.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_begin_login(&self, req: LoginStart<'_>) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.oidc_begin_login($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(req.realm)
        .bind(req.client)
        .bind(req.callback)
        .bind(req.scopes)
        .bind(req.challenge)
        .bind(req.state)
        .bind(req.nonce)
        .bind(req.browser.as_slice())
        .bind(req.forced)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn oidc_pending_for_browser(
        &self,
        realm: &str,
        browser: &[u8; 32],
        session: &[u8; 32],
    ) -> Result<Option<String>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_pending_for_browser($1::text::uuid,$2,$3)")
            .bind(realm)
            .bind(browser.as_slice())
            .bind(session.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn oidc_resume_login(
        &self,
        realm: &str,
        interaction: &str,
        browser: &[u8; 32],
        session: &[u8; 32],
        csrf: &[u8; 32],
        code: &[u8; 32],
    ) -> Result<Option<LoginResume>, Error> {
        self.compatible().await?;
        let row = sqlx::query(
            "SELECT * FROM bloc.oidc_resume_login($1::text::uuid,$2::text::uuid,$3,$4,$5,$6)",
        )
        .bind(realm)
        .bind(interaction)
        .bind(browser.as_slice())
        .bind(session.as_slice())
        .bind(csrf.as_slice())
        .bind(code.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)?;
        Ok(row.map(|r| LoginResume {
            outcome: r.get("outcome"),
            callback: r.get("callback"),
            state: r.get("original_state"),
            app_name: r.get("app_name"),
            realm_name: r.get("realm_name"),
            user_email: r.get("user_email"),
            scopes: r.get("scopes"),
        }))
    }
    pub(crate) async fn oidc_public_keys(&self, realm: &str) -> Result<Vec<String>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT public_key FROM bloc.oidc_public_keys($1::text::uuid)")
            .bind(realm)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(crate) async fn oidc_reserve(
        &self,
        scope: &str,
        subject: &[u8; 32],
        budget: i32,
    ) -> Result<i32, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_reserve($1,$2,$3)")
            .bind(scope)
            .bind(subject.as_slice())
            .bind(budget)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_grants(
        &self,
        realm: &str,
        session: &[u8; 32],
    ) -> Result<Vec<PersonalGrant>, Error> {
        self.compatible().await?;
        let rows = sqlx::query("SELECT client_id,display_name,approved_scopes FROM bloc.oidc_grants($1::text::uuid,$2)")
            .bind(realm).bind(session.as_slice()).fetch_all(&self.pool).await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let scopes: Vec<String> = row.get("approved_scopes");
                let labels = scopes
                    .iter()
                    .filter_map(|s| match s.as_str() {
                        "openid" => Some("Account identifier"),
                        "profile" => Some("Display name"),
                        "email" => Some("Email address"),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" · ");
                PersonalGrant {
                    client: row.get("client_id"),
                    name: row.get("display_name"),
                    labels,
                }
            })
            .collect())
    }
    pub(crate) async fn oidc_revoke(
        &self,
        realm: &str,
        client: &str,
        session: &[u8; 32],
        browser: &[u8; 32],
        token: &[u8; 32],
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_revoke($1::text::uuid,$2::text::uuid,$3,$4,$5)")
            .bind(realm)
            .bind(client)
            .bind(session.as_slice())
            .bind(browser.as_slice())
            .bind(token.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_finalize_consent(
        &self,
        req: ConsentFinalization<'_>,
    ) -> Result<Option<(String, String, Option<String>)>, Error> {
        self.compatible().await?;
        sqlx::query_as("SELECT outcome,redirect_uri,original_state FROM bloc.oidc_finalize_consent($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7)")
            .bind(req.realm).bind(req.interaction).bind(req.session.as_slice())
            .bind(req.browser.as_slice()).bind(req.csrf.as_slice()).bind(req.decision)
            .bind(req.code.as_slice()).fetch_optional(&self.pool).await.map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_begin_consent(
        &self,
        req: ConsentStart<'_>,
    ) -> Result<Option<(String, String, String, String)>, Error> {
        self.compatible().await?;
        sqlx::query_as("SELECT interaction_id,app_name,realm_name,user_email FROM bloc.oidc_begin_consent($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
            .bind(req.realm).bind(req.client).bind(req.callback).bind(req.scopes)
            .bind(req.challenge).bind(req.state).bind(req.nonce).bind(req.session.as_slice())
            .bind(req.browser.as_slice()).bind(req.csrf.as_slice()).bind(req.forced)
            .fetch_optional(&self.pool).await.map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_issue_existing(
        &self,
        req: AdministrativeIssue<'_>,
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.oidc_issue_existing($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(req.realm)
        .bind(req.client)
        .bind(req.callback)
        .bind(req.scopes)
        .bind(req.challenge)
        .bind(req.state)
        .bind(req.nonce)
        .bind(req.session.as_slice())
        .bind(req.browser.as_slice())
        .bind(req.code.as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_silent_prerequisite(
        &self,
        realm: &str,
        id: &str,
        redirect: &str,
        scopes: &[String],
        session: Option<&[u8; 32]>,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.oidc_silent_prerequisite($1::text::uuid,$2::text::uuid,$3,$4,$5)",
        )
        .bind(realm)
        .bind(id)
        .bind(redirect)
        .bind(scopes)
        .bind(session.map(|s| s.as_slice()))
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_authorization_client(
        &self,
        realm: &str,
        id: &str,
        redirect: &str,
    ) -> Result<Option<Vec<String>>, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT allowed_scopes FROM bloc.oidc_authorization_client($1::text::uuid,$2::text::uuid,$3)")
            .bind(realm)
            .bind(id)
            .bind(redirect)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) async fn oidc_clients(
        &self,
        session: &[u8; 32],
        realm: &str,
        id: Option<&str>,
    ) -> Result<Vec<Client>, Error> {
        self.compatible().await?;
        let rows = sqlx::query("SELECT * FROM bloc.oidc_clients($1,$2::text::uuid,$3::text::uuid)")
            .bind(session.as_slice())
            .bind(realm)
            .bind(id)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(|r| Client {
                id: r.get("client_id"),
                name: r.get("display_name"),
                enabled: r.get("enabled"),
                mode: r.get("approval_mode"),
                scopes: r.get("allowed_scopes"),
                redirects: r.get("redirect_uris"),
                host: r.get("sector_host"),
                frozen: r.get("first_enabled"),
                version: r.get("version"),
            })
            .collect())
    }
    pub(crate) async fn oidc_client_save(
        &self,
        session: &[u8; 32],
        c: ClientChange<'_>,
    ) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_client_save($1,$2,$3::text::uuid,$4::text::uuid,$5,$6,$7,$8,$9,$10,$11,$12,$13)")
        .bind(session.as_slice()).bind(c.operation).bind(c.realm).bind(c.id).bind(c.version).bind(c.name).bind(c.redirects).bind(c.host).bind(c.enabled).bind(c.mode).bind(c.scopes).bind(c.credential.map(|v|v.as_slice())).bind(c.confirmed).fetch_one(&self.pool).await.map_err(|_|Error::Unavailable)
    }
}

pub(crate) struct ExchangeSnapshot {
    pub outcome: String,
    pub kid: Option<String>,
    pub generation: Option<i64>,
    pub jwk: Option<String>,
    pub subject: Option<String>,
    pub nonce: Option<String>,
    pub authentication_time: Option<i64>,
    pub now: Option<i64>,
    pub session_end: Option<i64>,
}
pub(crate) struct Exchange<'a> {
    pub realm: &'a str,
    pub client: &'a str,
    pub secret: &'a [u8; 32],
    pub code: &'a [u8; 32],
    pub callback: &'a str,
    pub challenge: &'a str,
}
impl Storage {
    pub(crate) async fn oidc_exchange_snapshot(
        &self,
        x: &Exchange<'_>,
    ) -> Result<ExchangeSnapshot, Error> {
        self.compatible().await?;
        let r = sqlx::query(
            "SELECT * FROM bloc.oidc_exchange_snapshot($1::text::uuid,$2::text::uuid,$3,$4,$5,$6)",
        )
        .bind(x.realm)
        .bind(x.client)
        .bind(x.secret.as_slice())
        .bind(x.code.as_slice())
        .bind(x.callback)
        .bind(x.challenge)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)?;
        Ok(ExchangeSnapshot {
            outcome: r.get("outcome"),
            kid: r.get("kid"),
            generation: r.get("generation"),
            jwk: r.get("public_key"),
            subject: r.get("subject"),
            nonce: r.get("requested_nonce"),
            authentication_time: r.get("authentication_time"),
            now: r.get("now_seconds"),
            session_end: r.get("session_end"),
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn oidc_exchange_commit(
        &self,
        x: &Exchange<'_>,
        kid: &str,
        generation: i64,
        subject: &str,
        issued: i64,
        expires: i64,
        bearer: &[u8; 32],
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_exchange_commit($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9::text::uuid,$10,$11,$12)")
            .bind(x.realm).bind(x.client).bind(x.secret.as_slice()).bind(x.code.as_slice()).bind(x.callback).bind(x.challenge).bind(kid).bind(generation).bind(subject).bind(issued).bind(expires).bind(bearer.as_slice()).fetch_one(&self.pool).await.map_err(|_| Error::Unavailable)
    }
}

pub(crate) struct UserInfo {
    pub subject: String,
    pub display_name: Option<String>,
    pub email: String,
    pub scopes: Vec<String>,
}
impl Storage {
    pub(crate) async fn oidc_userinfo(
        &self,
        realm: &str,
        bearer: &[u8; 32],
    ) -> Result<Option<UserInfo>, Error> {
        self.compatible().await?;
        let row = sqlx::query("SELECT * FROM bloc.oidc_userinfo($1::text::uuid,$2)")
            .bind(realm)
            .bind(bearer.as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(row.map(|r| UserInfo {
            subject: r.get("subject"),
            display_name: r.get("display_name"),
            email: r.get("email"),
            scopes: r.get("scopes"),
        }))
    }
}

pub(crate) struct SigningStatus {
    pub kid: String,
    pub generation: i64,
    pub jwk: String,
    pub enabled: bool,
    pub state: String,
}
impl Storage {
    pub(crate) async fn oidc_signing_status(
        &self,
        realm: &str,
    ) -> Result<Option<SigningStatus>, Error> {
        self.compatible().await?;
        let row = sqlx::query("SELECT * FROM bloc.oidc_signing_status($1::text::uuid)")
            .bind(realm)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(row.map(|r| SigningStatus {
            kid: r.get("active_kid"),
            generation: r.get("generation"),
            jwk: r.get("public_key"),
            enabled: r.get("issuance_enabled"),
            state: r.get("key_status"),
        }))
    }
    pub(crate) async fn oidc_signing_reconcile(
        &self,
        realm: &str,
        kid: &str,
        jwk: &str,
        generation: i64,
        fingerprint: &[u8; 32],
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.oidc_signing_reconcile($1::text::uuid,$2,$3::text::jsonb,$4,$5)",
        )
        .bind(realm)
        .bind(kid)
        .bind(jwk)
        .bind(generation)
        .bind(fingerprint.as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
}

pub(crate) struct SigningChange<'a> {
    pub realm: &'a str,
    pub operation: &'a str,
    pub kid: &'a str,
    pub jwk: &'a str,
    pub generation: i64,
    pub confirmed: bool,
    pub fingerprint: &'a [u8; 32],
}
impl Storage {
    pub(crate) async fn oidc_signing_change(&self, c: SigningChange<'_>) -> Result<String, Error> {
        self.compatible().await?;
        sqlx::query_scalar(
            "SELECT bloc.oidc_signing_change($1::text::uuid,$2,$3,$4::text::jsonb,$5,$6,$7)",
        )
        .bind(c.realm)
        .bind(c.operation)
        .bind(c.kid)
        .bind(c.jwk)
        .bind(c.generation)
        .bind(c.confirmed)
        .bind(c.fingerprint.as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)
    }
}

impl Storage {
    pub(crate) async fn oidc_signing_compromise(
        &self,
        realm: &str,
        generation: i64,
    ) -> Result<bool, Error> {
        self.compatible().await?;
        sqlx::query_scalar("SELECT bloc.oidc_signing_compromise($1::text::uuid,$2)")
            .bind(realm)
            .bind(generation)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }
}

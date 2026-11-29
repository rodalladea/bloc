pub(crate) mod account;
pub(crate) mod recovery;
pub(crate) mod webauthn;

use super::{Error, error};
use crate::storage::Storage;
use sqlx::Row;
impl Storage {
    pub(crate) async fn realm_mfa_policy_impact(
        &self,
        r: &str,
        admin: &[u8; 32],
        mode: &str,
        methods: &str,
    ) -> Result<(i64, i64), Error> {
        self.realm_ready().await?;
        sqlx::query_as("SELECT * FROM bloc.realm_mfa_policy_impact($1::text::uuid,$2,$3,string_to_array($4,','))").bind(r).bind(admin.as_slice()).bind(mode).bind(methods).fetch_one(&self.pool).await.map_err(error)
    }
    pub(crate) async fn realm_mfa_noncompliant(
        &self,
        r: &str,
        s: &[u8; 32],
    ) -> Result<bool, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.realm_mfa_noncompliant($1::text::uuid,$2)")
            .bind(r)
            .bind(s.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(error)
    }
}
pub(crate) struct MfaFlow {
    pub user: String,
    pub purpose: String,
    pub csrf: Vec<u8>,
    pub installation: String,
}
impl Storage {
    pub(crate) async fn realm_mfa_flow(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
        token: Option<&[u8; 32]>,
    ) -> Result<(String, Option<MfaFlow>), Error> {
        self.realm_ready().await?;
        let row=sqlx::query("SELECT status,(authority).id::text AS id,(authority).user_id::text AS user_id,(authority).purpose,(authority).csrf_token,(authority).factor_epoch,now_seconds,installation_id FROM bloc.mfa_flow_snapshot($1::text::uuid,$2,$3,$4)").bind(r).bind(bearer.as_slice()).bind(browser.as_slice()).bind(token.map(|v|v.as_slice())).fetch_one(&self.pool).await.map_err(error)?;
        let status: String = row.get("status");
        let flow = if status == "ok" {
            Some(MfaFlow {
                user: row.get("user_id"),
                purpose: row.get("purpose"),
                csrf: row.get("csrf_token"),
                installation: row.get("installation_id"),
            })
        } else {
            None
        };
        Ok((status, flow))
    }
    pub(crate) async fn realm_mfa_cancel(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
        token: &[u8; 32],
    ) -> Result<String, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_flow_cancel($1::text::uuid,$2,$3,$4)")
            .bind(r)
            .bind(bearer.as_slice())
            .bind(browser.as_slice())
            .bind(token.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(error)
    }
}
pub(crate) struct MfaTotpMaterial {
    pub factor: String,
    pub user: String,
    pub envelope: Vec<u8>,
    pub floor: i64,
    pub now: i64,
    pub installation: String,
}
impl Storage {
    pub(crate) async fn realm_mfa_admit(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
        token: &[u8; 32],
        source: &[u8; 32],
    ) -> Result<i32, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_admit($1::text::uuid,$2,$3,$4,$5)")
            .bind(r)
            .bind(bearer.as_slice())
            .bind(browser.as_slice())
            .bind(token.as_slice())
            .bind(source.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(error)
    }
    pub(crate) async fn realm_mfa_totp(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
        token: &[u8; 32],
    ) -> Result<Option<MfaTotpMaterial>, Error> {
        self.realm_ready().await?;
        let row = sqlx::query("SELECT * FROM bloc.mfa_totp_material($1::text::uuid,$2,$3,$4)")
            .bind(r)
            .bind(bearer.as_slice())
            .bind(browser.as_slice())
            .bind(token.as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(error)?;
        Ok(row.map(|row| MfaTotpMaterial {
            factor: row.get("factor_id"),
            user: row.get("user_id"),
            envelope: row.get("envelope"),
            floor: row.get("replay_floor"),
            now: row.get("now_seconds"),
            installation: row.get("installation_id"),
        }))
    }
}
pub(crate) struct MfaVerification<'a> {
    pub realm: &'a str,
    pub bearer: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub token: &'a [u8; 32],
    pub factor: Option<&'a str>,
    pub step: Option<i64>,
    pub session: &'a [u8; 32],
    pub new_browser: &'a [u8; 32],
    pub new_token: &'a [u8; 32],
    pub device: String,
}
impl Storage {
    pub(crate) async fn realm_mfa_verify(&self, p: MfaVerification<'_>) -> Result<String, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_verify_commit($1::text::uuid,$2,$3,$4,$5::text::uuid,$6,$7,$8,$9,$10,$11)").bind(p.realm).bind(p.bearer.as_slice()).bind(p.browser.as_slice()).bind(p.token.as_slice()).bind(p.factor).bind(p.step).bind(p.step.is_some()).bind(p.session.as_slice()).bind(p.new_browser.as_slice()).bind(p.new_token.as_slice()).bind(p.device).fetch_one(&self.pool).await.map_err(error)
    }
}
pub(crate) struct MfaEnrollment<'a> {
    pub realm: &'a str,
    pub bearer: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub token: &'a [u8; 32],
    pub payload: &'a str,
    pub envelope: Vec<u8>,
    pub key: &'a str,
    pub generation: i64,
    pub new_bearer: &'a [u8; 32],
    pub new_token: &'a [u8; 32],
}
impl Storage {
    pub(crate) async fn realm_mfa_totp_start(&self, p: MfaEnrollment<'_>) -> Result<String, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_totp_start($1::text::uuid,$2,$3,$4,$5::text::uuid,$6,$7::text::uuid,$8,$9,$10)").bind(p.realm).bind(p.bearer.as_slice()).bind(p.browser.as_slice()).bind(p.token.as_slice()).bind(p.payload).bind(p.envelope).bind(p.key).bind(p.generation).bind(p.new_bearer.as_slice()).bind(p.new_token.as_slice()).fetch_one(&self.pool).await.map_err(error)
    }
    pub(crate) async fn realm_mfa_totp_account_email(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
    ) -> Result<Option<String>, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_totp_account_email($1::text::uuid,$2,$3)")
            .bind(r)
            .bind(bearer.as_slice())
            .bind(browser.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(error)
    }
    pub(crate) async fn realm_mfa_pending_totp(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
        token: Option<&[u8; 32]>,
    ) -> Result<Option<MfaTotpMaterial>, Error> {
        self.realm_ready().await?;
        let row = sqlx::query("SELECT * FROM bloc.mfa_totp_pending($1::text::uuid,$2,$3,$4)")
            .bind(r)
            .bind(bearer.as_slice())
            .bind(browser.as_slice())
            .bind(token.map(|t| t.as_slice()))
            .fetch_optional(&self.pool)
            .await
            .map_err(error)?;
        Ok(row.map(|row| MfaTotpMaterial {
            factor: row.get("factor_id"),
            user: row.get("user_id"),
            envelope: row.get("envelope"),
            floor: row.get("replay_floor"),
            now: row.get("now_seconds"),
            installation: row.get("installation_id"),
        }))
    }
}
pub(crate) struct MfaActivation<'a> {
    pub realm: &'a str,
    pub bearer: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub token: &'a [u8; 32],
    pub step: Option<i64>,
    pub active_envelope: Vec<u8>,
    pub key: &'a str,
    pub key_generation: i64,
    pub generation: &'a str,
    pub digests: Vec<Vec<u8>>,
    pub handoff: &'a str,
    pub handoff_envelope: Vec<u8>,
    pub new_bearer: &'a [u8; 32],
    pub new_csrf: &'a [u8; 32],
    pub session: &'a [u8; 32],
    pub session_browser: &'a [u8; 32],
    pub session_token: &'a [u8; 32],
    pub device: String,
}
pub(crate) struct HandoffMaterial {
    pub payload: String,
    pub envelope: Vec<u8>,
    pub user: String,
    pub installation: String,
}
impl Storage {
    pub(crate) async fn realm_mfa_activate_totp(
        &self,
        p: MfaActivation<'_>,
    ) -> Result<String, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_totp_confirm($1::text::uuid,$2,$3,$4,$5,$6,$7,$8::text::uuid,$9,$10::text::uuid,$11,$12::text::uuid,$13,$14,$15,$16,$17,$18,$19)").bind(p.realm).bind(p.bearer.as_slice()).bind(p.browser.as_slice()).bind(p.token.as_slice()).bind(p.step).bind(p.step.is_some()).bind(p.active_envelope).bind(p.key).bind(p.key_generation).bind(p.generation).bind(p.digests).bind(p.handoff).bind(p.handoff_envelope).bind(p.new_bearer.as_slice()).bind(p.new_csrf.as_slice()).bind(p.session.as_slice()).bind(p.session_browser.as_slice()).bind(p.session_token.as_slice()).bind(p.device).fetch_one(&self.pool).await.map_err(error)
    }
    pub(crate) async fn realm_mfa_handoff(
        &self,
        r: &str,
        bearer: &[u8; 32],
        browser: &[u8; 32],
    ) -> Result<(String, Option<HandoffMaterial>), Error> {
        self.realm_ready().await?;
        let row = sqlx::query("SELECT * FROM bloc.mfa_handoff_present($1::text::uuid,$2,$3)")
            .bind(r)
            .bind(bearer.as_slice())
            .bind(browser.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(error)?;
        let status: String = row.get("status");
        let material = if status == "ok" {
            Some(HandoffMaterial {
                payload: row.get("payload_id"),
                envelope: row.get("envelope"),
                user: row.get("user_id"),
                installation: row.get("installation_id"),
            })
        } else {
            None
        };
        Ok((status, material))
    }
    pub(crate) async fn realm_mfa_ack(
        &self,
        p: MfaVerification<'_>,
        saved: bool,
    ) -> Result<String, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_handoff_ack($1::text::uuid,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(p.realm)
            .bind(p.bearer.as_slice())
            .bind(p.browser.as_slice())
            .bind(p.token.as_slice())
            .bind(saved)
            .bind(p.session.as_slice())
            .bind(p.new_browser.as_slice())
            .bind(p.new_token.as_slice())
            .bind(p.device)
            .fetch_one(&self.pool)
            .await
            .map_err(error)
    }
}
pub(crate) struct HandoffReplacement<'a> {
    pub realm: &'a str,
    pub bearer: &'a [u8; 32],
    pub browser: &'a [u8; 32],
    pub token: &'a [u8; 32],
    pub generation: &'a str,
    pub digests: Vec<Vec<u8>>,
    pub handoff: &'a str,
    pub envelope: Vec<u8>,
    pub key: &'a str,
    pub key_generation: i64,
    pub new_bearer: &'a [u8; 32],
    pub new_csrf: &'a [u8; 32],
    pub session: &'a [u8; 32],
    pub session_browser: &'a [u8; 32],
    pub session_token: &'a [u8; 32],
    pub device: String,
}
impl Storage {
    pub(crate) async fn realm_mfa_replace_handoff(
        &self,
        p: HandoffReplacement<'_>,
    ) -> Result<String, Error> {
        self.realm_ready().await?;
        sqlx::query_scalar("SELECT bloc.mfa_replace_handoff($1::text::uuid,$2,$3,$4,$5::text::uuid,$6,$7::text::uuid,$8,$9::text::uuid,$10,$11,$12,$13,$14,$15,$16)").bind(p.realm).bind(p.bearer.as_slice()).bind(p.browser.as_slice()).bind(p.token.as_slice()).bind(p.generation).bind(p.digests).bind(p.handoff).bind(p.envelope).bind(p.key).bind(p.key_generation).bind(p.new_bearer.as_slice()).bind(p.new_csrf.as_slice()).bind(p.session.as_slice()).bind(p.session_browser.as_slice()).bind(p.session_token.as_slice()).bind(p.device).fetch_one(&self.pool).await.map_err(error)
    }
}

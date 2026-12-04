use super::{Binding, endpoint};
use crate::{credentials, request_security as sec};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::{RequestBuilder, header};
use serde::{Deserialize, de::DeserializeOwned};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

#[derive(Deserialize)]
pub(crate) struct Metadata {
    issuer: String,
    pub authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    response_types_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    grant_types_supported: Option<Vec<String>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}
#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    access_token: String,
    token_type: String,
}
#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}
#[derive(Deserialize, Clone)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: u64,
    iat: u64,
    auth_time: Option<u64>,
    nonce: String,
    email: Option<String>,
    email_verified: Option<bool>,
    at_hash: Option<String>,
}
#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
pub(crate) struct VerifiedIdentity {
    pub subject: String,
    pub email: Option<String>,
    pub auth_time: Option<i64>,
}

pub(crate) enum ExchangeError {
    Refused,
    Unavailable,
}

impl From<()> for ExchangeError {
    fn from(_: ()) -> Self {
        Self::Refused
    }
}

async fn json<T: DeserializeOwned>(
    request: RequestBuilder,
    limit: usize,
) -> Result<T, ExchangeError> {
    let mut response = request
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| ExchangeError::Unavailable)?;
    if response.status().is_client_error() {
        return Err(ExchangeError::Refused);
    }
    if !response.status().is_success()
        || response.content_length().is_some_and(|v| v > limit as u64)
    {
        return Err(ExchangeError::Unavailable);
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ExchangeError::Unavailable)?
    {
        if chunk.len() > limit - body.len() {
            return Err(ExchangeError::Unavailable);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| ExchangeError::Refused)
}
fn listed(values: &[String], value: &str) -> bool {
    values.iter().any(|v| v == value)
}
impl Binding {
    fn client(&self, url: &str) -> Result<&reqwest::Client, ()> {
        self.clients
            .get(&endpoint(url).ok_or(())?.origin().ascii_serialization())
            .ok_or(())
    }
    pub(crate) async fn metadata(&self) -> Result<Metadata, ()> {
        let discovery = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let m: Metadata = json(self.client(&discovery)?.get(discovery), 131_072)
            .await
            .map_err(|_| ())?;
        if m.issuer != self.issuer
            || m.authorization_endpoint != self.authorization_endpoint
            || m.token_endpoint != self.token_endpoint
            || m.jwks_uri != self.jwks_uri
            || !listed(&m.response_types_supported, "code")
            || !listed(&m.code_challenge_methods_supported, "S256")
            || !listed(&m.id_token_signing_alg_values_supported, "RS256")
            || m.token_endpoint_auth_methods_supported
                .as_ref()
                .is_some_and(|v| !listed(v, "client_secret_basic"))
            || m.grant_types_supported
                .as_ref()
                .is_some_and(|v| !listed(v, "authorization_code"))
        {
            return Err(());
        }
        Ok(m)
    }
    pub(crate) fn authorization(
        &self,
        m: &Metadata,
        callback: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
        fresh: bool,
    ) -> Result<Url, ()> {
        let mut url = endpoint(&m.authorization_endpoint).ok_or(())?;
        {
            let mut q = url.query_pairs_mut();
            q.extend_pairs([
                ("client_id", self.client_id.as_str()),
                ("redirect_uri", callback),
                ("scope", "openid email"),
                ("response_type", "code"),
                ("state", state),
                ("nonce", nonce),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
            ]);
            if fresh {
                q.append_pair("prompt", "login").append_pair("max_age", "0");
            }
        }
        Ok(url)
    }
    pub(crate) async fn exchange(
        &self,
        callback: &str,
        code: &str,
        verifier: &str,
        nonce: &[u8],
    ) -> Result<VerifiedIdentity, ExchangeError> {
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let request = self
            .client(&self.token_endpoint)?
            .post(&self.token_endpoint)
            .basic_auth(
                encode(&self.client_id),
                Some(Zeroizing::new(encode(&self.secret)).as_str()),
            )
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", callback),
                ("code_verifier", verifier),
            ]);
        let tokens: TokenResponse = json(request, 32_768).await?;
        if !tokens.token_type.eq_ignore_ascii_case("Bearer") || tokens.access_token.is_empty() {
            return Err(ExchangeError::Refused);
        }
        let h = decode_header(&tokens.id_token).map_err(|_| ())?;
        if h.alg != Algorithm::RS256 || h.crit.as_ref().is_some_and(|headers| !headers.is_empty()) {
            return Err(ExchangeError::Refused);
        }
        let kid = h.kid.as_deref().filter(|s| !s.is_empty()).ok_or(())?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.client_id]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = 0;
        for _ in 0..2 {
            let keys: Keys =
                json(self.client(&self.jwks_uri)?.get(&self.jwks_uri), 131_072).await?;
            let mut matching = keys.keys.iter().filter(|k| k.kid.as_deref() == Some(kid));
            let Some(k) = matching.next() else { continue };
            if matching.next().is_some()
                || k.kty != "RSA"
                || k.alg.as_deref().is_some_and(|v| v != "RS256")
                || k.usage.as_deref().is_some_and(|v| v != "sig")
                || k.key_ops.as_ref().is_some_and(|ops| !listed(ops, "verify"))
            {
                return Err(ExchangeError::Refused);
            }
            let key = DecodingKey::from_rsa_components(
                k.n.as_deref().ok_or(())?,
                k.e.as_deref().ok_or(())?,
            )
            .map_err(|_| ())?;
            let c = decode::<Claims>(&tokens.id_token, &key, &validation)
                .map_err(|_| ())?
                .claims;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ())?
                .as_secs();
            let trusted_aud = match &c.aud {
                Audience::One(a) => a == &self.client_id,
                // This profile registers one trusted audience for each client.
                Audience::Many(a) => a.as_slice() == [self.client_id.as_str()],
            };
            if !trusted_aud
                || c.iss != self.issuer
                || c.azp.is_some_and(|a| a != self.client_id)
                || c.iat > now.saturating_add(60)
                || c.iat >= c.exp
                || c.exp <= now
                || c.auth_time.is_some_and(|a| a > c.iat.saturating_add(60))
                || c.sub.is_empty()
                || c.sub.len() > 255
                || !c.sub.is_ascii()
                || c.sub.chars().any(char::is_control)
                || !bool::from(sec::digest(&c.nonce).ct_eq(nonce))
            {
                return Err(ExchangeError::Refused);
            }
            if let Some(expected) = c.at_hash
                && expected != sec::encode(&sec::digest(&tokens.access_token)[..16])
            {
                return Err(ExchangeError::Refused);
            }
            let email = c
                .email
                .filter(|_| c.email_verified == Some(true))
                .and_then(|s| credentials::normalize_email(&s).ok());
            return Ok(VerifiedIdentity {
                subject: c.sub,
                email,
                auth_time: c.auth_time.and_then(|n| i64::try_from(n).ok()),
            });
        }
        Err(ExchangeError::Refused)
    }
}

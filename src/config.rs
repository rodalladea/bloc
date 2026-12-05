//! Validated ingress and secret-file configuration.
use crate::storage::{Error, Storage};
use ipnet::IpNet;
use std::{env, fs, io::Read, net::IpAddr, path::PathBuf};

#[derive(Clone)]
pub struct Config {
    pub origin: String,
    pub host: String,
    pub proxies: Vec<IpNet>,
    pub abuse_key: [u8; 32],
    pub(crate) mfa_keyring: Option<crate::mfa::Keyring>,
    pub(crate) oidc_keyring: Option<crate::oidc_keys::Keyring>,
    pub(crate) broker_bindings: crate::broker::Bindings,
    pub(crate) oidc_limits: [i32; 3],
}
fn file(name: &str, limit: usize) -> Result<Vec<u8>, Error> {
    let path = env::var_os(name).ok_or(Error::Configuration)?;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| Error::Configuration)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.len() > limit {
        return Err(Error::Configuration);
    }
    Ok(bytes)
}
impl Config {
    pub(crate) fn realm_issuer(&self, realm: &str) -> String {
        format!("{}/realms/{realm}", self.origin)
    }

    pub fn new(origin: &str, proxies: &str, abuse_key: [u8; 32]) -> Result<Self, Error> {
        let parsed =
            crate::request_security::authority_url(origin, false).ok_or(Error::Configuration)?;
        let canonical = parsed.origin().ascii_serialization();
        let host = canonical
            .strip_prefix("https://")
            .ok_or(Error::Configuration)?
            .to_owned();
        let proxies: Vec<IpNet> = proxies
            .split(',')
            .map(|s| s.trim().parse().map_err(|_| Error::Configuration))
            .collect::<Result<_, _>>()?;
        if proxies.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            origin: canonical,
            host,
            proxies,
            abuse_key,
            mfa_keyring: None,
            oidc_keyring: None,
            broker_bindings: Default::default(),
            oidc_limits: [20, 10, 30],
        })
    }
    /// Configure per-source per-minute budgets for authorize, token and UserInfo.
    pub fn with_oidc_limits(mut self, limits: [i32; 3]) -> Result<Self, Error> {
        if limits.iter().any(|limit| !(1..=30).contains(limit)) {
            return Err(Error::Configuration);
        }
        self.oidc_limits = limits;
        Ok(self)
    }
    /// Load operator-mounted per-realm issuer keys.
    pub fn with_oidc_keyring(mut self, path: &std::path::Path) -> Result<Self, Error> {
        self.oidc_keyring =
            Some(crate::oidc_keys::Keyring::load(path).map_err(|_| Error::Configuration)?);
        Ok(self)
    }
    pub fn with_mfa_keyring(mut self, path: &std::path::Path) -> Result<Self, Error> {
        self.mfa_keyring = Some(crate::mfa::Keyring::load(path).map_err(|_| Error::Configuration)?);
        Ok(self)
    }
    /// Load outbound realm provider trust and registration-scoped client credentials.
    pub fn with_broker_bindings(mut self, path: &std::path::Path) -> Result<Self, Error> {
        self.broker_bindings =
            crate::broker::Bindings::load(path).map_err(|_| Error::Configuration)?;
        Ok(self)
    }
    pub fn environment() -> Result<(Self, Storage), Error> {
        let origin = env::var("BLOC_CANONICAL_ORIGIN").map_err(|_| Error::Configuration)?;
        let proxies = env::var("BLOC_TRUSTED_PROXY_CIDRS").map_err(|_| Error::Configuration)?;
        let abuse_key: [u8; 32] = file("BLOC_ABUSE_KEY_FILE", 32)?
            .try_into()
            .map_err(|_| Error::Configuration)?;
        let url = String::from_utf8(file("BLOC_DATABASE_URL_FILE", 16384)?)
            .map_err(|_| Error::Configuration)?;
        let ca = PathBuf::from(env::var_os("BLOC_DATABASE_CA_FILE").ok_or(Error::Configuration)?);
        let mut config = Self::new(&origin, &proxies, abuse_key)?.with_mfa_keyring(
            &PathBuf::from(env::var_os("BLOC_MFA_KEYRING_FILE").ok_or(Error::Configuration)?),
        )?;
        if let Some(path) = env::var_os("BLOC_OIDC_KEYRING_FILE") {
            config = config.with_oidc_keyring(&PathBuf::from(path))?;
        }
        if let Some(path) = env::var_os("BLOC_BROKER_BINDINGS_FILE") {
            config = config.with_broker_bindings(&PathBuf::from(path))?;
        }
        Ok((config, Storage::lazy(url.trim(), &ca)?))
    }
    pub fn trusts(&self, peer: IpAddr) -> bool {
        self.proxies.iter().any(|range| range.contains(&peer))
    }
}

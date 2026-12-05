//! Operator-scoped outbound identity-provider trust and protocol validation.
mod protocol;
use crate::{request_security as sec, storage::broker::Provider};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
pub(crate) use protocol::{ExchangeError, VerifiedIdentity};
use reqwest::{Certificate, Client};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    verifier_key: String,
    bindings: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    realm: uuid::Uuid,
    provider: uuid::Uuid,
    revision: i64,
    issuer: String,
    client_id: String,
    secret: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    addresses: BTreeMap<String, Vec<IpAddr>>,
    ca_pem: Option<String>,
}

pub(crate) struct Binding {
    pub issuer: String,
    pub client_id: String,
    secret: Zeroizing<String>,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    clients: BTreeMap<String, Client>,
}
#[derive(Clone, Default)]
pub(crate) struct Bindings(Option<Arc<Material>>);
struct Material {
    key: Zeroizing<[u8; 32]>,
    entries: BTreeMap<(String, String, i64), Binding>,
}

pub(crate) fn endpoint(s: &str) -> Option<Url> {
    if s.is_empty()
        || s.len() > 2048
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
        || s.contains('\\')
    {
        return None;
    }
    let url = Url::parse(s).ok()?;
    (url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.query().is_none())
    .then_some(url)
}
impl Bindings {
    pub(crate) fn load(path: &Path) -> Result<Self, ()> {
        let mut data = Zeroizing::new(Vec::new());
        std::fs::File::open(path)
            .map_err(|_| ())?
            .take(1_048_577)
            .read_to_end(&mut data)
            .map_err(|_| ())?;
        if data.len() > 1_048_576 {
            return Err(());
        }
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let mut raw: File = serde_json::from_slice(&data).map_err(|_| ())?;
        let key = sec::decode(&raw.verifier_key);
        raw.verifier_key.zeroize();
        let key = Zeroizing::new(key.ok_or(())?);
        let mut entries = BTreeMap::new();
        for e in raw.bindings {
            if e.revision < 1
                || e.client_id.is_empty()
                || e.secret.is_empty()
                || e.secret.len() > 4096
            {
                return Err(());
            }
            let mut clients = BTreeMap::new();
            for (origin, ips) in e.addresses {
                let u = endpoint(&origin).ok_or(())?;
                if u.origin().ascii_serialization() != origin || ips.is_empty() || ips.len() > 16 {
                    return Err(());
                }
                let domain = u.domain().ok_or(())?;
                let port = u.port_or_known_default().ok_or(())?;
                let addresses: Vec<_> = ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect();
                let mut client = Client::builder()
                    .https_only(true)
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .resolve_to_addrs(domain, &addresses)
                    .connect_timeout(Duration::from_secs(3))
                    .timeout(Duration::from_secs(5))
                    .http1_only();
                if let Some(pem) = &e.ca_pem {
                    client = client
                        .tls_certs_only([Certificate::from_pem(pem.as_bytes()).map_err(|_| ())?]);
                }
                clients.insert(origin, client.build().map_err(|_| ())?);
            }
            for s in [
                &e.issuer,
                &e.authorization_endpoint,
                &e.token_endpoint,
                &e.jwks_uri,
            ] {
                if !clients.contains_key(&endpoint(s).ok_or(())?.origin().ascii_serialization()) {
                    return Err(());
                }
            }
            let index = (e.realm.to_string(), e.provider.to_string(), e.revision);
            let binding = Binding {
                issuer: e.issuer,
                client_id: e.client_id,
                secret: Zeroizing::new(e.secret),
                authorization_endpoint: e.authorization_endpoint,
                token_endpoint: e.token_endpoint,
                jwks_uri: e.jwks_uri,
                clients,
            };
            if entries.insert(index, binding).is_some() {
                return Err(());
            }
        }
        Ok(Self(Some(Arc::new(Material { key, entries }))))
    }
    pub(crate) fn get(&self, r: &str, p: &Provider) -> Option<&Binding> {
        let b =
            self.0
                .as_ref()?
                .entries
                .get(&(r.to_ascii_lowercase(), p.id.clone(), p.revision?))?;
        (b.issuer == p.issuer && b.client_id == p.client_id).then_some(b)
    }
    pub(crate) fn authorization_origin(&self, r: &str, provider: &Provider) -> Option<String> {
        endpoint(&self.get(r, provider)?.authorization_endpoint)
            .map(|u| u.origin().ascii_serialization())
    }
    pub(crate) fn revisions(&self, r: &str, p: &str) -> Vec<i64> {
        self.0
            .iter()
            .flat_map(|m| m.entries.keys())
            .filter(|(realm, provider, _)| {
                realm.eq_ignore_ascii_case(r) && provider.eq_ignore_ascii_case(p)
            })
            .map(|k| k.2)
            .collect()
    }
    pub(crate) fn seal(&self, aad: &[u8], verifier: &str) -> Result<Vec<u8>, ()> {
        let cipher = XChaCha20Poly1305::new_from_slice(self.0.as_ref().ok_or(())?.key.as_slice())
            .map_err(|_| ())?;
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(|_| ())?;
        let mut bytes = nonce.to_vec();
        bytes.extend(
            cipher
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        aad,
                        msg: verifier.as_bytes(),
                    },
                )
                .map_err(|_| ())?,
        );
        Ok(bytes)
    }
    pub(crate) fn open(&self, aad: &[u8], envelope: &[u8]) -> Result<Zeroizing<String>, ()> {
        let cipher = XChaCha20Poly1305::new_from_slice(self.0.as_ref().ok_or(())?.key.as_slice())
            .map_err(|_| ())?;
        let (n, msg) = envelope.split_at_checked(24).ok_or(())?;
        let clear = cipher
            .decrypt(&XNonce::try_from(n).map_err(|_| ())?, Payload { aad, msg })
            .map_err(|_| ())?;
        Ok(Zeroizing::new(String::from_utf8(clear).map_err(|_| ())?))
    }
}

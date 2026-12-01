//! Operator-mounted issuer signing material. Private keys never enter PostgreSQL.
use jsonwebtoken::EncodingKey;
use serde::Deserialize;
use std::{collections::HashMap, fs, io::Read, path::Path};
use zeroize::Zeroize;

#[derive(Clone)]
pub(crate) struct Keyring(HashMap<(String, String), MountedKey>);
#[derive(Clone)]
struct MountedKey {
    key: EncodingKey,
    fingerprint: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format_version: u32,
    keys: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    realm_id: String,
    kid: String,
    private_key_pem: String,
}
impl Keyring {
    pub(crate) fn load(path: &Path) -> Result<Self, ()> {
        let mut bytes = Vec::new();
        fs::File::open(path)
            .map_err(|_| ())?
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() > 1_048_576 {
            bytes.zeroize();
            return Err(());
        }
        let parsed = serde_json::from_slice::<File>(&bytes).map_err(|_| ());
        bytes.zeroize();
        let file = parsed?;
        if file.format_version != 1 || file.keys.len() > 1000 {
            return Err(());
        }
        let mut keys = HashMap::new();
        for mut entry in file.keys {
            let parsed =
                EncodingKey::from_rsa_pem(entry.private_key_pem.as_bytes()).map_err(|_| ());
            let fingerprint = crate::request_security::digest(&entry.private_key_pem);
            entry.private_key_pem.zeroize();
            let id = uuid::Uuid::parse_str(&entry.realm_id)
                .map_err(|_| ())?
                .to_string();
            if entry.kid.is_empty()
                || entry.kid.len() > 128
                || keys
                    .insert(
                        (id, entry.kid),
                        MountedKey {
                            key: parsed?,
                            fingerprint,
                        },
                    )
                    .is_some()
            {
                return Err(());
            }
        }
        Ok(Self(keys))
    }
    pub(crate) fn get(&self, realm: &str, kid: &str) -> Option<&EncodingKey> {
        self.0
            .get(&(realm.to_owned(), kid.to_owned()))
            .map(|key| &key.key)
    }
    pub(crate) fn fingerprint(&self, realm: &str, kid: &str) -> Option<&[u8; 32]> {
        self.0
            .get(&(realm.to_owned(), kid.to_owned()))
            .map(|key| &key.fingerprint)
    }
}

impl Keyring {
    pub(crate) fn matches_registry(&self, realm: &str, kid: &str, public_jwk: &str) -> bool {
        use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, encode};
        let Some(key) = self.get(realm, kid) else {
            return false;
        };
        let Ok(jwk) = serde_json::from_str::<serde_json::Value>(public_jwk) else {
            return false;
        };
        let (Some(n), Some(e)) = (jwk["n"].as_str(), jwk["e"].as_str()) else {
            return false;
        };
        let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
            return false;
        };
        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return false;
        }
        let challenge = crate::request_security::encode(&nonce);
        let claims = serde_json::json!({"exp":now.as_secs()+60,"nonce":challenge});
        let Ok(signed) = encode(&Header::new(Algorithm::RS256), &claims, key) else {
            return false;
        };
        let Ok(key) = DecodingKey::from_rsa_components(n, e) else {
            return false;
        };
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_aud = false;
        decode::<serde_json::Value>(&signed, &key, &validation)
            .is_ok_and(|v| v.claims["nonce"] == challenge)
    }
}

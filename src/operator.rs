//! Attached operator commands. Secret output is emitted only after database commit.

use crate::storage::{Error, Storage};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::PathBuf,
};

const HELP: &str = "Usage: bloc [--help | database migrate | admin setup-code | admin recovery-code | admin invalidate-access | database maintain | mfa keys <initialize|status|stage|activate|reencrypt|retire> | oidc keys <initialize|stage|activate|status|reconcile|compromise>]\n";

pub(crate) fn configuration() -> Result<(String, PathBuf), Error> {
    let url_file = env::var_os("BLOC_DATABASE_URL_FILE").ok_or(Error::Configuration)?;
    let ca = PathBuf::from(env::var_os("BLOC_DATABASE_CA_FILE").ok_or(Error::Configuration)?);
    let mut bytes = Vec::new();
    fs::File::open(url_file)
        .map_err(|_| Error::Configuration)?
        .take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.len() > 16 * 1024 {
        return Err(Error::Configuration);
    }
    let url = String::from_utf8(bytes).map_err(|_| Error::Configuration)?;
    Ok((url.trim().to_owned(), ca))
}

/// None selects the existing scaffold. Commands return stable, redacted exit codes.
pub async fn dispatch(args: Vec<String>) -> Option<i32> {
    if args.is_empty() {
        return None;
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    if words == ["--help"] || words == ["-h"] {
        return Some(if io::stdout().write_all(HELP.as_bytes()).is_ok() {
            0
        } else {
            1
        });
    }
    if let [
        "oidc",
        "keys",
        "reconcile",
        "--realm-id",
        realm,
        "--expected-generation",
        generation,
    ] = words.as_slice()
    {
        let result = oidc_reconcile(realm, generation).await;
        return Some(match result {
            Ok(true) => 0,
            Ok(false) => {
                eprintln!("bloc: signing key reconciliation refused");
                3
            }
            Err(_) => {
                eprintln!("bloc: signing key reconciliation unavailable");
                1
            }
        });
    }
    if let [
        "oidc",
        "keys",
        operation @ ("initialize" | "stage" | "activate"),
        "--realm-id",
        realm,
        "--kid",
        kid,
        "--jwk-file",
        jwk,
        "--expected-generation",
        generation,
        rest @ ..,
    ] = words.as_slice()
    {
        let confirmed = rest == ["--confirm-replicas-restarted"];
        if (!rest.is_empty() && !confirmed) || (*operation != "stage" && !confirmed) {
            eprintln!("bloc: usage error; use --help");
            return Some(2);
        }
        let result = oidc_change(realm, operation, kid, jwk, generation, confirmed).await;
        return Some(match result {
            Ok(true) => 0,
            Ok(false) => {
                eprintln!("bloc: signing key change refused");
                3
            }
            Err(_) => {
                eprintln!("bloc: signing key change unavailable");
                1
            }
        });
    }
    if let [
        "oidc",
        "keys",
        "compromise",
        "--realm-id",
        realm,
        "--expected-generation",
        generation,
    ] = words.as_slice()
    {
        let result = oidc_compromise(realm, generation).await;
        return Some(match result {
            Ok(true) => 0,
            Ok(false) => {
                eprintln!("bloc: signing compromise refused");
                3
            }
            Err(_) => {
                eprintln!("bloc: signing compromise unavailable");
                1
            }
        });
    }
    if let ["oidc", "keys", "status", "--realm-id", realm] = words.as_slice() {
        return Some(match oidc_status(realm).await {
            Ok(true) => 0,
            Ok(false) => {
                eprintln!("bloc: no signing authority");
                3
            }
            Err(_) => {
                eprintln!("bloc: signing status unavailable");
                1
            }
        });
    }
    if words.first() == Some(&"mfa") {
        return Some(crate::mfa::operator::dispatch(&words).await);
    }
    let operation = match words.as_slice() {
        ["database", "migrate"] => "migrate",
        ["database", "maintain"] => "maintain",
        ["admin", "setup-code"] => "setup",
        ["admin", "recovery-code"] => "recovery",
        ["admin", "invalidate-access"] => "invalidate",
        _ => {
            eprintln!("bloc: usage error; use --help");
            return Some(2);
        }
    };
    let result = run(operation).await;
    Some(match result {
        Ok(code) => code,
        Err(Error::Configuration) => {
            eprintln!("bloc: invalid database configuration");
            2
        }
        Err(_) => {
            eprintln!("bloc: database operation unavailable");
            1
        }
    })
}

async fn run(operation: &str) -> Result<i32, Error> {
    let (url, ca) = configuration()?;
    let storage = Storage::connect(&url, &ca).await?;
    if operation == "migrate" {
        storage.migrate().await?;
        return Ok(0);
    }
    if operation == "maintain" {
        storage.maintain_access().await?;
        return Ok(0);
    }
    if operation == "invalidate" {
        storage.invalidate_access().await?;
        return Ok(0);
    }
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    let code = URL_SAFE_NO_PAD.encode(bytes);
    let digest: [u8; 32] = Sha256::digest(code.as_bytes()).into();
    let expiry = if operation == "recovery" {
        storage.issue_recovery_code(&digest).await?
    } else {
        storage.issue_setup_code(&digest).await?
    };
    let Some(expiry) = expiry else {
        eprintln!(
            "bloc: {}",
            if operation == "setup" {
                "setup is closed"
            } else {
                "recovery requires an administrator"
            }
        );
        return Ok(3);
    };
    let output = format!("code={code}\nexpires_at={expiry}\n");
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(output.as_bytes())
        .map_err(|_| Error::Unavailable)?;
    stdout.flush().map_err(|_| Error::Unavailable)?;
    Ok(0)
}

async fn oidc_reconcile(realm: &str, generation: &str) -> Result<bool, Error> {
    let expected: i64 = generation.parse().map_err(|_| Error::Configuration)?;
    if uuid::Uuid::parse_str(realm).is_err() || expected < 1 {
        return Err(Error::Configuration);
    }
    let path = std::env::var_os("BLOC_OIDC_KEYRING_FILE").ok_or(Error::Configuration)?;
    let keys = crate::oidc_keys::Keyring::load(std::path::Path::new(&path))
        .map_err(|_| Error::Configuration)?;
    let (url, ca) = configuration()?;
    let storage = Storage::connect(&url, &ca).await?;
    let Some(status) = storage.oidc_signing_status(realm).await? else {
        return Ok(false);
    };
    if status.enabled
        || status.state != "active"
        || status.generation != expected
        || !keys.matches_registry(realm, &status.kid, &status.jwk)
    {
        return Ok(false);
    }
    let Some(fingerprint) = keys.fingerprint(realm, &status.kid) else {
        return Ok(false);
    };
    storage
        .oidc_signing_reconcile(realm, &status.kid, &status.jwk, expected, fingerprint)
        .await
}

async fn oidc_change(
    realm: &str,
    operation: &str,
    kid: &str,
    jwk_file: &str,
    generation: &str,
    confirmed: bool,
) -> Result<bool, Error> {
    let expected: i64 = generation.parse().map_err(|_| Error::Configuration)?;
    if uuid::Uuid::parse_str(realm).is_err() || expected < 0 || kid.is_empty() || kid.len() > 128 {
        return Err(Error::Configuration);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(jwk_file)
        .map_err(|_| Error::Configuration)?
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.len() > 8192 {
        return Err(Error::Configuration);
    }
    let public: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
    if public["kid"].as_str() != Some(kid) {
        return Err(Error::Configuration);
    }
    let jwk = public.to_string();
    let path = std::env::var_os("BLOC_OIDC_KEYRING_FILE").ok_or(Error::Configuration)?;
    let keys = crate::oidc_keys::Keyring::load(std::path::Path::new(&path))
        .map_err(|_| Error::Configuration)?;
    if !keys.matches_registry(realm, kid, &jwk) {
        return Ok(false);
    }
    let Some(fingerprint) = keys.fingerprint(realm, kid) else {
        return Ok(false);
    };
    let (url, ca) = configuration()?;
    let storage = Storage::connect(&url, &ca).await?;
    Ok(storage
        .oidc_signing_change(crate::storage::oidc_applications::SigningChange {
            realm,
            operation,
            kid,
            jwk: &jwk,
            generation: expected,
            confirmed,
            fingerprint,
        })
        .await?
        == "ok")
}

async fn oidc_compromise(realm: &str, generation: &str) -> Result<bool, Error> {
    let expected: i64 = generation.parse().map_err(|_| Error::Configuration)?;
    if uuid::Uuid::parse_str(realm).is_err() || expected < 1 {
        return Err(Error::Configuration);
    }
    let (url, ca) = configuration()?;
    let storage = Storage::connect(&url, &ca).await?;
    storage.oidc_signing_compromise(realm, expected).await
}

async fn oidc_status(realm: &str) -> Result<bool, Error> {
    if uuid::Uuid::parse_str(realm).is_err() {
        return Err(Error::Configuration);
    }
    let (url, ca) = configuration()?;
    let storage = Storage::connect(&url, &ca).await?;
    let Some(status) = storage.oidc_signing_status(realm).await? else {
        return Ok(false);
    };
    let output = format!(
        "active_kid={}\ngeneration={}\nissuance_enabled={}\nstate={}\n",
        status.kid, status.generation, status.enabled, status.state
    );
    std::io::stdout()
        .write_all(output.as_bytes())
        .map_err(|_| Error::Unavailable)?;
    Ok(true)
}

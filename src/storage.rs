//! Shared setup authority. Callers must validate credentials and hash passwords first.

mod administrator;
pub(crate) mod broker;
pub(crate) mod broker_account;
pub(crate) mod broker_ownership;
mod broker_recovery;
pub(crate) mod directory;
mod mfa_keys;
pub(crate) mod oidc_applications;
pub(crate) mod realm;
mod schema;

pub use administrator::{Claim, Credentials};

use sqlx::{ConnectOptions, PgPool};
use sqlx_postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{path::Path, str::FromStr, time::Duration};

/// Bounded public error categories; database errors and options must never be logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Unavailable,
    Incompatible,
}

/// Concrete shared PostgreSQL dependency; it never migrates during construction.
#[derive(Clone)]
pub struct Storage {
    pub(crate) pool: PgPool,
}

fn connection_options(url: &str, ca: &Path) -> Result<PgConnectOptions, Error> {
    let options = PgConnectOptions::from_str(url).map_err(|_| Error::Configuration)?;
    if options.get_host().starts_with('/')
        || options.get_socket().is_some()
        || options.get_host().is_empty()
        || options.get_options().is_some()
        || !ca.is_file()
    {
        return Err(Error::Configuration);
    }
    Ok(options
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert(ca)
        .options([
            ("statement_timeout", "3000"),
            ("lock_timeout", "1000"),
            ("search_path", "public"),
        ])
        .disable_statement_logging())
}

fn supported_primary(version: i32, recovery: bool, read_only: bool) -> bool {
    matches!(version / 10000, 17 | 18) && !recovery && !read_only
}

impl Storage {
    /// Configure a bounded pool without requiring the primary to be available at startup.
    pub fn lazy(url: &str, ca: &Path) -> Result<Self, Error> {
        let options = connection_options(url, ca)?;
        Ok(Self {
            pool: PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(2))
                .connect_lazy_with(options),
        })
    }
    /// Connect only with verified TLS to a supported writable primary.
    pub async fn connect(url: &str, ca: &Path) -> Result<Self, Error> {
        let options = connection_options(url, ca)?;
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .map_err(|_| Error::Unavailable)?;
        let store = Self { pool };
        store.primary().await?;
        Ok(store)
    }

    async fn primary(&self) -> Result<(), Error> {
        let (version, recovery, read_only): (i32, bool, bool) = sqlx::query_as(
            "SELECT current_setting('server_version_num')::integer, pg_is_in_recovery(), current_setting('transaction_read_only')::boolean",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)?;
        if supported_primary(version, recovery, read_only) {
            Ok(())
        } else {
            Err(Error::Incompatible)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supported_writable_primaries_are_authority() {
        for version in [160000, 170000, 180000, 190000] {
            for recovery in [false, true] {
                for read_only in [false, true] {
                    assert_eq!(
                        supported_primary(version, recovery, read_only),
                        matches!(version, 170000 | 180000) && !recovery && !read_only
                    );
                }
            }
        }
    }

    #[test]
    fn options_require_ca_and_override_insecure_tls() {
        let file = std::env::temp_dir().join(format!("bloc-options-{}.crt", std::process::id()));
        std::fs::write(&file, b"synthetic CA placeholder for option parsing only").unwrap();
        let options =
            connection_options("postgres://localhost/bloc?sslmode=disable", &file).unwrap();
        assert!(matches!(options.get_ssl_mode(), PgSslMode::VerifyFull));
        assert_eq!(
            options.get_options().unwrap(),
            "-c statement_timeout=3000 -c lock_timeout=1000 -c search_path=public"
        );
        std::fs::remove_file(&file).unwrap();
        assert!(matches!(
            connection_options("postgres://localhost/bloc", &file),
            Err(Error::Configuration)
        ));
    }
}

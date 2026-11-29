use super::{Error, Storage};
use sqlx::Row;
use sqlx_core::migrate::{Migration, MigrationType, Migrator};

impl Storage {
    fn migrations() -> Migrator {
        // SQLx computes and checks the canonical migration checksum for this embedded source.
        let migration = Migration::new(
            1,
            "setup".into(),
            MigrationType::Simple,
            sqlx::SqlStr::from_static(include_str!("../../migrations/0001_setup.sql")),
            false,
        );
        Migrator {
            migrations: vec![
                migration,
                Migration::new(
                    2,
                    "access".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!("../../migrations/0002_access.sql")),
                    false,
                ),
                Migration::new(
                    3,
                    "directory".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!("../../migrations/0003_directory.sql")),
                    false,
                ),
                Migration::new(
                    4,
                    "realms".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!("../../migrations/0004_realms.sql")),
                    false,
                ),
                Migration::new(
                    5,
                    "realm_authentication".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!(
                        "../../migrations/0005_realm_authentication.sql"
                    )),
                    false,
                ),
                Migration::new(
                    6,
                    "realm_mfa".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!("../../migrations/0006_realm_mfa.sql")),
                    false,
                ),
                Migration::new(
                    7,
                    "webauthn".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!("../../migrations/0007_webauthn.sql")),
                    false,
                ),
                Migration::new(
                    8,
                    "mfa_account".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!(
                        "../../migrations/0008_mfa_account.sql"
                    )),
                    false,
                ),
                Migration::new(
                    9,
                    "mfa_recovery".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!(
                        "../../migrations/0009_mfa_recovery.sql"
                    )),
                    false,
                ),
                Migration::new(
                    10,
                    "totp_account_label".into(),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(include_str!(
                        "../../migrations/0010_totp_account_label.sql"
                    )),
                    false,
                ),
            ]
            .into(),
            ..Migrator::DEFAULT
        }
    }

    /// Explicit forward migrations, with SQLx's migration lock and checksum validation.
    pub async fn migrate(&self) -> Result<(), Error> {
        self.primary().await?;
        Self::migrations()
            .run(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)
    }

    /// Check the exact binary contract without creating or changing schema.
    pub async fn compatible(&self) -> Result<(), Error> {
        self.primary().await?;
        let rows = sqlx::query(
            "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| Error::Unavailable)?;
        let expected = Self::migrations();
        if rows.len() != expected.migrations.len() {
            return Err(Error::Incompatible);
        }
        for (row, migration) in rows.iter().zip(expected.iter()) {
            if row.get::<i64, _>("version") != migration.version
                || row.get::<Vec<u8>, _>("checksum") != migration.checksum.as_ref()
                || !row.get::<bool, _>("success")
            {
                return Err(Error::Incompatible);
            }
        }
        Ok(())
    }
}

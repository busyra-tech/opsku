use std::net::SocketAddr;
use thiserror::Error;

const FORBIDDEN_PLACEHOLDERS: &[&str] = &[
    "changeme",
    "change-me",
    "default",
    "secret",
    "opsku-secret",
    "example",
    "test-secret",
    "00000000000000000000000000000000",
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("OPSKU_SIGNING_KEY is required (minimum 32 non-placeholder characters)")]
    MissingOrWeakSigningKey,
    #[error("invalid OPSKU_BIND_ADDR: {0}")]
    InvalidBindAddr(String),
    #[error("refusing non-loopback bind {0} without OPSKU_ALLOW_PUBLIC_BIND=true")]
    PublicBindNotAllowed(SocketAddr),
}

#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub bind_addr: SocketAddr,
    pub database_url: String,
    pub signing_key: String,
}

impl CoreConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let signing_key = lookup("OPSKU_SIGNING_KEY")
            .map(|v| v.trim().to_string())
            .filter(|v| v.len() >= 32)
            .ok_or(ConfigError::MissingOrWeakSigningKey)?;

        let lower = signing_key.to_ascii_lowercase();
        if FORBIDDEN_PLACEHOLDERS.iter().any(|bad| lower.contains(bad)) {
            return Err(ConfigError::MissingOrWeakSigningKey);
        }

        let bind_raw = lookup("OPSKU_BIND_ADDR").unwrap_or_else(|| "127.0.0.1:8090".to_string());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|_| ConfigError::InvalidBindAddr(bind_raw))?;

        let allow_public = lookup("OPSKU_ALLOW_PUBLIC_BIND")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        if !bind_addr.ip().is_loopback() && !allow_public {
            return Err(ConfigError::PublicBindNotAllowed(bind_addr));
        }

        // ponytail: Phase 1 uses SQLite default; switch to an enum pool (SQLite | Postgres) in Phase 2 when multi-replica Core is needed.
        let database_url =
            lookup("DATABASE_URL").unwrap_or_else(|| "sqlite://opsku.db?mode=rwc".to_string());

        Ok(Self {
            bind_addr,
            database_url,
            signing_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load(pairs: &[(&str, &str)]) -> Result<CoreConfig, ConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        CoreConfig::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn refuses_missing_short_or_placeholder_signing_key() {
        assert!(matches!(
            load(&[]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
        assert!(matches!(
            load(&[("OPSKU_SIGNING_KEY", "too-short")]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
        assert!(matches!(
            load(&[(
                "OPSKU_SIGNING_KEY",
                "please-changeme-in-production-1234567890"
            )]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
    }

    #[test]
    fn defaults_to_loopback_and_blocks_public_bind_without_opt_in() {
        let strong = "k9X2pQ7mW4vR8nL1zT6bF3yH5cJ0dS9uA2eM";
        let cfg = load(&[("OPSKU_SIGNING_KEY", strong)]).expect("loopback default");
        assert!(cfg.bind_addr.ip().is_loopback());

        let err = load(&[
            ("OPSKU_SIGNING_KEY", strong),
            ("OPSKU_BIND_ADDR", "0.0.0.0:8090"),
        ]);
        assert!(matches!(err, Err(ConfigError::PublicBindNotAllowed(_))));

        let ok = load(&[
            ("OPSKU_SIGNING_KEY", strong),
            ("OPSKU_BIND_ADDR", "0.0.0.0:8090"),
            ("OPSKU_ALLOW_PUBLIC_BIND", "true"),
        ])
        .expect("explicit public opt-in");
        assert_eq!(ok.bind_addr.to_string(), "0.0.0.0:8090");
    }
}

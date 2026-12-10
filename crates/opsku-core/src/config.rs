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
    #[error("OPSKU_ADMIN_TOKEN is required (minimum 24 non-placeholder characters)")]
    MissingOrWeakAdminToken,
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
    pub admin_token: String,
}

fn validate_secret(raw: Option<String>, min_len: usize) -> Option<String> {
    let val = raw
        .map(|v| v.trim().to_string())
        .filter(|v| v.len() >= min_len)?;
    let lower = val.to_ascii_lowercase();
    if FORBIDDEN_PLACEHOLDERS.iter().any(|bad| lower.contains(bad)) {
        return None;
    }
    Some(val)
}

impl CoreConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let signing_key = validate_secret(lookup("OPSKU_SIGNING_KEY"), 32)
            .ok_or(ConfigError::MissingOrWeakSigningKey)?;
        let admin_token = validate_secret(lookup("OPSKU_ADMIN_TOKEN"), 24)
            .ok_or(ConfigError::MissingOrWeakAdminToken)?;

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
            admin_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const STRONG_KEY: &str = "k9X2pQ7mW4vR8nL1zT6bF3yH5cJ0dS9uA2eM";
    const STRONG_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";

    fn load(pairs: &[(&str, &str)]) -> Result<CoreConfig, ConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        CoreConfig::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn refuses_missing_short_or_placeholder_secrets() {
        assert!(matches!(
            load(&[]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
        assert!(matches!(
            load(&[(
                "OPSKU_SIGNING_KEY",
                "please-changeme-in-production-1234567890"
            )]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
        assert!(matches!(
            load(&[("OPSKU_SIGNING_KEY", STRONG_KEY)]),
            Err(ConfigError::MissingOrWeakAdminToken)
        ));
    }

    #[test]
    fn defaults_to_loopback_and_blocks_public_bind_without_opt_in() {
        let cfg = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
        ])
        .expect("loopback default");
        assert!(cfg.bind_addr.ip().is_loopback());

        let err = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
            ("OPSKU_BIND_ADDR", "0.0.0.0:8090"),
        ]);
        assert!(matches!(err, Err(ConfigError::PublicBindNotAllowed(_))));

        let ok = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
            ("OPSKU_BIND_ADDR", "0.0.0.0:8090"),
            ("OPSKU_ALLOW_PUBLIC_BIND", "true"),
        ])
        .expect("explicit public opt-in");
        assert_eq!(ok.bind_addr.to_string(), "0.0.0.0:8090");
    }
}

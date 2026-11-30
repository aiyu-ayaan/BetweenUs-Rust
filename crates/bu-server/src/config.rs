//! Configuration from the environment (`.env`, see `.env.example`).

use std::collections::HashSet;
use std::env;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::crypto::derive_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    Auth,
    E2ee,
    Api,
    Gateway,
    Media,
    Search,
    Admin,
}

impl Service {
    pub const ALL: [Service; 7] = [
        Service::Auth,
        Service::E2ee,
        Service::Api,
        Service::Gateway,
        Service::Media,
        Service::Search,
        Service::Admin,
    ];

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "auth" => Self::Auth,
            "e2ee" => Self::E2ee,
            "api" => Self::Api,
            "gateway" => Self::Gateway,
            "media" => Self::Media,
            "search" => Self::Search,
            "admin" => Self::Admin,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub enum Storage {
    Local { dir: PathBuf },
    S3(S3Config),
}

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: Option<String>,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub force_path_style: bool,
    pub presigned_downloads: bool,
}

#[derive(Clone)]
pub struct Config {
    pub listen: String,
    pub public_url: String,
    pub services: HashSet<Service>,
    pub jwt_secret: Vec<u8>,
    pub access_ttl_secs: i64,
    pub refresh_ttl_days: i64,
    pub max_upload_mib: i64,
    pub open_registration: bool,
    /// XChaCha20-Poly1305 key for secrets saved from the admin panel.
    pub secrets_key: [u8; 32],
    /// XChaCha20-Poly1305 key sealing escrowed vault master keys.
    pub escrow_key: [u8; 32],
    pub database_url: String,
    pub database_max_connections: u32,
    pub redis_url: String,
    pub redis_prefix: String,
    pub storage: Storage,
}

impl std::fmt::Debug for Config {
    // Keys stay out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("public_url", &self.public_url)
            .field("services", &self.services)
            .field("storage", &self.storage)
            .finish_non_exhaustive()
    }
}

fn var(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_or<T: std::str::FromStr>(key: &str, default: T) -> Result<T> {
    match var(key) {
        Some(v) => v
            .parse()
            .ok()
            .with_context(|| format!("{key} has an invalid value")),
        None => Ok(default),
    }
}

fn secret(key: &str) -> Result<String> {
    let value = var(key).with_context(|| format!("{key} is required"))?;
    if value == "change-me" || value.len() < 32 {
        bail!("{key} must be a real secret of at least 32 chars (openssl rand -hex 32)");
    }
    Ok(value)
}

fn inject_redis_password(raw_url: String, password: Option<&str>) -> Result<String> {
    let Some(pw) = password.filter(|p| !p.is_empty()) else {
        return Ok(raw_url);
    };
    let mut parsed = url::Url::parse(&raw_url).context("REDIS_URL is not a valid URL")?;
    if parsed.password().is_none() {
        parsed
            .set_password(Some(pw))
            .map_err(|()| anyhow::anyhow!("REDIS_URL cannot carry a password"))?;
    }
    Ok(parsed.into())
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let services = match var("BU_SERVICES").as_deref() {
            None | Some("all") => Service::ALL.into_iter().collect(),
            Some(list) => list
                .split(',')
                .map(|s| {
                    Service::parse(s.trim())
                        .with_context(|| format!("unknown service {s:?} in BU_SERVICES"))
                })
                .collect::<Result<_>>()?,
        };

        let storage = match var("BU_STORAGE").as_deref().unwrap_or("local") {
            "local" => Storage::Local {
                dir: var("BU_MEDIA_DIR")
                    .unwrap_or_else(|| "./data/media".into())
                    .into(),
            },
            "s3" => Storage::S3(S3Config {
                endpoint: var("S3_ENDPOINT"),
                region: var("S3_REGION").unwrap_or_else(|| "us-east-1".into()),
                bucket: var("S3_BUCKET").context("S3_BUCKET is required with BU_STORAGE=s3")?,
                access_key_id: var("S3_ACCESS_KEY_ID").context("S3_ACCESS_KEY_ID is required")?,
                secret_access_key: var("S3_SECRET_ACCESS_KEY")
                    .context("S3_SECRET_ACCESS_KEY is required")?,
                force_path_style: parse_or("S3_FORCE_PATH_STYLE", true)?,
                presigned_downloads: parse_or("S3_PRESIGNED_DOWNLOADS", false)?,
            }),
            other => bail!("BU_STORAGE must be local or s3, got {other:?}"),
        };

        let redis_url = inject_redis_password(
            var("REDIS_URL").context("REDIS_URL is required")?,
            var("REDIS_PASSWORD").as_deref(),
        )?;

        Ok(Self {
            listen: var("BU_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into()),
            public_url: var("BU_PUBLIC_URL")
                .unwrap_or_else(|| "http://localhost:8080".into())
                .trim_end_matches('/')
                .to_owned(),
            services,
            jwt_secret: secret("BU_JWT_SECRET")?.into_bytes(),
            access_ttl_secs: parse_or("BU_ACCESS_TOKEN_TTL_SECS", 900)?,
            refresh_ttl_days: parse_or("BU_REFRESH_TOKEN_TTL_DAYS", 30)?,
            max_upload_mib: parse_or("BU_MAX_UPLOAD_MIB", 500)?,
            open_registration: parse_or("BU_OPEN_REGISTRATION", true)?,
            secrets_key: derive_key(&secret("BU_SECRETS_KEY")?),
            escrow_key: derive_key(&secret("BU_ESCROW_KEY")?),
            database_url: var("DATABASE_URL").context("DATABASE_URL is required")?,
            database_max_connections: parse_or("DATABASE_MAX_CONNECTIONS", 10)?,
            redis_url,
            redis_prefix: String::new(),
            storage,
        })
    }

    /// Config for tests: every service, local storage in the given dir, isolated Redis prefix.
    pub fn for_tests(database_url: String, redis_url: String, media_dir: PathBuf) -> Self {
        Self {
            listen: "127.0.0.1:0".into(),
            public_url: "http://localhost:8080".into(),
            services: Service::ALL.into_iter().collect(),
            jwt_secret: b"test-jwt-secret-test-jwt-secret-0000".to_vec(),
            access_ttl_secs: 900,
            refresh_ttl_days: 30,
            max_upload_mib: 50,
            open_registration: true,
            secrets_key: derive_key("test-secrets-key-test-secrets-key"),
            escrow_key: derive_key("test-escrow-key-test-escrow-key-00"),
            database_url,
            database_max_connections: 5,
            redis_url,
            redis_prefix: format!("test:{}:", uuid::Uuid::now_v7()),
            storage: Storage::Local { dir: media_dir },
        }
    }

    pub fn runs(&self, service: Service) -> bool {
        self.services.contains(&service)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn env_example_parses() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.env.example");
        for line in dotenvy::from_path_iter(path).unwrap() {
            line.unwrap();
        }
    }
}

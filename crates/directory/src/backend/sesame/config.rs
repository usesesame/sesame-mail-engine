/*
 * SPDX-FileCopyrightText: 2026 Sesame Contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{
    Directory,
    backend::{
        oidc::OpenIdDirectory,
        sesame::{
            DEFAULT_CACHE_TTL_SECS, DEFAULT_TIMEOUT_SECS, MAX_CACHE_TTL_SECS,
            MIN_INTERNAL_SECRET_LEN, SesameConfig, SesameDirectory,
        },
    },
};
use ahash::AHashMap;
use parking_lot::RwLock;
use registry::schema::structs::OidcDirectory;
use reqwest::redirect::Policy;
use std::time::Duration;

impl SesameConfig {
    pub fn from_env() -> Result<Option<Self>, String> {
        let raw_url = std::env::var("SESAME_MAIL_DIRECTORY_URL")
            .unwrap_or_default()
            .trim()
            .to_string();
        if raw_url.is_empty() {
            return Ok(None);
        }
        let secret = if let Ok(path) = std::env::var("SESAME_MAIL_INTERNAL_SECRET_FILE")
            && !path.trim().is_empty()
        {
            std::fs::read_to_string(path.trim())
                .map_err(|err| format!("Failed to read SESAME_MAIL_INTERNAL_SECRET_FILE: {err}"))?
                .trim()
                .to_string()
        } else {
            std::env::var("SESAME_MAIL_INTERNAL_SECRET")
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let ttl_secs = std::env::var("SESAME_MAIL_CACHE_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_CACHE_TTL_SECS);
        Self::validate(&raw_url, &secret, ttl_secs).map(Some)
    }

    pub fn validate(raw_url: &str, raw_secret: &str, ttl_secs: u64) -> Result<Self, String> {
        let parsed = reqwest::Url::parse(raw_url.trim())
            .map_err(|err| format!("Invalid SESAME_MAIL_DIRECTORY_URL: {err}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("SESAME_MAIL_DIRECTORY_URL must not contain credentials".to_string());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(
                "SESAME_MAIL_DIRECTORY_URL must not contain a query or fragment".to_string(),
            );
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| "SESAME_MAIL_DIRECTORY_URL must include a host".to_string())?;
        let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
        match parsed.scheme() {
            "https" => {}
            "http" if is_loopback => {}
            _ => {
                return Err(
                    "SESAME_MAIL_DIRECTORY_URL must use HTTPS (HTTP is allowed only for loopback)"
                        .to_string(),
                );
            }
        }
        let secret = raw_secret.trim();
        if secret.len() < MIN_INTERNAL_SECRET_LEN {
            return Err(format!(
                "SESAME_MAIL_INTERNAL_SECRET must be at least {MIN_INTERNAL_SECRET_LEN} characters"
            ));
        }
        reqwest::header::HeaderValue::from_str(secret)
            .map_err(|err| format!("SESAME_MAIL_INTERNAL_SECRET is not a valid HTTP header value: {err}"))?;
        let base_url = parsed.as_str().trim_end_matches('/').to_string();
        let clamped_ttl = ttl_secs.min(MAX_CACHE_TTL_SECS);
        Ok(Self {
            base_url,
            internal_secret: secret.to_string(),
            cache_ttl: Duration::from_secs(clamped_ttl),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        })
    }

    pub(crate) fn build_http_client(&self) -> Result<reqwest::Client, String> {
        reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(self.timeout)
            .timeout(self.timeout)
            .build()
            .map_err(|err| format!("Failed to build Sesame directory HTTP client: {err}"))
    }
}

impl SesameDirectory {
    pub async fn open(
        oidc_cfg: OidcDirectory,
        sesame_cfg: SesameConfig,
    ) -> Result<Directory, String> {
        let client = sesame_cfg.build_http_client()?;
        let oidc = match OpenIdDirectory::open(oidc_cfg).await? {
            Directory::OpenId(dir) => dir,
            _ => return Err("Expected OpenIdDirectory when initializing SesameDirectory".to_string()),
        };
        Ok(Directory::Sesame(Self {
            oidc,
            config: sesame_cfg,
            client,
            recipient_cache: RwLock::new(AHashMap::new()),
        }))
    }
}

/*
 * SPDX-FileCopyrightText: 2026 Sesame Contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{
    Account, Credentials, Recipient,
    backend::{
        oidc::{ExternalToken, TokenContext},
        sesame::{
            CachedRecipient, INTERNAL_SECRET_HEADER, MAX_DIRECTORY_BODY_BYTES,
            MAX_RECIPIENT_CACHE_ENTRIES, SesameConfig, SesameDirectory,
        },
    },
};
use ahash::AHashMap;
use parking_lot::RwLock;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::time::Instant;
use trc::AuthEvent;
use utils::HttpLimitResponse;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryRecordPayload {
    primary_address: String,
    active: bool,
    #[serde(default)]
    emails: Vec<String>,
    #[serde(default)]
    quota_bytes: Option<u64>,
    #[serde(default)]
    pgp_fingerprint: Option<String>,
    #[serde(default)]
    pgp_public_key_armor: Option<String>,
}

#[derive(Serialize)]
struct VerifyAppPasswordPayload<'a> {
    login: &'a str,
    password: &'a str,
}

pub(crate) fn parse_directory_record(body: &[u8]) -> Result<Account, String> {
    let payload: DirectoryRecordPayload = serde_json::from_slice(body)
        .map_err(|err| format!("Failed to parse Sesame directory payload: {err}"))?;
    if !payload.active {
        return Err("Sesame mailbox is inactive".to_string());
    }
    let primary = payload.primary_address.trim().to_ascii_lowercase();
    if primary.is_empty() || !primary.contains('@') {
        return Err("Sesame directory payload missing valid primary address".to_string());
    }
    let mut aliases = Vec::new();
    for addr in payload.emails {
        let normalized = addr.trim().to_ascii_lowercase();
        if !normalized.is_empty() && normalized != primary && !aliases.contains(&normalized) {
            aliases.push(normalized);
        }
    }
    let pgp_public_key = payload
        .pgp_public_key_armor
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let pgp_fingerprint = payload
        .pgp_fingerprint
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    Ok(Account {
        email: primary,
        email_aliases: aliases,
        secret: None,
        groups: None,
        description: None,
        oidc_subject: None,
        authoritative_aliases: true,
        quota_bytes: payload.quota_bytes.filter(|q| *q > 0),
        pgp_public_key,
        pgp_fingerprint,
    })
}

async fn read_bounded_body(response: reqwest::Response) -> trc::Result<Vec<u8>> {
    match response.bytes_with_limit(MAX_DIRECTORY_BODY_BYTES).await {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => Err(AuthEvent::Unavailable
            .into_err()
            .reason("Sesame directory response exceeded maximum size")),
        Err(err) => Err(AuthEvent::Unavailable.into_err().reason(err)),
    }
}

#[cfg(test)]
pub(crate) struct SesameHttpClient {
    config: SesameConfig,
    client: reqwest::Client,
    recipient_cache: RwLock<AHashMap<String, CachedRecipient>>,
}

#[cfg(test)]
impl SesameHttpClient {
    pub(crate) fn new(config: SesameConfig) -> Result<Self, String> {
        let client = config.build_http_client()?;
        Ok(Self {
            config,
            client,
            recipient_cache: RwLock::new(AHashMap::new()),
        })
    }

    pub(crate) async fn authenticate(&self, credentials: &Credentials) -> trc::Result<Account> {
        verify_app_password_http(&self.client, &self.config, credentials).await
    }

    pub(crate) async fn recipient(&self, address: &str) -> trc::Result<Recipient> {
        lookup_recipient_http(&self.client, &self.config, &self.recipient_cache, address).await
    }
}

async fn verify_app_password_http(
    client: &reqwest::Client,
    config: &SesameConfig,
    credentials: &Credentials,
) -> trc::Result<Account> {
    let Credentials::Basic {
        username, secret, ..
    } = credentials
    else {
        return Err(AuthEvent::Failed
            .into_err()
            .reason("Unsupported credentials type for Sesame directory"));
    };
    let login = username.trim();
    if login.is_empty() || secret.is_empty() {
        return Err(AuthEvent::Failed
            .into_err()
            .reason("Empty credentials rejected"));
    }

    let url = format!("{}/v1/internal/mail/directory/app-password/verify", config.base_url);
    let body = serde_json::to_vec(&VerifyAppPasswordPayload {
        login,
        password: secret,
    })
    .map_err(|err| AuthEvent::Error.into_err().reason(err))?;

    let response = client
        .post(&url)
        .header(INTERNAL_SECRET_HEADER, &config.internal_secret)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|err| AuthEvent::Unavailable.into_err().reason(err))?;

    match response.status() {
        StatusCode::OK => {
            let bytes = read_bounded_body(response).await?;
            parse_directory_record(&bytes)
                .map_err(|reason| AuthEvent::Failed.into_err().reason(reason))
        }
        StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND | StatusCode::FORBIDDEN => {
            Err(AuthEvent::Failed
                .into_err()
                .reason("Sesame app password authentication failed"))
        }
        status => Err(AuthEvent::Unavailable
            .into_err()
            .reason(format!("Sesame directory returned unexpected status {status}"))),
    }
}

pub(crate) fn bounded_token_expiry(
    expires_at: Option<u64>,
    now: u64,
    cache_ttl: std::time::Duration,
) -> Option<u64> {
    let ceiling = now.saturating_add(cache_ttl.as_secs().max(1));
    Some(expires_at.map_or(ceiling, |expires_at| expires_at.min(ceiling)))
}

pub(crate) fn build_subject_url(base_url: &str, subject: &str) -> Result<reqwest::Url, String> {
    let trimmed = subject.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed == "." || trimmed == ".." {
        return Err("Invalid OIDC subject identifier".to_string());
    }
    if trimmed.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')
    }) {
        return Err("OIDC subject contains forbidden path characters".to_string());
    }
    let mut url = reqwest::Url::parse(base_url)
        .map_err(|err| format!("Invalid Sesame directory base URL: {err}"))?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| "Sesame directory base URL cannot be a base".to_string())?;
        segments.pop_if_empty();
        segments.extend(["v1", "internal", "mail", "directory", "subject", trimmed]);
    }
    if !url.path().ends_with(&format!("/v1/internal/mail/directory/subject/{trimmed}"))
        && !url.path().contains("/v1/internal/mail/directory/subject/")
    {
        return Err("Constructed subject URL failed path verification".to_string());
    }
    Ok(url)
}

async fn lookup_subject_http(
    client: &reqwest::Client,
    config: &SesameConfig,
    subject: &str,
) -> trc::Result<Account> {
    let url = build_subject_url(&config.base_url, subject)
        .map_err(|reason| AuthEvent::Failed.into_err().reason(reason))?;
    let response = client
        .get(url)
        .header(INTERNAL_SECRET_HEADER, &config.internal_secret)
        .send()
        .await
        .map_err(|err| AuthEvent::Unavailable.into_err().reason(err))?;

    match response.status() {
        StatusCode::OK => {
            let bytes = read_bounded_body(response).await?;
            parse_directory_record(&bytes)
                .map_err(|reason| AuthEvent::Failed.into_err().reason(reason))
        }
        StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            Err(AuthEvent::Failed
                .into_err()
                .reason("Sesame mailbox unavailable or suspended"))
        }
        status => Err(AuthEvent::Unavailable
            .into_err()
            .reason(format!("Sesame directory returned unexpected status {status}"))),
    }
}

async fn lookup_recipient_http(
    client: &reqwest::Client,
    config: &SesameConfig,
    cache: &RwLock<AHashMap<String, CachedRecipient>>,
    address: &str,
) -> trc::Result<Recipient> {
    let normalized = address.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 320 || !normalized.contains('@') {
        return Ok(Recipient::Invalid);
    }

    let now = Instant::now();
    if !config.cache_ttl.is_zero()
        && let Some(entry) = cache.read().get(&normalized)
        && entry.expires_at > now
    {
        return Ok(Recipient::Account(entry.account.clone()));
    }

    let mut url = reqwest::Url::parse(&config.base_url)
        .map_err(|err| AuthEvent::Unavailable.into_err().reason(err))?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| AuthEvent::Unavailable.into_err().reason("Invalid base URL"))?;
        segments.pop_if_empty();
        segments.extend(["v1", "internal", "mail", "directory", "recipient"]);
    }
    url.query_pairs_mut().append_pair("address", &normalized);
    let response = client
        .get(url)
        .header(INTERNAL_SECRET_HEADER, &config.internal_secret)
        .send()
        .await
        .map_err(|err| AuthEvent::Unavailable.into_err().reason(err))?;

    match response.status() {
        StatusCode::OK => {
            let bytes = read_bounded_body(response).await?;
            let account = parse_directory_record(&bytes)
                .map_err(|reason| AuthEvent::Unavailable.into_err().reason(reason))?;
            if !config.cache_ttl.is_zero() {
                let mut guard = cache.write();
                if guard.len() >= MAX_RECIPIENT_CACHE_ENTRIES {
                    guard.retain(|_, v| v.expires_at > now);
                    if guard.len() >= MAX_RECIPIENT_CACHE_ENTRIES {
                        guard.clear();
                    }
                }
                guard.insert(
                    normalized,
                    CachedRecipient {
                        account: account.clone(),
                        expires_at: now + config.cache_ttl,
                    },
                );
            }
            Ok(Recipient::Account(account))
        }
        StatusCode::NOT_FOUND => Ok(Recipient::Invalid),
        status => Err(AuthEvent::Unavailable
            .into_err()
            .reason(format!("Sesame directory returned unexpected status {status}"))),
    }
}

impl SesameDirectory {
    pub async fn authenticate(&self, credentials: &Credentials) -> trc::Result<Account> {
        verify_app_password_http(&self.client, &self.config, credentials).await
    }

    pub async fn authenticate_token(
        &self,
        token: &str,
        ctx: &TokenContext<'_>,
    ) -> trc::Result<ExternalToken> {
        let mut verified = self.oidc.authenticate_token(token, ctx).await?;
        let subject = verified
            .account
            .oidc_subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AuthEvent::Failed
                    .into_err()
                    .reason("Verified OIDC token is missing immutable sub claim")
            })?;
        let authoritative = lookup_subject_http(&self.client, &self.config, subject).await?;
        verified.account = authoritative;
        verified.expires_at =
            bounded_token_expiry(verified.expires_at, store::write::now(), self.config.cache_ttl);
        Ok(verified)
    }

    pub async fn recipient(&self, address: &str) -> trc::Result<Recipient> {
        lookup_recipient_http(&self.client, &self.config, &self.recipient_cache, address).await
    }

    pub fn accepts_issuer(&self, issuer: &str) -> bool {
        self.oidc.accepts_issuer(issuer)
    }
}

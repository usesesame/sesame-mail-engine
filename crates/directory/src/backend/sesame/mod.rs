/*
 * SPDX-FileCopyrightText: 2026 Sesame Contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

pub mod config;
pub mod deletions;
pub mod lookup;

use crate::backend::oidc::OpenIdDirectory;
use ahash::AHashMap;
use parking_lot::RwLock;
use std::time::{Duration, Instant};

pub const INTERNAL_SECRET_HEADER: &str = "X-Sesame-Mail-Secret";
pub const MIN_INTERNAL_SECRET_LEN: usize = 32;
pub const MAX_DIRECTORY_BODY_BYTES: usize = 128 * 1024;
pub const MAX_RECIPIENT_CACHE_ENTRIES: usize = 4096;
pub const DEFAULT_CACHE_TTL_SECS: u64 = 10;
pub const MAX_CACHE_TTL_SECS: u64 = 60;
pub const DEFAULT_TIMEOUT_SECS: u64 = 5;

pub struct SesameConfig {
    pub base_url: String,
    pub internal_secret: String,
    pub cache_ttl: Duration,
    pub timeout: Duration,
}

pub(crate) struct CachedRecipient {
    pub account: crate::Account,
    pub expires_at: Instant,
}

pub struct SesameDirectory {
    pub oidc: OpenIdDirectory,
    pub(crate) config: SesameConfig,
    pub(crate) client: reqwest::Client,
    pub(crate) recipient_cache: RwLock<AHashMap<String, CachedRecipient>>,
}

#[cfg(test)]
mod tests {
    use super::{
        SesameConfig,
        lookup::{SesameHttpClient, bounded_token_expiry, build_subject_url, parse_directory_record},
    };
    use crate::{Credentials, Recipient};
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn spawn_mock_server(
        status_line: &'static str,
        headers: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let response = format!(
                "{status_line}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            req
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn config_rejects_insecure_url_and_short_secret() {
        let secret = "fictional-sesame-mail-secret-at-least-32-chars!";
        assert!(SesameConfig::validate("http://api.example.invalid", secret, 10).is_err());
        assert!(SesameConfig::validate("https://user:pass@api.example.invalid", secret, 10).is_err());
        assert!(SesameConfig::validate("https://api.example.invalid?x=1", secret, 10).is_err());
        assert!(SesameConfig::validate("https://api.example.invalid", "short-secret", 10).is_err());
        assert!(SesameConfig::validate("https://api.example.invalid", "secret-with-newline-0123456789abcdef\nnext", 10).is_err());

        for bad in ["", ".", "..", "a/b", "a\\b", "a?b=1", "a#frag", "a%2fb", "a b"] {
            assert!(build_subject_url("https://account.example.invalid", bad).is_err(), "subject {bad:?} must be rejected");
        }
        let ok_sub = build_subject_url("https://account.example.invalid", "sub_pairwise_123").unwrap();
        assert_eq!(ok_sub.path(), "/v1/internal/mail/directory/subject/sub_pairwise_123");

        let ok_loopback = SesameConfig::validate("http://127.0.0.1:8787/", secret, 120).unwrap();
        assert_eq!(ok_loopback.base_url, "http://127.0.0.1:8787");
        assert_eq!(ok_loopback.cache_ttl, Duration::from_secs(60));

        let ok_https = SesameConfig::validate("https://account.example.invalid", secret, 15).unwrap();
        assert_eq!(ok_https.base_url, "https://account.example.invalid");
        assert_eq!(ok_https.cache_ttl, Duration::from_secs(15));
    }

    #[test]
    fn verified_tokens_are_trusted_no_longer_than_the_directory_cache() {
        let ttl = Duration::from_secs(10);
        assert_eq!(bounded_token_expiry(Some(1_000_900), 1_000_000, ttl), Some(1_000_010));
        assert_eq!(bounded_token_expiry(Some(1_000_004), 1_000_000, ttl), Some(1_000_004));
        assert_eq!(bounded_token_expiry(None, 1_000_000, ttl), Some(1_000_010));
        assert_eq!(bounded_token_expiry(Some(1_000_900), 1_000_000, Duration::ZERO), Some(1_000_001));
    }

    #[test]
    fn parse_record_maps_authoritative_aliases_quota_and_pgp_key() {
        let body = br#"{
            "mailboxId": "mb_123",
            "subject": "sub_pairwise_1",
            "primaryAddress": "alice@mail.example.test",
            "mailShard": "default",
            "planTier": "paid",
            "active": true,
            "emails": ["alice@mail.example.test", "shop@mail.example.test", "SHOP@mail.example.test"],
            "quotaBytes": 26843545600,
            "usedBytes": 1024,
            "pgpFingerprint": "0123456789ABCDEF0123456789ABCDEF01234567",
            "pgpPublicKeyArmor": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
            "outboundEnabled": true
        }"#;
        let account = parse_directory_record(body).unwrap();
        assert_eq!(account.email, "alice@mail.example.test");
        assert_eq!(account.email_aliases, vec!["shop@mail.example.test"]);
        assert!(account.authoritative_aliases);
        assert_eq!(account.quota_bytes, Some(26_843_545_600));
        assert!(account.pgp_public_key.as_deref().unwrap().contains("BEGIN PGP PUBLIC KEY"));
        assert_eq!(
            account.pgp_fingerprint.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF01234567")
        );
    }

    #[tokio::test]
    async fn app_password_auth_and_recipient_lookup_fail_closed_and_block_redirects() {
        let secret = "fictional-sesame-mail-secret-at-least-32-chars!";

        let (base_ok, req_task) = spawn_mock_server(
            "HTTP/1.1 200 OK",
            "Content-Type: application/json\r\n",
            r#"{"mailboxId":"mb_1","subject":"sub_1","primaryAddress":"alice@mail.example.test","mailShard":"default","planTier":"paid","active":true,"emails":["alice@mail.example.test","work@mail.example.test"],"quotaBytes":1048576,"usedBytes":0,"outboundEnabled":true}"#,
        )
        .await;
        let cfg = SesameConfig::validate(&base_ok, secret, 10).unwrap();
        let client = SesameHttpClient::new(cfg).unwrap();
        let account = client
            .authenticate(&Credentials::Basic {
                username: "alice@mail.example.test".to_string(),
                secret: "sm1_ap_1234567890abcdef_secret".to_string(),
                mfa_token: None,
            })
            .await
            .unwrap();
        assert_eq!(account.email, "alice@mail.example.test");
        assert_eq!(account.email_aliases, vec!["work@mail.example.test"]);
        let captured = req_task.await.unwrap();
        assert!(captured.contains("POST /v1/internal/mail/directory/app-password/verify HTTP/1.1"));
        assert!(captured.to_lowercase().contains("x-sesame-mail-secret:"));

        let (base_unauth, _) = spawn_mock_server(
            "HTTP/1.1 401 Unauthorized",
            "Content-Type: application/json\r\n",
            r#"{"error":{"code":"invalid_credentials"}}"#,
        )
        .await;
        let unauth_client =
            SesameHttpClient::new(SesameConfig::validate(&base_unauth, secret, 10).unwrap())
                .unwrap();
        assert!(
            unauth_client
                .authenticate(&Credentials::Basic {
                    username: "alice@mail.example.test".to_string(),
                    secret: "wrong".to_string(),
                    mfa_token: None,
                })
                .await
                .is_err()
        );

        let (base_404, _) = spawn_mock_server(
            "HTTP/1.1 404 Not Found",
            "Content-Type: application/json\r\n",
            r#"{"error":{"code":"directory_entry_not_found"}}"#,
        )
        .await;
        let not_found_client =
            SesameHttpClient::new(SesameConfig::validate(&base_404, secret, 10).unwrap()).unwrap();
        assert_eq!(
            not_found_client
                .recipient("nobody@mail.example.test")
                .await
                .unwrap(),
            Recipient::Invalid
        );

        let (base_redirect, _) = spawn_mock_server(
            "HTTP/1.1 302 Found",
            "Location: http://169.254.169.254/latest/meta-data/\r\n",
            "",
        )
        .await;
        let redir_client =
            SesameHttpClient::new(SesameConfig::validate(&base_redirect, secret, 10).unwrap())
                .unwrap();
        assert!(redir_client.recipient("alice@mail.example.test").await.is_err());

        let (base_503, _) = spawn_mock_server(
            "HTTP/1.1 503 Service Unavailable",
            "Content-Type: application/json\r\n",
            r#"{"error":{"code":"busy"}}"#,
        )
        .await;
        let err_client =
            SesameHttpClient::new(SesameConfig::validate(&base_503, secret, 10).unwrap()).unwrap();
        assert!(err_client.recipient("alice@mail.example.test").await.is_err());
    }
}

/*
 * SPDX-FileCopyrightText: 2026 Sesame Contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::backend::sesame::{INTERNAL_SECRET_HEADER, SesameConfig, SesameDirectory};
use registry::types::datetime::UTCDateTime;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{str::FromStr, time::Duration};
use trc::AuthEvent;
use utils::HttpLimitResponse;

pub const MAX_LEFTOVER_ADDRESSES: usize = 500;
const MAX_DELETIONS_BODY_BYTES: usize = 1024 * 1024;
const MAX_ADDRESS_LEN: usize = 320;
const DELETIONS_PATH: &str = "/v1/internal/mail/deletions";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailDeletion {
    pub id: String,
    pub address: String,
    pub aliases: Vec<String>,
    pub deleted_at: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Leftovers {
    pub leftover: u64,
    pub waiting: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MailDeletions {
    pub list: Vec<MailDeletion>,
    pub withheld: u64,
    pub unreadable: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeletionPayload {
    id: String,
    address: String,
    aliases: Vec<String>,
    deleted_at: String,
}

#[derive(Deserialize)]
struct PagePayload {
    deletions: Vec<serde_json::Value>,
    withheld: u64,
}

#[derive(Serialize)]
struct LeftoversPayload<'x> {
    addresses: &'x [String],
}

pub(crate) struct DeletionLink<'x> {
    pub(crate) client: &'x reqwest::Client,
    pub(crate) config: &'x SesameConfig,
}

fn is_deletion_id(id: &str) -> bool {
    (16..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_address(address: &str) -> bool {
    address.len() <= MAX_ADDRESS_LEN
        && address.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        && address == address.trim()
        && address == address.to_ascii_lowercase()
}

fn unavailable(reason: impl Into<trc::Value>) -> trc::Error {
    AuthEvent::Unavailable
        .into_err()
        .ctx(trc::Key::Reason, reason)
}

impl TryFrom<DeletionPayload> for MailDeletion {
    type Error = trc::Error;

    fn try_from(payload: DeletionPayload) -> trc::Result<Self> {
        let deleted_at = UTCDateTime::from_str(&payload.deleted_at)
            .ok()
            .and_then(|time| u64::try_from(time.timestamp()).ok())
            .filter(|time| *time > 0);
        match deleted_at {
            Some(deleted_at)
                if is_deletion_id(&payload.id)
                    && is_address(&payload.address)
                    && payload.aliases.iter().all(|alias| is_address(alias)) =>
            {
                Ok(MailDeletion {
                    id: payload.id,
                    address: payload.address,
                    aliases: payload.aliases,
                    deleted_at,
                })
            }
            _ => Err(unavailable("A mail deletion could not be read")),
        }
    }
}

impl DeletionLink<'_> {
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(
                method,
                format!("{}{DELETIONS_PATH}{path}", self.config.base_url),
            )
            .header(INTERNAL_SECRET_HEADER, &self.config.internal_secret)
    }

    async fn json<T: DeserializeOwned>(&self, request: RequestBuilder) -> trc::Result<Option<T>> {
        let response = request
            .send()
            .await
            .map_err(|err| unavailable(err.without_url().to_string()))?;
        match response.status() {
            StatusCode::OK => {
                let body = response
                    .bytes_with_limit(MAX_DELETIONS_BODY_BYTES)
                    .await
                    .map_err(|_| unavailable("The mail deletion answer was cut short"))?
                    .ok_or_else(|| unavailable("The mail deletion answer was too large"))?;
                serde_json::from_slice(&body)
                    .map(Some)
                    .map_err(|_| unavailable("The mail deletion answer could not be read"))
            }
            StatusCode::NOT_FOUND => Ok(None),
            status => Err(unavailable(format!(
                "The mail deletion route answered {status}"
            ))),
        }
    }

    pub(crate) async fn list(&self) -> trc::Result<Option<MailDeletions>> {
        let mut found = MailDeletions::default();
        let mut after: Option<String> = None;
        loop {
            let query = after
                .as_ref()
                .map(|after| format!("?after={after}"))
                .unwrap_or_default();
            let request = self.request(Method::GET, &query);
            let Some(page) = self.json::<PagePayload>(request).await? else {
                return Ok(None);
            };
            found.withheld = page.withheld;
            if page.deletions.is_empty() {
                return Ok(Some(found));
            }
            let mut last = None;
            for payload in page.deletions {
                if let Some(id) = payload.get("id").and_then(|id| id.as_str())
                    && is_deletion_id(id)
                {
                    last = Some(id.to_string());
                }
                match serde_json::from_value::<DeletionPayload>(payload)
                    .ok()
                    .and_then(|payload| MailDeletion::try_from(payload).ok())
                {
                    Some(deletion) => found.list.push(deletion),
                    None => found.unreadable += 1,
                }
            }
            if last.is_none() {
                return Ok(Some(found));
            }
            if last == after {
                return Err(unavailable("The mail deletion pages repeat"));
            }
            after = last;
        }
    }

    pub(crate) async fn finish(&self, id: &str) -> trc::Result<()> {
        if !is_deletion_id(id) {
            return Err(unavailable("The mail deletion id is not valid"));
        }
        let status = self
            .request(Method::DELETE, &format!("/{id}"))
            .send()
            .await
            .map_err(|_| unavailable("The mail deletion could not be reported"))?
            .status();
        if status == StatusCode::NO_CONTENT {
            Ok(())
        } else {
            Err(unavailable(format!(
                "The mail deletion report was answered {status}"
            )))
        }
    }

    pub(crate) async fn leftovers(&self, addresses: &[String]) -> trc::Result<Option<Leftovers>> {
        let mut total = Leftovers::default();
        for addresses in addresses.chunks(MAX_LEFTOVER_ADDRESSES) {
            let body = serde_json::to_vec(&LeftoversPayload { addresses })
                .map_err(|_| unavailable("The mailbox list could not be written"))?;
            let request = self
                .request(Method::POST, "/leftovers")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
            let Some(counts) = self.json::<Leftovers>(request).await? else {
                return Ok(None);
            };
            total.leftover += counts.leftover;
            total.waiting += counts.waiting;
        }
        Ok(Some(total))
    }
}

impl SesameDirectory {
    fn deletion_link(&self) -> DeletionLink<'_> {
        DeletionLink {
            client: &self.client,
            config: &self.config,
        }
    }

    pub fn cache_ttl(&self) -> Duration {
        self.config.cache_ttl
    }

    pub async fn mail_deletions(&self) -> trc::Result<Option<MailDeletions>> {
        self.deletion_link().list().await
    }

    pub async fn finish_mail_deletion(&self, id: &str) -> trc::Result<()> {
        self.deletion_link().finish(id).await
    }

    pub async fn count_leftover_mailboxes(
        &self,
        addresses: &[String],
    ) -> trc::Result<Option<Leftovers>> {
        self.deletion_link().leftovers(addresses).await
    }
}

#[cfg(test)]
mod tests {
    use super::{DeletionLink, Leftovers, MailDeletion, is_address, is_deletion_id};
    use crate::backend::sesame::SesameConfig;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::Mutex,
    };

    const SECRET: &str = "fictional-sesame-mail-secret-at-least-32-chars!";

    async fn server(
        answers: Vec<(u16, String)>,
    ) -> (SesameConfig, reqwest::Client, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = SesameConfig::validate(
            &format!("http://{}", listener.local_addr().unwrap()),
            SECRET,
            10,
        )
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let requests = seen.clone();
        tokio::spawn(async move {
            for (status, body) in answers {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = vec![0u8; 65536];
                let read = socket.read(&mut request).await.unwrap_or(0);
                requests
                    .lock()
                    .await
                    .push(String::from_utf8_lossy(&request[..read]).to_string());
                let answer = format!(
                    "HTTP/1.1 {status} Answer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        let client = config.build_http_client().unwrap();
        (config, client, seen)
    }

    fn page(ids: &[&str], withheld: u64) -> String {
        let deletions = ids
            .iter()
            .map(|id| {
                format!(
                    r#"{{"id":"{id}","address":"gone@mail.example.test","aliases":["old@own.example.test"],"deletedAt":"2026-12-24T10:00:00.25Z"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"deletions":[{deletions}],"withheld":{withheld}}}"#)
    }

    #[tokio::test]
    async fn every_page_of_deletions_is_read_with_the_secret() {
        let (config, client, seen) = server(vec![
            (200, page(&["mdel_fictional_01", "mdel_fictional_02"], 1)),
            (200, page(&["mdel_fictional_03"], 1)),
            (200, page(&[], 1)),
        ])
        .await;
        let found = DeletionLink {
            client: &client,
            config: &config,
        }
        .list()
        .await
        .unwrap()
        .unwrap();
        assert_eq!(found.withheld, 1);
        assert_eq!(
            found
                .list
                .iter()
                .map(|deletion| deletion.id.as_str())
                .collect::<Vec<_>>(),
            [
                "mdel_fictional_01",
                "mdel_fictional_02",
                "mdel_fictional_03"
            ]
        );
        assert_eq!(
            found.list[0],
            MailDeletion {
                id: "mdel_fictional_01".into(),
                address: "gone@mail.example.test".into(),
                aliases: vec!["old@own.example.test".into()],
                deleted_at: 1_798_106_400,
            }
        );
        let seen = seen.lock().await;
        assert!(seen.iter().all(|request| {
            request
                .to_lowercase()
                .contains(&format!("x-sesame-mail-secret: {SECRET}"))
        }));
        assert!(seen[1].starts_with("GET /v1/internal/mail/deletions?after=mdel_fictional_02 "));
    }

    #[tokio::test]
    async fn an_older_account_server_has_no_deletions() {
        let (config, client, _) = server(vec![(404, "{}".into()), (404, "{}".into())]).await;
        let link = DeletionLink {
            client: &client,
            config: &config,
        };
        assert_eq!(link.list().await.unwrap(), None);
        assert_eq!(
            link.leftovers(&["a@mail.example.test".into()])
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn an_unreadable_page_is_an_error_and_never_an_empty_list() {
        for (status, body) in [(200, "{}"), (200, "<html>"), (503, "{}")] {
            let (config, client, _) =
                server(vec![(status, body.into()), (200, page(&[], 0))]).await;
            assert!(
                DeletionLink {
                    client: &client,
                    config: &config
                }
                .list()
                .await
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn an_unreadable_deletion_is_counted_and_the_others_are_kept() {
        let good = |id: &str| {
            format!(
                r#"{{"id":"{id}","address":"gone@mail.example.test","aliases":[],"deletedAt":"2026-12-24T10:00:00Z"}}"#
            )
        };
        for bad in [
            r#"{"id":"short","address":"gone@mail.example.test","aliases":[],"deletedAt":"2026-12-24T10:00:00Z"}"#,
            r#"{"id":"mdel_fictional_02","address":"nobody","aliases":[],"deletedAt":"2026-12-24T10:00:00Z"}"#,
            r#"{"id":"mdel_fictional_02","address":"gone@mail.example.test","aliases":["nobody"],"deletedAt":"2026-12-24T10:00:00Z"}"#,
            r#"{"id":"mdel_fictional_02","address":"gone@mail.example.test","aliases":[],"deletedAt":"soon"}"#,
            r#"{"id":"mdel_fictional_02"}"#,
            "7",
        ] {
            let first = format!(
                r#"{{"deletions":[{},{bad}],"withheld":0}}"#,
                good("mdel_fictional_01")
            );
            let second = format!(
                r#"{{"deletions":[{}],"withheld":0}}"#,
                good("mdel_fictional_03")
            );
            let (config, client, _) =
                server(vec![(200, first), (200, second), (200, page(&[], 0))]).await;
            let found = DeletionLink {
                client: &client,
                config: &config,
            }
            .list()
            .await
            .unwrap()
            .unwrap();
            assert_eq!(found.unreadable, 1, "{bad}");
            assert_eq!(
                found
                    .list
                    .iter()
                    .map(|deletion| deletion.id.as_str())
                    .collect::<Vec<_>>(),
                ["mdel_fictional_01", "mdel_fictional_03"],
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn repeating_pages_end() {
        let (config, client, _) = server(vec![
            (200, page(&["mdel_fictional_01"], 0)),
            (200, page(&["mdel_fictional_01"], 0)),
        ])
        .await;
        assert!(
            DeletionLink {
                client: &client,
                config: &config
            }
            .list()
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn only_a_clear_answer_finishes_a_deletion() {
        let (config, client, seen) = server(vec![
            (204, String::new()),
            (200, String::new()),
            (404, String::new()),
            (204, String::new()),
        ])
        .await;
        let link = DeletionLink {
            client: &client,
            config: &config,
        };
        link.finish("mdel_fictional_01").await.unwrap();
        assert!(link.finish("mdel_fictional_01").await.is_err());
        assert!(link.finish("mdel_fictional_01").await.is_err());
        assert!(link.finish("../directory/subject").await.is_err());
        let seen = seen.lock().await;
        assert_eq!(seen.len(), 3);
        assert!(seen[0].starts_with("DELETE /v1/internal/mail/deletions/mdel_fictional_01 "));
    }

    #[tokio::test]
    async fn leftovers_are_counted_in_batches() {
        let (config, client, seen) = server(vec![
            (200, r#"{"leftover":2,"waiting":1}"#.into()),
            (200, r#"{"leftover":1,"waiting":0}"#.into()),
        ])
        .await;
        let addresses = (0..501)
            .map(|n| format!("a{n}@mail.example.test"))
            .collect::<Vec<_>>();
        let counts = DeletionLink {
            client: &client,
            config: &config,
        }
        .leftovers(&addresses)
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            counts,
            Leftovers {
                leftover: 3,
                waiting: 1
            }
        );
        assert_eq!(seen.lock().await.len(), 2);
    }

    #[test]
    fn ids_and_addresses_are_checked() {
        assert!(is_deletion_id("mdel_0123456789abcdef"));
        assert!(!is_deletion_id("mdel_/0123456789abcdef"));
        assert!(is_address("gone@mail.example.test"));
        for address in [
            "",
            "gone",
            "@mail.example.test",
            "gone@",
            "a@b@c",
            " gone@mail.example.test",
            "Gone@mail.example.test",
        ] {
            assert!(!is_address(address), "{address}");
        }
    }
}

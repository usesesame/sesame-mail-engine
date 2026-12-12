/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Action, Queue, client::send_mta_hook_request};
use crate::{
    core::Session,
    inbound::{
        FilterResponse,
        hooks::{
            Address, Client, Context, Envelope, Message, Protocol, Request, Sasl, Server, Tls,
        },
        milter::Modification,
    },
    queue::QueueId,
};
use ahash::AHashMap;
use common::{
    DAEMON_NAME,
    config::smtp::session::{MTAHook, Stage},
    expr::Bump,
    network::SessionStream,
};
use compact_str::ToCompactString;
use mail_auth::AuthenticatedMessage;
use std::{borrow::Cow, time::Instant};
use trc::MtaHookEvent;

pub const SESAME_OMIT_BODY_HEADER: &str = "x-sesame-omit-body";

pub(crate) fn env_omits_body() -> bool {
    std::env::var("SESAME_MTA_HOOK_OMIT_BODY")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub(crate) fn hook_omits_body_with_env(
    headers: &reqwest::header::HeaderMap,
    env_enforced: bool,
) -> bool {
    if env_enforced {
        return true;
    }
    headers
        .get_all(SESAME_OMIT_BODY_HEADER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|text| matches!(text.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub(crate) fn hook_omits_body(mta_hook: &MTAHook) -> bool {
    hook_omits_body_with_env(&mta_hook.headers, env_omits_body())
}

impl<T: SessionStream> Session<T> {
    pub async fn run_mta_hooks(
        &self,
        stage: Stage,
        message: Option<&AuthenticatedMessage<'_>>,
        queue_id: Option<QueueId>,
    ) -> Result<Vec<Modification>, FilterResponse> {
        let mta_hooks = &self.server.core.smtp.session.hooks;
        if mta_hooks.is_empty() {
            return Ok(Vec::new());
        }

        let mut modifications = Vec::new();
        let mut arena = Bump::new();
        let mut payload_full = None;
        let mut payload_omit_body = None;
        for (idx, mta_hook) in mta_hooks.iter().enumerate() {
            if !mta_hook.run_on_stage.contains(&stage)
                || !self
                    .server
                    .eval_if(&mta_hook.enable, self, &mut arena, self.data.session_id)
                    .await
                    .unwrap_or(false)
            {
                continue;
            }

            let time = Instant::now();
            let omit_body = hook_omits_body(mta_hook);
            let has_next_same_mode = mta_hooks
                .get(idx + 1..)
                .unwrap_or_default()
                .iter()
                .any(|next| next.run_on_stage.contains(&stage) && hook_omits_body(next) == omit_body);
            let slot = if omit_body {
                &mut payload_omit_body
            } else {
                &mut payload_full
            };
            let result = match slot.get_or_insert_with(|| {
                self.mta_hook_payload_with_options(stage, message, queue_id, omit_body)
            }) {
                Ok(body) if has_next_same_mode => {
                    send_mta_hook_request(mta_hook, body.clone()).await
                }
                Ok(body) => send_mta_hook_request(mta_hook, std::mem::take(body)).await,
                Err(err) => Err(err.clone()),
            };
            match result {
                Ok(response) => {
                    trc::event!(
                        MtaHook(match response.action {
                            Action::Accept => MtaHookEvent::ActionAccept,
                            Action::Discard => MtaHookEvent::ActionDiscard,
                            Action::Reject => MtaHookEvent::ActionReject,
                            Action::Quarantine => MtaHookEvent::ActionQuarantine,
                        }),
                        SpanId = self.data.session_id,
                        QueueId = queue_id,
                        Name = mta_hook.id.to_compact_string(),
                        Elapsed = time.elapsed(),
                    );

                    let mut new_modifications = Vec::with_capacity(response.modifications.len());
                    for modification in response.modifications {
                        new_modifications.push(match modification {
                            super::Modification::ChangeFrom { value, parameters } => {
                                Modification::ChangeFrom {
                                    sender: value,
                                    args: flatten_parameters(parameters),
                                }
                            }
                            super::Modification::AddRecipient { value, parameters } => {
                                Modification::AddRcpt {
                                    recipient: value,
                                    args: flatten_parameters(parameters),
                                }
                            }
                            super::Modification::DeleteRecipient { value } => {
                                Modification::DeleteRcpt { recipient: value }
                            }
                            super::Modification::ReplaceContents { value } => {
                                Modification::ReplaceBody {
                                    value: value.into_bytes(),
                                }
                            }
                            super::Modification::AddHeader { name, value } => {
                                Modification::AddHeader {
                                    name,
                                    value: value.into_bytes(),
                                }
                            }
                            super::Modification::InsertHeader { index, name, value } => {
                                Modification::InsertHeader {
                                    index,
                                    name,
                                    value: value.into_bytes(),
                                }
                            }
                            super::Modification::ChangeHeader { index, name, value } => {
                                Modification::ChangeHeader {
                                    index,
                                    name,
                                    value: value.into_bytes(),
                                }
                            }
                            super::Modification::DeleteHeader { index, name } => {
                                Modification::ChangeHeader {
                                    index,
                                    name,
                                    value: Vec::new(),
                                }
                            }
                        });
                    }

                    if !modifications.is_empty() {
                        // The message body can only be replaced once, so we need to remove
                        // any previous replacements.
                        if new_modifications
                            .iter()
                            .any(|m| matches!(m, Modification::ReplaceBody { .. }))
                        {
                            modifications
                                .retain(|m| !matches!(m, Modification::ReplaceBody { .. }));
                        }
                        modifications.extend(new_modifications);
                    } else {
                        modifications = new_modifications;
                    }

                    let mut message = match response.action {
                        Action::Accept => continue,
                        Action::Discard => FilterResponse::accept(),
                        Action::Reject => FilterResponse::reject(),
                        Action::Quarantine => {
                            modifications.push(Modification::AddHeader {
                                name: "X-Quarantine".into(),
                                value: b"true".to_vec(),
                            });
                            continue;
                        }
                    };

                    if let Some(response) = response.response {
                        if let (Some(status), Some(text)) = (response.status, response.message) {
                            if let Some(enhanced) = response.enhanced_status {
                                message.message = format!("{status} {enhanced} {text}\r\n").into();
                            } else {
                                message.message = format!("{status} {text}\r\n").into();
                            }
                        }
                        message.disconnect = response.disconnect;
                    }

                    return Err(message);
                }
                Err(err) => {
                    trc::event!(
                        MtaHook(MtaHookEvent::Error),
                        SpanId = self.data.session_id,
                        Name = mta_hook.id.to_compact_string(),
                        Reason = err,
                        Elapsed = time.elapsed(),
                    );

                    if mta_hook.tempfail_on_error {
                        return Err(FilterResponse::server_failure());
                    }
                }
            }
        }

        Ok(modifications)
    }

    pub fn mta_hook_payload(
        &self,
        stage: Stage,
        message: Option<&AuthenticatedMessage<'_>>,
        queue_id: Option<QueueId>,
    ) -> Result<Vec<u8>, String> {
        self.mta_hook_payload_with_options(stage, message, queue_id, env_omits_body())
    }

    pub fn mta_hook_payload_with_options(
        &self,
        stage: Stage,
        message: Option<&AuthenticatedMessage<'_>>,
        queue_id: Option<QueueId>,
        omit_body: bool,
    ) -> Result<Vec<u8>, String> {
        let (tls_version, tls_cipher) = self.stream.tls_version_and_cipher();
        let request = Request {
            context: Context {
                stage: stage.into(),
                client: Client {
                    ip: self.data.remote_ip_str.clone(),
                    port: self.data.remote_port,
                    ptr: self
                        .data
                        .iprev
                        .as_ref()
                        .and_then(|ip_rev| ip_rev.ptr.as_ref())
                        .and_then(|ptrs| ptrs.first())
                        .map(|ip| ip.to_string()),
                    helo: (!self.data.helo_domain.is_empty())
                        .then(|| self.data.helo_domain.clone()),
                    active_connections: 1,
                },
                sasl: self.authenticated_as().map(|name| Sasl {
                    login: name.into(),
                    method: None,
                }),
                tls: (!tls_version.is_empty()).then(|| Tls {
                    version: tls_version.as_ref().into(),
                    cipher: tls_cipher.as_ref().into(),
                    bits: None,
                    issuer: None,
                    subject: None,
                }),
                server: Server {
                    name: Some(DAEMON_NAME.into()),
                    port: self.data.local_port,
                    ip: self.data.local_ip_str.clone().into(),
                },
                queue: queue_id.map(|id| Queue {
                    id: format!("{:x}", id),
                }),
                protocol: Protocol { version: 1 },
            },
            envelope: self.data.mail_from.as_ref().map(|from| Envelope {
                from: Address {
                    address: from.address_lcase.clone(),
                    parameters: None,
                },
                to: self
                    .data
                    .rcpt_to
                    .iter()
                    .map(|to| Address {
                        address: to.address_lcase.clone(),
                        parameters: None,
                    })
                    .collect(),
            }),
            message: message.map(|message| {
                build_hook_message(message, omit_body)
            }),
        };

        let size = if omit_body {
            0
        } else {
            message.map_or(0, |message| message.raw_message().len())
        };
        let mut payload = Vec::with_capacity(size + (size / 8) + 1024);
        serde_json::to_writer(&mut payload, &request)
            .map_err(|err| format!("Failed to serialize Hook request: {}", err))?;
        Ok(payload)
    }
}

pub(crate) fn build_hook_message<'x>(
    message: &'x AuthenticatedMessage<'x>,
    omit_body: bool,
) -> Message<'x> {
    if omit_body {
        Message {
            headers: message
                .headers()
                .iter()
                .filter(|(name, _)| is_sender_header(name))
                .map(|(k, v)| (String::from_utf8_lossy(k.trim_ascii()), String::from_utf8_lossy(v)))
                .collect(),
            server_headers: Vec::new(),
            contents: Cow::Borrowed(""),
            size: message.raw_message().len(),
        }
    } else {
        Message {
            headers: message
                .headers()
                .iter()
                .map(|(k, v)| (String::from_utf8_lossy(k), String::from_utf8_lossy(v)))
                .collect(),
            server_headers: Vec::new(),
            contents: String::from_utf8_lossy(message.raw_body()),
            size: message.raw_message().len(),
        }
    }
}

fn is_sender_header(name: &[u8]) -> bool {
    let name = name.trim_ascii();
    name.eq_ignore_ascii_case(b"from") || name.eq_ignore_ascii_case(b"sender")
}

fn flatten_parameters(parameters: AHashMap<String, Option<String>>) -> String {
    let mut arguments = String::new();
    for (key, value) in parameters {
        if !arguments.is_empty() {
            arguments.push(' ');
        }
        arguments.push_str(key.as_str());
        if let Some(value) = value {
            arguments.push('=');
            arguments.push_str(value.as_str());
        }
    }

    arguments
}

#[cfg(test)]
mod tests {
    use super::{SESAME_OMIT_BODY_HEADER, build_hook_message, hook_omits_body_with_env};
    use mail_auth::AuthenticatedMessage;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn omit_body_excludes_raw_body_and_headers_while_keeping_exact_size() {
        let raw = b"From: sender@example.test\r\nSubject: Secret Subject\r\n\r\nTop secret email body content!\r\n";
        let parsed = AuthenticatedMessage::parse(raw).expect("parse test email");

        let omitted = build_hook_message(&parsed, true);
        let serialized = serde_json::to_string(&omitted).expect("serialize omitted message");
        assert_eq!(omitted.size, raw.len());
        assert_eq!(omitted.headers.len(), 1);
        assert_eq!(omitted.headers[0].0, "From");
        assert!(omitted.headers[0].1.contains("sender@example.test"));
        assert!(omitted.contents.is_empty());
        assert!(!serialized.contains("Top secret email body"));
        assert!(!serialized.contains("Secret Subject"));

        let full = build_hook_message(&parsed, false);
        assert_eq!(full.size, raw.len());
        assert!(!full.headers.is_empty());
        assert!(full.contents.contains("Top secret email body"));
    }

    #[test]
    fn omit_body_keeps_every_sender_header_and_nothing_else() {
        let raw = b"Subject: Quarterly numbers\r\nfrom: \"Ada\" <ada@example.test>\r\nTo: grace@example.test\r\nSENDER: assistant@example.test\r\nReply-To: other@example.test\r\nFrom: second@example.test\r\nFrom : spaced@example.test\r\n\r\nBody\r\n";
        let parsed = AuthenticatedMessage::parse(raw).expect("parse test email");
        let omitted = build_hook_message(&parsed, true);
        let names: Vec<String> = omitted
            .headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        assert_eq!(names, vec!["from", "sender", "from", "from"]);
        let serialized = serde_json::to_string(&omitted).expect("serialize omitted message");
        assert!(serialized.contains("ada@example.test"));
        assert!(serialized.contains("assistant@example.test"));
        assert!(serialized.contains("second@example.test"));
        assert!(serialized.contains("spaced@example.test"));
        assert!(!serialized.contains("Quarterly numbers"));
        assert!(!serialized.contains("grace@example.test"));
        assert!(!serialized.contains("other@example.test"));
        assert!(!serialized.contains("Body"));
    }

    #[test]
    fn omit_body_env_floor_cannot_be_overridden_by_false_header() {
        let mut headers = HeaderMap::new();
        headers.insert(SESAME_OMIT_BODY_HEADER, HeaderValue::from_static("false"));
        assert!(hook_omits_body_with_env(&headers, true));
        assert!(!hook_omits_body_with_env(&headers, false));

        headers.append(SESAME_OMIT_BODY_HEADER, HeaderValue::from_static("true"));
        assert!(hook_omits_body_with_env(&headers, false));
    }
}

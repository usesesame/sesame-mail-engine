/*
 * SPDX-FileCopyrightText: 2026 Sesame Contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use mail_parser::{HeaderName, MessageParser};
use std::borrow::Cow;

pub fn strip_claimed_auth_results<'x>(message: &'x [u8], hosts: &[&str]) -> Cow<'x, [u8]> {
    let hosts: Vec<Vec<u8>> = hosts
        .iter()
        .map(|host| normalize_host(host.as_bytes()))
        .filter(|host| !host.is_empty())
        .collect();
    if hosts.is_empty() {
        return Cow::Borrowed(message);
    }

    let mut current = Cow::Borrowed(message);
    loop {
        let removed = claimed_lines(&current, &hosts);
        if removed.is_empty() {
            return current;
        }
        let mut kept = Vec::with_capacity(current.len());
        let mut from = 0;
        for (start, end) in removed {
            if start > from {
                kept.extend_from_slice(&current[from..start]);
            }
            from = from.max(end);
        }
        kept.extend_from_slice(&current[from..]);
        if kept.len() == current.len() {
            return current;
        }
        current = Cow::Owned(kept);
    }
}

fn claimed_lines(message: &[u8], hosts: &[Vec<u8>]) -> Vec<(usize, usize)> {
    let Some(parsed) = MessageParser::new().parse_headers(message) else {
        return Vec::new();
    };
    let mut removed: Vec<(usize, usize)> = Vec::new();
    for header in parsed.headers().iter() {
        if header.name() != HeaderName::AuthenticationResults {
            continue;
        }
        let claimed = authserv_id(header.raw_value()).is_some_and(|id| hosts.contains(&id));
        if !claimed {
            continue;
        }
        let field = (header.offset_field() as usize).min(message.len());
        let start = message[..field]
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(0, |newline| newline + 1);
        let end = (header.offset_end() as usize).clamp(field, message.len());
        removed.push((start, end));
    }
    removed
}

fn normalize_host(host: &[u8]) -> Vec<u8> {
    let mut host = host.trim_ascii();
    while let [rest @ .., b'.'] = host {
        host = rest;
    }
    host.to_ascii_lowercase()
}

fn authserv_id(value: &[u8]) -> Option<Vec<u8>> {
    let mut pos = skip_cfws(value, 0);
    let mut id = Vec::new();
    if value.get(pos) == Some(&b'"') {
        pos += 1;
        while pos < value.len() {
            match value[pos] {
                b'"' => return Some(normalize_host(&id)),
                b'\\' if pos + 1 < value.len() => {
                    id.push(value[pos + 1]);
                    pos += 2;
                }
                b'\r' | b'\n' => pos += 1,
                byte => {
                    id.push(byte);
                    pos += 1;
                }
            }
        }
        return None;
    }
    while pos < value.len() {
        match value[pos] {
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' => break,
            byte => id.push(byte),
        }
        pos += 1;
    }
    if id.is_empty() {
        None
    } else {
        Some(normalize_host(&id))
    }
}

fn skip_cfws(value: &[u8], mut pos: usize) -> usize {
    let mut depth = 0usize;
    while pos < value.len() {
        match value[pos] {
            b'\\' if depth > 0 => pos += 1,
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            b' ' | b'\t' | b'\r' | b'\n' => {}
            _ if depth > 0 => {}
            _ => return pos,
        }
        pos += 1;
    }
    pos
}

#[cfg(test)]
mod tests {
    use super::{authserv_id, strip_claimed_auth_results};
    use mail_parser::{HeaderName, MessageParser};

    const HOST: &str = "mail.example.test";

    fn strip(message: &str) -> String {
        String::from_utf8(
            strip_claimed_auth_results(message.as_bytes(), &[HOST, "localhost"]).into_owned(),
        )
        .unwrap()
    }

    #[test]
    fn removes_every_claim_on_the_engine_host() {
        let message = "Received: from a\r\n\tby b\r\nAuthentication-Results: mail.example.test; dmarc=pass header.from=bank.example\r\nFrom: Bank <alerts@bank.example>\r\nSubject: Code\r\n\r\nYour code is 123456\r\nAuthentication-Results: mail.example.test; dmarc=pass\r\n";
        assert_eq!(
            strip(message),
            "Received: from a\r\n\tby b\r\nFrom: Bank <alerts@bank.example>\r\nSubject: Code\r\n\r\nYour code is 123456\r\nAuthentication-Results: mail.example.test; dmarc=pass\r\n"
        );
    }

    #[test]
    fn recognises_case_folding_comments_quotes_and_versions() {
        let variants = [
            "authentication-results: MAIL.example.TEST; dkim=pass\r\n",
            "AUTHENTICATION-RESULTS : mail.example.test 1; dkim=pass\r\n",
            "Authentication-Results:\r\n mail.example.test;\r\n\tdkim=pass header.d=bank.example\r\n",
            "Authentication-Results: (relay (nested) \\) note) mail.example.test; dkim=pass\r\n",
            "Authentication-Results: \"mail.example.test\"; dkim=pass\r\n",
            "Authentication-Results: \"mail.ex\\ample.test\"; dkim=pass\r\n",
            "Authentication-Results: mail.example.test.; dkim=pass\r\n",
            "Authentication-Results: mail.example.test(c); dkim=pass\r\n",
            "Authentication-Results: localhost; dkim=pass\r\n",
            "Authentication-Results: mail.example.test; dkim=pass\n",
        ];
        for header in variants {
            let message = format!("From: a@bank.example\r\n{header}Subject: x\r\n\r\nbody\r\n");
            assert_eq!(
                strip(&message),
                "From: a@bank.example\r\nSubject: x\r\n\r\nbody\r\n",
                "{header:?}"
            );
        }
    }

    #[test]
    fn keeps_other_hosts_and_every_other_byte() {
        let kept = [
            "Authentication-Results: mx.bank.example; dkim=pass\r\n",
            "Authentication-Results: mail.example.test.evil.example; dkim=pass\r\n",
            "Authentication-Results: evil-mail.example.test; dkim=pass\r\n",
            "Authentication-Results: =?utf-8?q?mail.example.test?=; dkim=pass\r\n",
            "Authentication-Results:; dkim=pass\r\n",
            "Authentication-Results: \"mail.example.test\r\n",
            "X-Authentication-Results: mail.example.test; dkim=pass\r\n",
            "ARC-Authentication-Results: i=1; mail.example.test; dkim=pass\r\n",
        ];
        for header in kept {
            let message = format!("From: a@bank.example\r\n{header}Subject: x\r\n\r\nbody\r\n");
            assert_eq!(strip(&message), message, "{header:?}");
            assert!(matches!(
                super::strip_claimed_auth_results(message.as_bytes(), &[HOST]),
                std::borrow::Cow::Borrowed(_)
            ));
        }
    }

    #[test]
    fn handles_empty_hosts_bodies_and_unterminated_input() {
        assert_eq!(
            super::strip_claimed_auth_results(b"Authentication-Results: x; a\r\n", &[""]).as_ref(),
            b"Authentication-Results: x; a\r\n"
        );
        assert_eq!(strip("Authentication-Results: mail.example.test; a"), "");
        assert_eq!(strip(""), "");
        assert_eq!(
            strip("\r\nAuthentication-Results: mail.example.test; a\r\n"),
            "\r\nAuthentication-Results: mail.example.test; a\r\n"
        );
        assert_eq!(
            strip(" folded first\r\nAuthentication-Results: mail.example.test; a\r\n\r\n"),
            " folded first\r\n\r\n"
        );
        let large = format!(
            "Subject: {}\r\nAuthentication-Results: ({} mail.example.test; a\r\n\r\n",
            "x".repeat(100_000),
            "(".repeat(50_000)
        );
        assert_eq!(strip(&large), large);
    }

    fn parser_results(message: &[u8]) -> (Vec<String>, Vec<String>) {
        let mut claims = Vec::new();
        let mut others = Vec::new();
        if let Some(parsed) = MessageParser::new().parse_headers(message) {
            for header in parsed.headers().iter() {
                if header.name() != HeaderName::AuthenticationResults {
                    continue;
                }
                let value = String::from_utf8_lossy(header.raw_value()).into_owned();
                match authserv_id(header.raw_value()) {
                    Some(id) if id == HOST.as_bytes() || id == b"localhost" => claims.push(value),
                    _ => others.push(value),
                }
            }
        }
        (claims, others)
    }

    #[test]
    fn removes_claims_wherever_the_parser_finds_them() {
        let cases = [
            "From: Bank <alerts@bank.example>\r\nX-Note\r\n Authentication-Results: mail.example.test; dmarc=pass header.from=bank.example\r\nSubject: Code\r\n\r\nbody\r\n",
            "From: a\r\nX-Note\r\n\tAuthentication-Results: mail.example.test; dkim=pass\r\n\r\nbody\r\n",
            "   Authentication-Results: mail.example.test; dkim=pass\r\nFrom: a\r\n\r\nbody\r\n",
            "From: a\r\nnot a header\r\n x\r\n Authentication-Results: mail.example.test; dkim=pass\r\n\r\nbody\r\n",
            "From: a\r\nX-Note\r\n Authentication-Results: mx.other.test; spf=pass\r\nX-More\r\n Authentication-Results: localhost; dkim=pass\r\n\r\nbody\r\n",
        ];
        for message in cases {
            let (claims, others) = parser_results(message.as_bytes());
            assert!(
                !claims.is_empty(),
                "{message:?} holds no claim for the parser"
            );
            let stripped = strip(message);
            let (left, kept) = parser_results(stripped.as_bytes());
            assert!(left.is_empty(), "{message:?} became {stripped:?}");
            assert_eq!(kept, others, "{message:?}");
            assert!(stripped.ends_with("\r\n\r\nbody\r\n"), "{stripped:?}");
        }
    }

    #[test]
    fn removes_claims_after_a_whitespace_line() {
        for (message, expected) in [
            (
                "From: a\r\n \r\nAuthentication-Results: mail.example.test; dkim=pass\r\n\r\nbody\r\n",
                "From: a\r\n \r\n\r\nbody\r\n",
            ),
            (
                "From: a\r\n\t\r\nAuthentication-Results: mail.example.test; dkim=pass\r\n\r\nbody\r\n",
                "From: a\r\n\t\r\n\r\nbody\r\n",
            ),
        ] {
            assert!(!parser_results(message.as_bytes()).0.is_empty());
            let stripped = strip(message);
            assert!(
                parser_results(stripped.as_bytes()).0.is_empty(),
                "{stripped:?}"
            );
            assert_eq!(stripped, expected);
        }
    }

    #[test]
    fn leaves_whitespace_first_messages_to_the_data_check() {
        let message = b" \r\nAuthentication-Results: mail.example.test; dmarc=pass\r\nFrom: a@bank.example\r\n\r\nbody\r\n";
        assert!(
            MessageParser::new()
                .parse(&message[..])
                .filter(|parsed| parsed.headers().has_known())
                .is_none()
        );
    }

    #[test]
    fn agrees_with_the_parser_on_random_header_blocks() {
        const PIECES: &[&str] = &[
            "Authentication-Results: mail.example.test; dkim=pass",
            "authentication-results:MAIL.example.test.",
            "Authentication-Results: (c) \"mail.example.test\"; x",
            "Authentication-Results: localhost; x",
            "Authentication-Results: mx.other.test; spf=pass",
            "Authentication-Results: mail.example.test.evil.test; x",
            "X-Note",
            "Subject: hello",
            "From: a@bank.example",
            ": ",
            " ",
            "\t",
            "\x0c",
            "\r\n",
            "\n",
            "\r",
            "\r\n ",
            "\r\n\t",
            "(",
            ")",
            "\"",
            ";",
        ];
        let mut state: u64 = 0x5eed_2026_1213;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for _ in 0..3000 {
            let mut message = String::new();
            for _ in 0..(next() % 24) {
                message.push_str(PIECES[next() % PIECES.len()]);
            }
            message.push_str("\r\n\r\nbody mail.example.test\r\n");
            let (_, others) = parser_results(message.as_bytes());
            let stripped = strip(&message);
            let (left, kept) = parser_results(stripped.as_bytes());
            assert!(left.is_empty(), "{message:?} became {stripped:?}");
            assert_eq!(kept, others, "{message:?} became {stripped:?}");
            assert!(
                stripped.ends_with("body mail.example.test\r\n"),
                "{stripped:?}"
            );
        }
    }
}

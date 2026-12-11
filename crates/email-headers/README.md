# email-headers

[![Crates.io](https://img.shields.io/crates/v/email-headers)](https://crates.io/crates/email-headers)
[![docs.rs](https://img.shields.io/docsrs/email-headers)](https://docs.rs/email-headers)
[![CI](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-orange)](https://github.com/Bardo-DE/email-rs#minimum-supported-rust-version-msrv)

What an email's header block says, read from a message you have already parsed with
[`mail-parser`](https://crates.io/crates/mail-parser) (re-exported): `Authentication-Results`
(RFC 8601), `List-Unsubscribe`, `List-Post` and `List-Id` (RFC 2369, 8058, 2919), read-receipt
requests (RFC 8098), `mailto:` links (RFC 6068), raw 8-bit headers in a legacy charset, and
setting a message's `Date` (RFC 5322 §3.6.1, §3.6.6). It has no I/O and does not panic on any
input: an unsubscribe link is reported and never fetched, a receipt is asked for and never sent,
and every read is bounded by a `Limits` value.

```sh
cargo add email-headers
```

```toml
[dependencies]
email-headers = "0.1"
```

```rust
use email_headers::mail_parser::MessageParser;
use email_headers::{
    AuthResult, AuthenticationResults, Limits, ListHeaders, Trusted, Unsubscribe,
};

fn main() {
    let raw = b"Authentication-Results: mx.example.test; dkim=pass header.d=news.test;\r\n \
                dmarc=pass header.from=news.test\r\n\
                From: News <hello@news.test>\r\n\
                List-Unsubscribe: <https://news.test/u/1>, <mailto:leave@news.test>\r\n\
                List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
                \r\n\
                body\r\n";
    let message = MessageParser::new().parse(raw).unwrap();
    let headers = message.root().headers();
    let limits = Limits::default();

    // Believe only the field the receiving provider wrote.
    let trusted = Trusted::authserv_ids(["example.test"]);
    let results = AuthenticationResults::from_headers(headers, &trusted, &limits).unwrap();
    assert_eq!(results.dkim.as_ref().unwrap().result, AuthResult::Pass);
    assert!(results.dmarc_passed_for("news.test"));

    // The ways out of a list: a page is shown, never fetched.
    let list = ListHeaders::from_headers(headers, &limits);
    assert!(matches!(list.preferred(), Some(Unsubscribe::OneClick { .. })));
}
```

Each reader takes the caller's own parse and reads every field from its raw bytes, so the
parser's configuration cannot change what is read. For `Authentication-Results` that is a
security property: an encoded word in a comment never becomes `; dkim=pass`.

## Features

None.

## Minimum supported Rust version

1.98.

## License

MIT or Apache-2.0, at your option.

## Documentation

Everything else (the standards table, what is not supported and why, every limit and its
default, the defaults and the reasons for them) is on [docs.rs](https://docs.rs/email-headers).

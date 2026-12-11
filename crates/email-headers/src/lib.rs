//! What a message's header block says, read from a message you have already parsed.
//!
//! This crate answers the questions a mail client asks of headers: did the receiving server
//! vouch for the sender ([`AuthenticationResults`]), how does the message let a reader leave
//! its list ([`ListHeaders`]), does it ask for a read receipt ([`ReceiptRequest`]), what does a
//! `mailto:` link ask for ([`MailtoUri`]). It also repairs header fields written in a legacy
//! 8-bit charset before a parse ([`decode_headers`]) and sets a message's `Date`
//! ([`date::replace`]). Every reader returns plain values; the caller decides what to do with
//! them.
//!
//! # Design
//!
//! - **No I/O.** Nothing here opens a socket, reads a file, sends a message or resolves a name.
//!   An unsubscribe link is reported, never fetched; a receipt is asked for, never sent.
//! - **No unsafe code, and no panic on any input.** Every byte reaching this crate came from a
//!   stranger. The crate denies `unwrap`, `expect`, `panic!` and slice indexing outside tests.
//! - **Bounded work.** [`Limits`] bounds what is read (see "Untrusted input" below). Where a
//!   bound is hit, a reader stops or refuses; none grows with a hostile header.
//! - **Refuses rather than guesses.** A URI that is not `https:` is not a one-click target, and
//!   neither is one when the message could mean two (a second `List-Unsubscribe` field, a second
//!   `https:` URI). A `mailto:` address that could write a second header is dropped, and a list
//!   `mailto:` that names more than one address is refused. An `Authentication-Results` field
//!   nobody trusted is not read at all, and two results of one method that disagree are none.
//! - **One parse, read as written.** The caller parses the message once with [`mail_parser`]
//!   (re-exported here) and hands the readers its [`Headers`](mail_parser::Headers) or
//!   [`MessageRef`](mail_parser::MessageRef). A reader does not use the parser's decoded value
//!   of a field. It reads the field's raw bytes ([`Header::raw_value`](mail_parser::Header::raw_value))
//!   and applies the grammar of that field itself, so the
//!   [`HeaderForm`](mail_parser::HeaderForm) the caller configured for a field cannot change the
//!   answer. This matters most for `Authentication-Results`: under
//!   [`HeaderForm::Text`](mail_parser::HeaderForm::Text) an RFC 2047 encoded word inside a
//!   comment decodes to plain text, and one that decoded to `; dkim=pass` would write a result
//!   the server never wrote. Reading the raw bytes, it stays a comment. The same holds for the
//!   `List-*` URI lists, where a decoded word could write an angle bracket.
//!
//!   A field the parser was told to ignore ([`HeaderForm::Ignore`](mail_parser::HeaderForm::Ignore))
//!   is kept by `mail_parser` with an empty parsed value and its offsets, so its raw value is
//!   still there and is read just the same. Only `Content-Type`, which mail-parser always
//!   parses as a content type, is read from its parsed form (to tell a disposition
//!   notification from a message).
//!
//!   The one step that comes before a parse is [`decode_headers`], which repairs raw 8-bit
//!   headers in bytes a parser would otherwise turn into U+FFFD. It is the caller's to run,
//!   once, before it parses.
//!
//! # Getting started
//!
//! Authentication results and list headers, from one parse:
//!
//! ```
//! use email_headers::mail_parser::MessageParser;
//! use email_headers::{
//!     AuthResult, AuthenticationResults, Limits, ListHeaders, Trusted, Unsubscribe,
//! };
//!
//! let raw = b"Authentication-Results: mx.example.test; dkim=pass header.d=news.test;\r\n \
//!             dmarc=pass header.from=news.test\r\n\
//!             From: News <hello@news.test>\r\n\
//!             List-Unsubscribe: <https://news.test/u/1>, <mailto:leave@news.test>\r\n\
//!             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
//!             \r\n\
//!             body\r\n";
//! let message = MessageParser::new().parse(raw).unwrap();
//! let headers = message.root().headers();
//! let limits = Limits::default();
//!
//! // Believe only the field the receiving provider wrote.
//! let trusted = Trusted::authserv_ids(["example.test"]);
//! let results = AuthenticationResults::from_headers(headers, &trusted, &limits).unwrap();
//! assert_eq!(results.dkim.as_ref().unwrap().result, AuthResult::Pass);
//! assert!(results.dmarc_passed_for("news.test"));
//!
//! // The ways out of a list: a page is shown, never fetched.
//! let list = ListHeaders::from_headers(headers, &limits);
//! assert!(matches!(list.preferred(), Some(Unsubscribe::OneClick { .. })));
//! ```
//!
//! A read-receipt request, from the same kind of parse:
//!
//! ```
//! use email_headers::mail_parser::MessageParser;
//! use email_headers::{Limits, ReceiptRequest, ReturnPathCheck};
//!
//! let raw = b"Return-Path: <bounce@example.test>\r\n\
//!             Disposition-Notification-To: Ada <ada@example.test>\r\n\r\nbody";
//! let message = MessageParser::new().parse(raw).unwrap();
//! let ask = ReceiptRequest::from_message(message.root(), &Limits::default()).unwrap();
//! assert_eq!(ask.notify_to[0].address, "ada@example.test");
//! assert_eq!(ask.return_path, ReturnPathCheck::Agrees);
//! ```
//!
//! A `mailto:` link:
//!
//! ```
//! use email_headers::MailtoUri;
//!
//! let uri: MailtoUri = "mailto:ada@example.test?subject=Hello%20there".parse().unwrap();
//! assert_eq!(uri.to, ["ada@example.test"]);
//! assert_eq!(uri.subject, "Hello there");
//! ```
//!
//! Repairing a legacy-charset message before the parse, and setting its `Date` before it is sent:
//!
//! ```
//! use email_headers::mail_parser::MessageParser;
//! use email_headers::{Limits, decode_headers};
//! use std::time::{Duration, UNIX_EPOCH};
//!
//! let raw = b"Subject: caf\xe9\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nbody";
//! let repaired = decode_headers(raw, &Limits::default());
//! // `None` means every field was already UTF-8: parse the original.
//! let bytes = repaired.as_deref().unwrap_or(raw);
//! let message = MessageParser::new().parse(bytes).unwrap();
//! assert_eq!(message.subject(), Some("café"));
//!
//! let at = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
//! let out = email_headers::date::replace(b"Date: old\r\nSubject: hi\r\n\r\nbody", at);
//! assert_eq!(out, b"Date: Mon, 21 Sep 2026 14:13:20 +0000\r\nSubject: hi\r\n\r\nbody");
//! ```
//!
//! # Standards
//!
//! | Specification | What this crate does with it | Status |
//! | --- | --- | --- |
//! | [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601) §2.2, §2.5, §2.7 | Reads one `Authentication-Results` field: authserv-id (a host name of LDH labels), `authres-version` (only 1), the SPF, DKIM and DMARC results and the domain each was about, result words (with SPF's older `hardfail`). Comments and folding are removed first; white space around `=` is accepted after the method only, not in `ptype.property=value`. Two SPF or two DMARC results about the same property that differ are none (an `smtp.mailfrom` result and an `smtp.helo` result may differ; the `smtp.mailfrom` one is reported). | partial: other methods and properties (`reason`, `policy.*`, ...) are skipped |
//! | [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601) §5, §7.1 | The trust rule: a field is read only when its authserv-id is one the caller names ([`Trusted`]), as a domain or exactly; the topmost such field only. [`Trusted::Unverified`] reads the topmost field with nothing verified, and the result says so ([`AuthenticationResults::basis`]). | implemented |
//! | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376), [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) | Only the results a server reports in `Authentication-Results`, and the DMARC alignment fact `header.from` against the `From` domain ([`AuthenticationResults::dmarc_passed_for`], [`AuthenticationResults::dmarc_passes`]); no single `From` means no domain. | partial: nothing is verified here |
//! | [RFC 2369](https://www.rfc-editor.org/rfc/rfc2369) §3.2, §3.4 | `List-Unsubscribe` and `List-Post`: bracketed URI lists (and one bare URI), `mailto:` with exactly one address ([`ListMailto`]), `https:`, `http:` (no credentials); `NO` for `List-Post`. | partial: `List-Help`, `-Subscribe`, `-Owner`, `-Archive` are not read |
//! | [RFC 2919](https://www.rfc-editor.org/rfc/rfc2919) §2 | `List-Id`: description (RFC 2047 decoded, controls removed) and id (a dot-atom). | implemented |
//! | [RFC 8058](https://www.rfc-editor.org/rfc/rfc8058) §3.1, §3.2 | One-click unsubscribe is offered only when there is exactly one `List-Unsubscribe` field with exactly one `https:` URI and exactly one `List-Unsubscribe-Post` field whose value is exactly `List-Unsubscribe=One-Click`; otherwise the URIs are pages. Sending the `POST` (no cookies, no redirects, no credentials), and checking that a valid DKIM signature covers both fields first, are the caller's. | implemented (the reading side) |
//! | [RFC 8098](https://www.rfc-editor.org/rfc/rfc8098) §2, §2.1, §3 | `Disposition-Notification-To` addresses, the comparison with `Return-Path`, no request for a disposition notification itself. | partial: the request only, no receipt is built or answered |
//! | [RFC 6068](https://www.rfc-editor.org/rfc/rfc6068) §2, §3, §7 | `mailto:` URIs: path and `to`, `cc`, `bcc`, `subject`, `body`; percent-decoding. | partial: every other header field is dropped on purpose |
//! | [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) §2.2.3, §3.2.2, §3.6.1, §3.6.6 | Folding and comments; `Date` and `Resent-Date` rewriting in [`date::replace`]. | implemented, for those rules only |
//! | [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047) | Decoded only in the description of `List-Id` (by [`mail_parser`]); never in a URI list or `Authentication-Results`. | partial, on purpose |
//! | [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532) | Context for [`decode_headers`]: raw UTF-8 headers are left alone, and only fields that are not UTF-8 are repaired. | context; not a parser of it |
//!
//! ## Not supported, and why
//!
//! - **Verifying SPF, DKIM or DMARC.** This crate reads what a receiving server wrote down. It
//!   does not look up DNS or check a signature, and an `Authentication-Results` field nobody
//!   trusted is ignored.
//! - **Making the HTTPS request of a one-click unsubscribe, or fetching a page.** Belongs to the
//!   caller. A program that `POST`s to a sender's URL should refuse private, loopback and
//!   link-local addresses itself, since the URL came from a stranger, and (RFC 8058 §3.2) send
//!   no cookies or credentials and follow no redirects.
//! - **Checking that a DKIM signature covers `List-Unsubscribe` and `List-Unsubscribe-Post`.**
//!   RFC 8058 §3.1 and §3.2 make that the condition for the `POST`; it needs the signature, which
//!   this crate does not read. [`AuthenticationResults`] only says what the server reported.
//! - **The `BIMI-Selector` header.** Not read here; the `bimi` crate takes the TXT strings of
//!   whichever selector name the caller looked up.
//! - **Sending a message-disposition notification, or answering one.** RFC 8098 §3 says a
//!   disposition notification is never answered; the crate reports no request for one, and sends
//!   nothing.
//! - **Setting `cc`/`bcc`, or a second recipient, from an unsubscribe or list-post `mailto:`.**
//!   `cc` and `bcc` are dropped, and a link naming more than one address is refused: leaving a
//!   list is a message to the list's software.
//! - **Making a `mailto:` link's text safe to show.** A subject or body may hold bidirectional
//!   control characters; they are kept as written, and a program that displays them isolates or
//!   strips them. The fragment of a `mailto:` (RFC 6068 has none) is dropped.
//! - **Header fields of a `mailto:` link other than `to`, `cc`, `bcc`, `subject` and `body`.** A
//!   link written by a stranger must not set `From`, `In-Reply-To` or a file to attach.
//! - **Decoding a MIME part's body.** This crate is about the header block only.
//! - **RFC 2047 in a URI.** An encoded word that decoded to `<` or `>` would write a link the
//!   sender never bracketed.
//! - **Signing.** [`date::replace`] changes a field a DKIM signature covers: sign after it.
//!
//! # Untrusted input
//!
//! Each bound is a field of [`Limits`]; build one from [`Limits::default`] with the `with_`
//! setters. A [`Limit`] names the two that make a function fail; the others stop a reader silently.
//!
//! | Limit | Default | Bounds | When hit |
//! | --- | --- | --- | --- |
//! | [`max_headers`](Limits::max_headers) | 1 MiB | header bytes [`decode_headers`] repairs | the block is cut at the last whole line within it; the rest is copied unrepaired. No error. |
//! | [`max_uris`](Limits::max_uris) | 32 | URIs read from `List-Unsubscribe` and from `List-Post`, each counted over all its fields together | the rest are ignored, and a `List-Unsubscribe` cut off this way is never one-click (a hidden `https:` URI would make the target ambiguous). No error. |
//! | [`max_uri`](Limits::max_uri) | 16 KiB | the length of a list URI, of a `mailto:` URI as written (scheme included), of an [`HttpsUrl`] | a list URI is skipped; [`MailtoUri::parse`] and [`HttpsUrl::parse`] return [`ErrorKind::LimitExceeded`] with [`Limit::Uri`]. |
//! | [`max_recipients`](Limits::max_recipients) | 100 | `to`, `cc` and `bcc` of one `mailto:` together | [`ErrorKind::LimitExceeded`] with [`Limit::Recipients`]; in a list header the URI is dropped. |
//! | [`max_auth_fields`](Limits::max_auth_fields) | 8 | `Authentication-Results` fields looked at, topmost first | later fields are not looked at, so a trusted field below them is not found: `None`. |
//! | [`max_notify_to`](Limits::max_notify_to) | 4 | distinct addresses in `Disposition-Notification-To` | read as no request: [`ReceiptRequest::from_message`] returns `None`. |
//! | [`max_charset_probe`](Limits::max_charset_probe) | 64 KiB | bytes the charset detector is shown, and the start of the message the declared charset and sender domain are read from | the rest is not shown to it. The result is still a decode, only a less informed guess. |
//!
//! Only [`Limit::Uri`] and [`Limit::Recipients`] are reported in an error, and so they are all
//! [`Limit`] has; the other bounds never fail a call.
//!
//! Time is linear in the bytes read, with these exceptions: de-duplicating the URIs of a list
//! header is quadratic in their number, at most [`Limits::max_uris`]. Memory is a small constant
//! multiple of the bytes read. [`decode_headers`] allocates a copy of the message, and a legacy
//! charset can take up to three bytes of UTF-8 for one byte of input in the repaired fields.
//! [`date::replace`] takes no limit: it copies the whole message once and reads only the header
//! block. The caller bounds the size of the message it passes it.
//!
//! The readers that take a parsed view ([`ListHeaders`], [`AuthenticationResults`],
//! [`ReceiptRequest`]) work on what the caller's parser kept, so the caller's parser bounds how
//! much header there is to see.
//!
//! No function here panics on any input.
//!
//! # Defaults and why
//!
//! - **[`Trusted::Unverified`] reads the topmost field, whatever it names, and verifies
//!   nothing.** It is for a caller that does not know its receiving provider and only shows a
//!   hint. A receiving server prepends its field, so the topmost is the nearest to the reader;
//!   a message that came straight from a sender who wrote the field gets that sender's word.
//!   [`AuthenticationResults::basis`] records it. Use [`Trusted::authserv_ids`] (the provider's
//!   domains) or [`Trusted::exact_authserv_ids`] (its exact names) when you can name the
//!   provider; an authserv-id that is no host name is never trusted.
//! - **Two differing SPF results about the same property, or two differing DMARC results, in
//!   the trusted field are none.** Which holds cannot be known, so the answer is never a pass.
//!   An SPF result about `smtp.mailfrom` and one about `smtp.helo` are about different things
//!   (RFC 8601 §2.7.2) and may differ: the `smtp.mailfrom` result is the one reported. DKIM keeps every result
//!   in `dkim_results`; its primary result is the first pass if there is one (several
//!   signatures are normal), else the first.
//! - **A read-receipt request to more than four addresses is no request.** The RFC sets no
//!   bound; a request that names a crowd is a way to make one message mail many strangers.
//!   [`Limits::with_max_notify_to`] changes it.
//! - **One-click is `https:` only, with a host and no credentials.** RFC 8058 requires HTTPS and
//!   forbids credentials in the request; a plain `http:` link is only ever a page.
//! - **One-click needs exactly one of everything.** One `List-Unsubscribe` field, one `https:`
//!   URI in it (RFC 8058 §3.1 asks for exactly one target), one `List-Unsubscribe-Post` field
//!   with exactly the one-click value. Anything else leaves the `https:` URIs as pages.
//! - **A list `mailto:` names one address.** A link with several (in its path or in `to=`) is
//!   refused, not cut to the first. A bare `List-Unsubscribe` without angle brackets is one URI,
//!   not a comma-separated list.
//! - **A message with two `From` fields, or a `From` of several mailboxes, has no `From`
//!   domain**, so no DMARC pass is tied to it.
//! - **`List-Id` with several fields reads the first**, and only a dot-atom id is an id.
//! - **`mailto:` addresses are checked for injection, not deliverability.** A name with
//!   whitespace, a control character or `< > , ;` is dropped, so it cannot become a second
//!   header or recipient once written into a message.
//! - **`Date` is written in UTC, to the second.** A time before 1970 or after year 9999 is
//!   clamped, never wrong.
//! - **Charset repair prefers what the message says about itself**, then a detector's guess.
//!   UTF-8 and US-ASCII declarations are not trusted for a field already known not to be UTF-8.
//!
//! # Crate features
//!
//! None. The crate has no cargo features. `mail_parser` (with `full_encoding`, without which
//! multi-byte charsets in encoded words would decode as UTF-8 and be lost) and `http` are public
//! dependencies, re-exported as [`mail_parser`] and [`http`].
#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

mod authres;
mod charset;
pub mod date;
mod error;
mod header;
mod https_url;
mod limits;
mod list;
mod mailto;
mod receipt;
mod wire;

pub use authres::{AuthResult, AuthenticationResults, Resinfo, TrustBasis, Trusted};
pub use charset::decode_headers;
pub use error::{Error, ErrorKind, Limit, Result};
/// The URL type of [`HttpsUrl`]: [`HttpsUrl::as_uri`] gives an [`http::Uri`], and `HttpsUrl`
/// converts to and from one.
pub use http;
pub use https_url::HttpsUrl;
pub use limits::Limits;
pub use list::{ListHeaders, ListId, ONE_CLICK, Unsubscribe};
/// The parser whose views the readers of this crate take: parse a message once with this
/// version's [`MessageParser`](mail_parser::MessageParser), then hand its
/// [`Headers`](mail_parser::Headers) or [`MessageRef`](mail_parser::MessageRef) to a reader.
pub use mail_parser;
pub use mailto::{ListMailto, MailtoUri};
pub use receipt::{Mailbox, ReceiptRequest, ReturnPathCheck};

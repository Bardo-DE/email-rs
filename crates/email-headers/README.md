# email-headers

What an email's header block says, with no I/O: header fields written in a legacy 8-bit charset,
`List-Unsubscribe` and `List-Post` (RFC 2369, 8058, 2919), `Authentication-Results` (RFC 8601),
read-receipt requests (RFC 8098), `mailto:` links (RFC 6068) and setting a message's `Date`
(RFC 5322 §3.6.1, §3.6.6). It is about the header block only: decoding a MIME part's body is not
here. Parse a message once with the [`mail_parser`] this crate re-exports, and hand the parsed
headers to a reader; every reader returns plain values, and nothing here opens a socket, reads a
file or sends anything.

```rust
use email_headers::mail_parser::MessageParser;
use email_headers::{
    AuthResult, AuthenticationResults, Limits, ListHeaders, Trusted, Unsubscribe,
};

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
```

## What is decided

- **Whose word it is.** An `Authentication-Results` field is plain text anyone can write.
  [`Trusted`] names which server's field to believe, by authserv-id, and every other field is
  ignored whatever it says.
- **One-click unsubscribe** is offered only for an `https:` URL with a host and no credentials
  ([`HttpsUrl`]), and only when the message says `List-Unsubscribe=One-Click`. A link that is
  only a page is reported and never fetched. The URI lists of RFC 2369 are read as written:
  an RFC 2047 encoded word is not decoded into a URI, since one that decoded to `<` or `>`
  would write a link the sender never bracketed. Only the description in `List-Id` is decoded. This crate does not make requests: a program that
  `POST`s to a sender's URL should refuse private and loopback addresses itself, since the URL
  came from a stranger.
- **`mailto:` links** keep `to`, `cc`, `bcc`, `subject` and `body` and drop every other field,
  as RFC 6068 advises. A line break in a subject becomes a space.
- **A request for a receipt** that names more than four addresses is read as no request. That
  bound is this crate's hardening, not RFC 8098's, and [`Limits`] can change it. A disposition
  notification is never answered (RFC 8098 §3).
- **`Date`.** `date::replace` sets `Date` (or a redirect's newest `Resent-Date`) to a
  `SystemTime`, written in UTC, to the second, with the message's own line ending; a time before
  1970 or after year 9999 is clamped. A message is a redirect when it has a `Resent-` field,
  wherever trace fields sit above it.
- **One parse, read as written.** A reader takes the views of the caller's own parse
  (`Headers`, `MessageRef`) and reads each field from its raw bytes, so the form the caller's
  parser was configured to give a field cannot change what is read. For `Authentication-Results`
  that is a security property: an RFC 2047 encoded word in a comment never decodes into
  `; dkim=pass`. A field the parser was told to ignore is kept by it with an empty parsed value,
  and is read all the same. Repairing a message's legacy 8-bit headers with `decode_headers` is
  the caller's step, before it parses.
- **Limits.** [`Limits`] bounds what is read: header bytes (`decode_headers`), URIs
  per field, the length of a link (also `HttpsUrl`), recipients, `Authentication-Results`
  fields, receipt addresses and the bytes the charset detector is shown. The defaults are
  generous for real mail; build one from `Limits::default()` with the `with_` setters, and read
  a bound with its getter. A [`Limit`] names each bound.
- **`HttpsUrl`** is an `http::Uri` that is `https:`, has a host and no credentials; it converts
  to and from one (`TryFrom<http::Uri>`, `From<HttpsUrl>`).

Never a panic: every byte reaching this crate came from a stranger. Errors are one [`Error`]
with a [`kind`](Error::kind) to branch on.

Licensed under MIT or Apache-2.0, at your option.

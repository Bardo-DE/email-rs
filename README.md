# email-rs

Libraries for reading, securing and showing email in Rust. Each is sans-I/O: bytes in, plain
values out, with limits on what it reads from untrusted input. Each crate is versioned and
published on its own.

| Crate | What it does |
|---|---|
| [`email-headers`](crates/email-headers) | What an email's header block says: its fields as bytes, raw 8-bit charsets, `List-Unsubscribe`, `Authentication-Results`, read-receipt requests and `mailto:` links. |
| [`email-crypto`](crates/email-crypto) | OpenPGP and S/MIME for email, and the Verified Mark Certificate check behind BIMI logos. |
| [`email-sanitize`](crates/email-sanitize) | Untrusted email HTML made safe to show: an allowlist sanitizer on ammonia and a CSS scrub that removes everything that fetches or runs. |
| [`email-quote`](crates/email-quote) | Where the quoted tail of a reply starts, in plain text and HTML, and the line that introduces it, in many languages. |
| [`bimi`](crates/bimi) | Brand Indicators for Message Identification: the BIMI DNS record, and whether a message may show its sender's logo. |

The minimum supported Rust version is 1.88.

## License

MIT or Apache-2.0, at your option.

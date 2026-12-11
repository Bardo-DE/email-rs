# email-rs

What an email client needs after the parse. [mail-parser](https://crates.io/crates/mail-parser)
turns a message into its parts; these crates say what its headers mean, whether its signature
holds, how to show its HTML safely, where the quoted reply begins, and whether its sender's
logo may be shown. Each is sans-I/O: values in, values out, with limits on what it reads from
untrusted input.

| Crate | What it does | Docs |
|---|---|---|
| [`email-headers`](crates/email-headers) | What a message's header fields mean: `Authentication-Results`, `List-Unsubscribe`, read-receipt requests, `mailto:` links, raw 8-bit legacy charsets, and rewriting `Date`. | [docs.rs](https://docs.rs/email-headers) |
| [`email-crypto`](crates/email-crypto) | OpenPGP and S/MIME for email, and the Verified Mark Certificate check behind BIMI logos. | [docs.rs](https://docs.rs/email-crypto) |
| [`email-sanitize`](crates/email-sanitize) | Untrusted email HTML made safe to show: an allowlist sanitizer on ammonia and a CSS scrub that removes everything that fetches or runs. | [docs.rs](https://docs.rs/email-sanitize) |
| [`email-quote`](crates/email-quote) | Where the quoted tail of a reply starts, in plain text and HTML, and the line that introduces it, in many languages. | [docs.rs](https://docs.rs/email-quote) |
| [`bimi`](crates/bimi) | Brand Indicators for Message Identification: the BIMI and DMARC DNS records, and whether a message may show its sender's logo. | [docs.rs](https://docs.rs/bimi) |

## How they fit together

A caller parses each message once with mail-parser, and `email-headers` and `email-crypto` read
from that parse (both re-export the `mail_parser` they take). `email-sanitize` and `email-quote` work on the HTML or text of a
body part, and `bimi` on the TXT strings of a DNS answer the caller looked up. Nothing here
opens a socket, reads a file or looks at the clock: lookups, fetching and time are the caller's.

Each crate's docs.rs page lists the standards it implements and the ones it does not, what it
does with untrusted input, and why its defaults are what they are.

The minimum supported Rust version is 1.98.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability, and for the known advisories in the
dependency tree and how they reach these crates.

## License

MIT or Apache-2.0, at your option.

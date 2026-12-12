# Changelog

All notable changes to `email-headers` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Changed

- Each dependency requirement is the oldest version that works, not the newest when 0.1.0 was written, so the crate can be built next to whatever a program has already locked or pinned. A floor is higher only for a security fix it names or for what the crate's other dependencies already require; CI builds with every floor.

## [0.1.0]

The first release.

### Added

- Readers for `Authentication-Results` (RFC 8601) under an explicit trust rule (`Trusted`: the provider's domains, its exact authserv-ids, or `Unverified`, with the basis recorded on the result in `TrustBasis`; an authserv-id must be a host name; two differing SPF results about the same property (two `smtp.mailfrom`), or two differing DMARC results, are none, while an `smtp.mailfrom` and an `smtp.helo` result may differ and the `smtp.mailfrom` one is reported; no single `From` means no `From` domain, and `dmarc_passes` asks DMARC for it), `List-Unsubscribe`, `List-Unsubscribe-Post`, `List-Post` and `List-Id` (RFC 2369, 8058, 2919; one-click only with exactly one of each field and one `https:` URI, list `mailto:` links with exactly one address as `ListMailto`, a bare `List-Unsubscribe` is one URI), and read-receipt requests (RFC 8098), each taking a message already parsed with mail-parser and reading every field's raw value.
- `mailto:` URIs (RFC 6068) read as the message they ask for, with only `to`, `cc`, `bcc`, `subject` and `body` honoured.
- Repair of raw 8-bit header fields written in a legacy charset, before parsing.
- `date::replace`, which sets `Date` (or the newest `Resent-Date`) to the moment a message is sent.
- `HttpsUrl`, an `https:` URL checked for scheme, host and credentials.
- `Limits` on every reader; no I/O, no panics on any input.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-headers-v0.1.1...HEAD
[0.1.1]: https://github.com/Bardo-DE/email-rs/compare/email-headers-v0.1.0...email-headers-v0.1.1
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-headers-v0.1.0

# Changelog

All notable changes to `email-headers` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0]

The first release.

### Added

- Readers for `Authentication-Results` (RFC 8601) under an explicit trust rule, `List-Unsubscribe`, `List-Unsubscribe-Post`, `List-Post` and `List-Id` (RFC 2369, 8058, 2919), and read-receipt requests (RFC 8098), each taking a message already parsed with mail-parser and reading every field's raw value.
- `mailto:` URIs (RFC 6068) read as the message they ask for, with only `to`, `cc`, `bcc`, `subject` and `body` honoured.
- Repair of raw 8-bit header fields written in a legacy charset, before parsing.
- `date::replace`, which sets `Date` (or the newest `Resent-Date`) to the moment a message is sent.
- `HttpsUrl`, an `https:` URL checked for scheme, host and credentials.
- `Limits` on every reader; no I/O, no panics on any input.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-headers-v0.1.0...HEAD
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-headers-v0.1.0

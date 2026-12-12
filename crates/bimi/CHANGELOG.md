# Changelog

All notable changes to `bimi` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Changed

- Each dependency requirement is the oldest version that works, not the newest when 0.1.0 was written, so the crate can be built next to whatever a program has already locked or pinned. A floor is higher only for a security fix it names or for what the crate's other dependencies already require; CI builds with every floor.

## [0.1.0]

The first release.

### Added

- BIMI assertion records (`v=BIMI1`, `l=`, `a=`; an empty `l=` is a declination) with `BimiUrl` for their URLs, and DMARC policy records (RFC 7489 §6.3), with record selection that says absent, ambiguous, invalid or a record (`Selection`).
- `enforced`: whether a domain's DMARC policy is strict enough for a logo, at the organizational and the author domain; a subdomain with several or a broken record of its own does not inherit, and a record with a malformed `sp` or `pct` earns none.
- Errors that carry no text from the record: `ErrorKind` is `Copy`.
- `Limits` on record and URL length and record count; no I/O, no panics on any input.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/bimi-v0.1.1...HEAD
[0.1.1]: https://github.com/Bardo-DE/email-rs/compare/bimi-v0.1.0...bimi-v0.1.1
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/bimi-v0.1.0

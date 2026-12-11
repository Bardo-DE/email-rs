# Changelog

All notable changes to `email-crypto` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0]

The first release.

### Added

- OpenPGP (RFC 9580, via rPGP) with PGP/MIME (RFC 3156): sign, encrypt, open, key reading, key standing (expiry, soft and hard revocation, key flags), Autocrypt 1.1 headers and gossip, Web Key Directory URLs, protected headers.
- S/MIME 4.0 (RFC 8551): sign, encrypt (AES-GCM and AES-CBC), open, certificate path validation under the caller's clock with pathLenConstraint and keyCertSign, PKCS#12 identities with a required MAC.
- The Verified Mark Certificate check behind BIMI logos (feature `vmc`).
- Messages are read from the caller's mail-parser parse; signed coverage is the part's exact bytes, and ambiguous MIME structure is refused.
- Refuses OpenPGP data without integrity protection, PKCS#12 without a MAC, and RSA keys outside `Limits::rsa_bits`.
- `Limits` on every reader; no I/O, no panics on any input; a `testing` feature with throwaway keys, outside semver.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-crypto-v0.1.0...HEAD
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-crypto-v0.1.0

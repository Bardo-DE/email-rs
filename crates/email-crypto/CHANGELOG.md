# Changelog

All notable changes to `email-crypto` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Changed

- Each dependency requirement is the oldest version that works, not the newest when 0.1.0 was written, so the crate can be built next to whatever a program has already locked or pinned. A floor is higher only for a security fix it names or for what the crate's other dependencies already require; CI builds with every floor.

## [0.1.0]

The first release.

### Added

- OpenPGP (RFC 9580, via rPGP) with PGP/MIME (RFC 3156): sign, encrypt, open, key reading, key standing (expiry, soft and hard revocation, key flags), Autocrypt 1.1 headers and gossip, Web Key Directory URLs, protected headers.
- S/MIME 4.0 (RFC 8551): sign, encrypt (AES-GCM and AES-CBC), open, certificate path validation under the caller's clock with pathLenConstraint, keyCertSign, the extended key usage of each issuer and refusal of critical extensions it does not process, PKCS#12 identities with a required MAC (PBKDF2 only). Several signers: the best verdict is the message's, and every signer's certificate must name every address of the `From`.
- The Verified Mark Certificate check behind BIMI logos (feature `vmc`), reading the logo as `image/svg+xml` or gzipped as `image/svg+xml+gzip`.
- Messages are read from the caller's mail-parser parse; signed coverage is the part's exact bytes, and ambiguous MIME structure is refused (two `Content-Type` or `From` fields, a `multipart/signed` without exactly two parts).
- Protected headers: those that name people (`From`, `Sender`, `Reply-To`, `To`, `Cc`) replace the outer ones only under a good signature whose signer names the inner `From`.
- Refuses OpenPGP data without integrity protection, PKCS#12 without a MAC, CBC inside authenticated-enveloped data, and RSA keys outside `Limits::rsa_bits` (2048 to 4096 bits; a signer past it is `Unsupported`, not forged).
- `Limits` on every reader, with private fields, getters and `with_*` setters, and a bound on the signatures and on the certificates a message carries (`max_signatures`, `max_items`) so that what a message can make a check cost is bounded; no I/O, no panics on any input, `#![forbid(unsafe_code)]`; a `testing` feature with throwaway keys, outside semver.
- One reason (`UnreadableReason::Damaged`) for every failure to decrypt once the content key is looked for, so the reason is no padding oracle. A wrapped key that does not unwrap, or is the wrong size, is rejected implicitly: a stand-in key derived from the private key and the wrapped bytes goes through the same content decryption, so the failure takes the same path to the same reason (the only timing left is the `rsa` crate's own, RUSTSEC-2023-0071).
- Designated revokers (a Revocation Key subpacket, RFC 4880 section 5.2.3.15): a key revocation by a key the key names is kept: `open` checks it against `Keys::public`, and `PublicKey::with_revokers` does it for a key to encrypt to. One that verifies revokes the key, a forged one is dropped, and one whose revoker's key is not held makes `PublicKey::revocation_unverified` true, refuses encrypting to the key, and sets `KeyStatus::revocation_unverified` on a good signature. A subkey revocation (0x28) by a designated revoker is read the same way and refuses that subkey alone. The revoker's own standing is not checked, and a Revocation Key subpacket on a version 6 key is not read (RFC 9580 forbids it there).

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-crypto-v0.1.1...HEAD
[0.1.1]: https://github.com/Bardo-DE/email-rs/compare/email-crypto-v0.1.0...email-crypto-v0.1.1
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-crypto-v0.1.0

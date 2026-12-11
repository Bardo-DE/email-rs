# Security policy

`email-crypto` and `email-sanitize` exist to handle hostile input safely, and the other crates in
this repository parse bytes from strangers too. A bug that lets crafted input panic, exhaust
memory or time past the documented limits, slip active content or network fetches past the
sanitizer, or make a signature, encryption or BIMI check say more than it should, is a security
bug.

## Supported versions

The latest release of each crate. Fixes are released as patch versions of it.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting: the **Security** tab of
<https://github.com/Bardo-DE/email-rs>, then **Report a vulnerability**. Please do not open a
public issue first. Include the crate, its version, and the smallest input that shows the
problem. You will get an answer within seven days.

## Known advisories in dependencies

These come from dependencies with no fixed release. Each is listed in `deny.toml` with its
reason, and CI fails on any other.

- **RUSTSEC-2023-0071** (`rsa` 0.9, Marvin): RSA decryption time depends on the ciphertext.
  `email-crypto` decrypts S/MIME (and OpenPGP RSA) messages with the caller's own key. A
  program that decrypts attacker-chosen ciphertexts and lets the attacker time each attempt,
  over many attempts, gives an oracle; one that decrypts a person's own mail on their own
  machine does not. No fixed `rsa` release exists yet.
- **RUSTSEC-2026-0387** (`crypto-bigint` 0.5, reached through rPGP's X448): non-constant-time
  arithmetic, with the same local-key reasoning. It goes when rPGP moves past `crypto-bigint`
  0.5.
- **RUSTSEC-2026-0620** (`curve25519-dalek` 4, reached through rPGP's X25519/Ed25519): a
  wrong result in the AVX-512 backend, which version 4 selects only when built with nightly
  Rust. Builds on stable Rust are not affected. It goes when rPGP moves to `curve25519-dalek` 5.

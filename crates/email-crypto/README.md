# email-crypto

[![Crates.io](https://img.shields.io/crates/v/email-crypto)](https://crates.io/crates/email-crypto)
[![docs.rs](https://img.shields.io/docsrs/email-crypto)](https://docs.rs/email-crypto)
[![CI](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-orange)](https://github.com/Bardo-DE/email-rs#minimum-supported-rust-version-msrv)

OpenPGP (RFC 9580) with PGP/MIME (RFC 3156), S/MIME 4.0 (RFC 8551), and the Verified Mark
Certificate check behind BIMI logos, for email. Sans-I/O: bytes in, values out. Nothing here
opens a socket, reads a file or asks the clock; the random number generator and every instant
(a `std::time::SystemTime`) are arguments.

A message is built with the mail library of your choice, and this crate signs and encrypts the
bytes it built, as PGP/MIME or as S/MIME. A message that arrived is parsed once, by you, with
[`mail-parser`](https://crates.io/crates/mail-parser) (re-exported as `email_crypto::mail_parser`),
and `open` and `recipients` read the `MessageRef` of that parse. It reports facts: a good
signature names its signer, and every verdict and reason is a typed value that also prints as
plain words. Whom to trust, where a key came from and what to do about a failure are yours.

## Install

```sh
cargo add email-crypto --features openpgp
```

```toml
[dependencies]
email-crypto = { version = "0.1", features = ["openpgp"] }
```

## Example

```rust
use email_crypto::mail_parser::MessageParser;
use email_crypto::openpgp::{self, Keys, Options, Unlocking, Verification};
use email_crypto::rand::rngs::OsRng;
use email_crypto::Limits;
use std::time::SystemTime;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::now();
    let key = openpgp::generate("Ada <ada@example.org>", now, &mut OsRng)?;
    let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
                    Message-ID: <1@example.org>\r\nMIME-Version: 1.0\r\n\
                    Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";

    let signer = Unlocking::new(key.clone(), "");
    let signed = openpgp::sign(message, &signer, now, &Options::default(), &mut OsRng)?;

    let keys = Keys::new(vec![key.public()], vec![], now);
    let parsed = MessageParser::new().parse(&signed).ok_or("not a message")?;
    let opened = openpgp::open(parsed.root(), &keys, &Limits::default())?
        .ok_or("no PGP/MIME message")?;
    assert!(matches!(opened.verification, Verification::Good { .. }));
    println!("{}", opened.verification);
    Ok(())
}
```

## Features

None is on by default; the crypto stack is about twenty crates, so a dependent names the half it
uses. With none on, the plain types a program keeps are still there: `openpgp::Fingerprint`,
`openpgp::KeyId`, `openpgp::autocrypt::PreferEncrypt`, `smime::Fingerprint`, `Coverage`,
`Limits`, `Passphrase` and `Error`.

- `openpgp`: keys, `sign`, `encrypt`, `sign_and_encrypt` and `open` for PGP/MIME and inline PGP
  (rPGP), Autocrypt, and Web Key Directory addresses.
- `smime`: the same with S/MIME (CMS) and PKCS#12 identities. Independent of `openpgp`.
- `vmc`: the BIMI Verified Mark Certificate check. Brings `smime` in.
- `serde`: `Serialize` and `Deserialize` for those plain types. The fingerprints and the key id
  are written as upper-case hex text and read back from hex in either case; `Coverage` and
  `PreferEncrypt` as snake_case names. Needs neither format.
- `testing`: throwaway certificate authorities and fixtures for tests. Test-only and outside
  semver: its items may change in any release.

## Minimum supported Rust version

1.98.

## License

MIT OR Apache-2.0, at your option.

## Documentation

Everything else is on [docs.rs](https://docs.rs/email-crypto): the standards implemented, what
is not supported and why, the limits on untrusted input, the defaults and why, and the security
notes (RSA timing, CBC malleability, no revocation checking).

# email-crypto

OpenPGP (RFC 9580) with PGP/MIME (RFC 3156), S/MIME 4.0 (RFC 8551), and the Verified Mark
Certificate check behind BIMI logos, for email. Sans-I/O: bytes in, values out. Nothing here
opens a socket, reads a file or asks the clock; the random number generator and every instant
(a `std::time::SystemTime`) are arguments.

A message is built with the mail library of your choice, and this crate signs and encrypts the
bytes it built, as PGP/MIME or as S/MIME. A message that arrived is parsed once, by you, with
[`mail-parser`](https://crates.io/crates/mail-parser) (re-exported as `email_crypto::mail_parser`),
and `open` and `recipients` read the `MessageRef` of that parse: its parts, and the exact bytes a
signature covers, are the ones your own view of the message shows. It reports facts (a good
signature names its signer; every verdict and reason is a typed value that also prints as plain
words); whom to trust, where a key came from and what to do about a failure are the caller's.

```rust
# #[cfg(feature = "openpgp")]
# fn main() -> email_crypto::Result<()> {
use email_crypto::mail_parser::MessageParser;
use email_crypto::openpgp::{self, Keys, Options, Unlocking, Verification};
use email_crypto::Limits;
use rand::rngs::OsRng;
use std::time::SystemTime;

let now = SystemTime::now();
let key = openpgp::generate("Ada <ada@example.org>", now, &mut OsRng)?;
let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
                Message-ID: <1@example.org>\r\nMIME-Version: 1.0\r\n\
                Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";

let signer = Unlocking::new(key.clone(), "");
let signed = openpgp::sign(message, &signer, now, &Options::default(), &mut OsRng)?;

let keys = Keys::new(vec![key.public()], vec![], now);
let parsed = MessageParser::new().parse(&signed).expect("a message");
let opened = openpgp::open(parsed.root(), &keys, &Limits::default())?.expect("a PGP/MIME message");
assert!(matches!(opened.verification, Verification::Good { .. }));
assert!(opened.verification.to_string().starts_with("good signature from key"));
# Ok(())
# }
# #[cfg(not(feature = "openpgp"))]
# fn main() {}
```

## Features

None is on by default; the crypto stack is about twenty crates, so a dependent names the half it
uses. With none on, the plain types a program keeps are still there: `openpgp::Fingerprint`,
`openpgp::KeyId`, `openpgp::autocrypt::PreferEncrypt`, `smime::Fingerprint` and `Coverage`.

- `openpgp`: keys, `sign`, `encrypt`, `sign_and_encrypt` and `open` for PGP/MIME and inline PGP
  (rPGP), Autocrypt, and Web Key Directory addresses.
- `smime`: the same with S/MIME (CMS) and PKCS#12 identities. Independent of `openpgp`.
- `vmc`: the BIMI Verified Mark Certificate check. Brings `smime` in.
- `serde`: `Serialize` and `Deserialize` for those plain types. The fingerprints and the key id
  are written as upper-case hex text and read back from hex in either case; `Coverage` and
  `PreferEncrypt` as snake_case names. Needs neither format.
- `testing`: throwaway certificate authorities and fixtures for tests. Test-only and outside
  semver: its items may change in any release.

## Untrusted input

Every parser takes bytes a stranger may have sent. Sizes, part counts, key and certificate
counts, RSA modulus sizes and PKCS#12 key-derivation work are bounded by [`Limits`], whose
defaults suit real mail, and `open` and `recipients` take the ones to use. That includes the size of what a
message decrypts to (`max_output`, so a small ciphertext of compressible content cannot fill
memory) and the number of elements in BER (`max_nodes`). PKCS#12 key-derivation work is counted
over the whole file. Nesting depth is fixed. No parser panics: a failure is an [`Error`] whose
`kind()` a caller can branch on.

## What a verdict says

The caller's clock is the only clock. `Keys::now` is the instant keys and certificates are
checked at, and the instant the cutoffs for SHA-1 signatures and triple DES are compared with;
a date the message states never changes a check. For OpenPGP that is the signature's type
(binary or text document), creation and expiry, and the signing key's validity, expiry,
revocation and flags (RFC 9580 sections 5.2.3 and 10.1), for the primary key and the subkey. For
S/MIME it is the certificate path (RFC 5280 section 6), with the `signingTime` attribute
reported as `claimed_signing_time`: the signer's own claim, to show and not to trust. SHA-1 and
triple DES are read for old mail only when `smime::Keys::allow_deprecated` is set.

Headers carried inside a signed or encrypted entity (RFC 9788) replace the outer `From`, `To`
and `Reply-To` only under a good signature that covers that entity. Otherwise the outer ones
stay, and the inner ones are listed apart as `protected_headers`.

## Secrets

A `Passphrase` is wiped when dropped and never printed. `Debug` of a secret key, a private key
or an identity prints what it is and nothing of its material.

## License

MIT or Apache-2.0, at your option.

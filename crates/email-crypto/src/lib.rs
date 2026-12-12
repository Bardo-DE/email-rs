//! OpenPGP and S/MIME for email, and the Verified Mark Certificate check behind BIMI logos, as
//! pure bytes-in, values-out code.
//!
//! A mail program calls this crate to sign and encrypt a message it built, to open a message
//! that arrived, and to turn a BIMI record's certificate file into a logo it may show. It gets
//! back messages as bytes and verdicts as typed values that also print as plain words. Which key
//! belongs to which person, where a key came from and what to do about a failure stay with the
//! caller: the crate reports facts about the bytes and the keys it was handed.
//!
//! # Design
//!
//! - **No I/O.** Nothing here opens a socket, reads a file, asks a keyring, reads the system's
//!   trust anchors or asks the clock. Keys, certificates and trust anchors arrive as values; the
//!   random number generator and every instant (a [`SystemTime`](std::time::SystemTime)) are
//!   arguments. Web Key Directory and BIMI give the caller URLs and bytes to check, never a
//!   request.
//! - **No `unsafe`.** The crate says so itself (`#![forbid(unsafe_code)]`, which the workspace
//!   lint level alone would leave to a cap in dependents' builds); the dependencies are another
//!   matter.
//! - **No panic sites of its own.** `unwrap`, `expect`, `panic!` and slice indexing are denied
//!   by lint in this crate's non-test code, times are converted with saturating arithmetic
//!   (an instant before 1970 is 0, one past year 9999 is the end of year 9999), and a failure is
//!   an [`Error`] whose [`kind`](Error::kind) a caller can branch on. The dependencies (rPGP and
//!   the RustCrypto crates) are not audited for panics here.
//! - **Bounded work.** Every reader of untrusted bytes takes [`Limits`]; see
//!   [Untrusted input](#untrusted-input).
//! - **Refuses rather than guesses.** A message with two `Content-Type` or two
//!   `Content-Transfer-Encoding` fields on a signed or encrypted part, a multipart whose
//!   delimiter was found only in the middle of a line, a key whose self-signatures do not bind
//!   its parts, a weak algorithm, an unknown critical Autocrypt attribute, an address that is
//!   not a plain DNS name: each is an error, a typed verdict or an empty result, never a best
//!   effort.
//! - **The caller's clock is the only clock.** A date the message states never changes a check;
//!   see [`manual::defaults`].
//! - **One parse, by the caller.** A message that arrived is parsed once, with
//!   `mail-parser` (re-exported as [`email_crypto::mail_parser`](crate::mail_parser)), and
//!   [`openpgp::open`], [`openpgp::recipients`], [`smime::open`] and [`smime::recipients`] take
//!   `message.root()`, a [`MessageRef`](mail_parser::MessageRef). The part tree and the exact
//!   bytes a signature covers (a part's `raw()`: its headers and body without the line break
//!   before the next delimiter, RFC 1847 section 2.1) come from that parse's own offsets, so the
//!   bytes that are verified are the bytes the caller's own view of the message shows, and the
//!   header forms the caller's parser was configured with cannot change what is read. Parsing
//!   the message a second time inside the crate would leave room for the two parses to disagree
//!   about where a signed part ends.
//!
//! # Getting started
//!
//! Sign a message with OpenPGP, and open it again. `message` is a whole message as a message
//! builder wrote it:
//!
//! ```
//! # #[cfg(feature = "openpgp")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use email_crypto::mail_parser::MessageParser;
//! use email_crypto::openpgp::{self, Keys, Options, Unlocking, Verification};
//! use email_crypto::rand::rngs::OsRng;
//! use email_crypto::Limits;
//! use std::time::SystemTime;
//!
//! let now = SystemTime::now();
//! let key = openpgp::generate("Ada <ada@example.org>", now, &mut OsRng)?;
//! let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
//!                 Message-ID: <1@example.org>\r\nMIME-Version: 1.0\r\n\
//!                 Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";
//!
//! // Sending: PGP/MIME `multipart/signed` (RFC 3156 section 5).
//! let signer = Unlocking::new(key.clone(), "");
//! let signed = openpgp::sign(message, &signer, now, &Options::default(), &mut OsRng)?;
//!
//! // Reading: parse once, then hand the root to `open` with the keys it may use.
//! let keys = Keys::new(vec![key.public()], vec![], now);
//! let parsed = MessageParser::new().parse(&signed).ok_or("not a message")?;
//! let opened = openpgp::open(parsed.root(), &keys, &Limits::default())?
//!     .ok_or("no OpenPGP in the message")?;
//! assert!(matches!(opened.verification, Verification::Good { .. }));
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "openpgp"))]
//! # fn main() {}
//! ```
//!
//! Encrypting to a correspondent is [`openpgp::encrypt`] with their [`openpgp::PublicKey`]
//! (and the sender's own, so the sent copy can be read), and reading a message that is
//! encrypted to the user is [`openpgp::open`] with the user's [`openpgp::Unlocking`] keys in
//! [`openpgp::Keys::secret`]. [`openpgp::recipients`] says which keys a message is encrypted to,
//! so a caller can fetch and unlock only those.
//!
//! S/MIME has the same shape with [`smime::sign`], [`smime::encrypt`], [`smime::sign_and_encrypt`],
//! [`smime::open`] and [`smime::recipients`]; an identity comes from
//! [`smime::Identity::from_pkcs12`], and trust anchors are certificates the caller supplies:
//!
//! ```
//! # #[cfg(all(feature = "smime", feature = "testing"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use email_crypto::mail_parser::MessageParser;
//! use email_crypto::smime::{self, Keys, Options, Verification};
//! use email_crypto::testing::smime::{DATE, Person, identity, message, now, pki, rng};
//! use email_crypto::Limits;
//!
//! // A throwaway authority and identity: a program reads these from a PKCS#12 file and from
//! // the operating system's trust store instead.
//! let alice = identity(pki(), &Person::new("Alice", &["alice@example.test"], 10, 1001));
//! let anchors = [pki().root.cert.clone()];
//! let raw = message("alice@example.test", "bob@example.test", DATE);
//!
//! let signed = smime::sign(&raw, &alice, now(), &Options::default(), &mut rng(7))?;
//!
//! let parsed = MessageParser::new().parse(&signed).ok_or("not a message")?;
//! let keys = Keys::new(&[], &[], &anchors, now());
//! let opened = smime::open(parsed.root(), &keys, &Limits::default())?
//!     .ok_or("no S/MIME in the message")?;
//! assert!(matches!(opened.verification, Verification::Good { .. }));
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "smime", feature = "testing")))]
//! # fn main() {}
//! ```
//!
//! A BIMI logo is [`vmc::verify`] on the record's certificate file and the sender's domain, then
//! [`vmc::same_logo`] against the image the record's `l=` fetched.
//!
//! # Standards
//!
//! | Specification | What this crate does with it | Status |
//! | --- | --- | --- |
//! | [RFC 9580] OpenPGP | Reads version 4 and version 6 keys, checking every self-signature that binds a user id or a subkey; key expiry, revocation (a hard one voids a key's signatures at any time, a soft one only those made after it) and flags (sections 5.2.3.13, 5.2.3.29, 5.2.3.31), and key revocations by designated revokers (5.2.3.23, deprecated) when the revoker's key is held, otherwise exposed as unverified; document signatures of type 0x00 and 0x01 (5.2.1); fingerprints and key ids (5.5.4); armor (6). Makes version 4 keys, and SEIPD version 1 messages (version 2, AEAD, when every recipient reads it). Reads what rPGP 0.22 reads, except the symmetrically encrypted data packet without integrity protection (5.7), which is never decrypted. | partial |
//! | [RFC 4880] OpenPGP (obsolete) | Messages and keys of the older format are read through rPGP; a version 3 key is refused. | partial |
//! | [RFC 3156] PGP/MIME | `multipart/encrypted` (4), `multipart/signed` (5), and sign-and-encrypt as one OpenPGP message (6.2), written and read; signed then encrypted as two MIME layers (6.1) read. | implemented |
//! | RFC 4880 section 7 cleartext signatures and inline PGP | Read from a plain-text body, with partial coverage when text lies outside the block; the text shown is the text that was signed (dash escapes removed), and only an armor marker that starts a line begins a block. Never written. | partial |
//! | [Autocrypt] Level 1.1 | The `Autocrypt` header and `Autocrypt-Gossip`, read and written; `prefer-encrypt`; unknown critical attributes make a header unusable. | partial |
//! | [Web Key Directory] (draft-koch-openpgp-webkey-service) | The advanced and direct URLs of an address, and picking the key that has a user id for the address out of the answer. | partial |
//! | [RFC 9788] header protection (draft-autocrypt-lamps-protected-headers) | OpenPGP: `Subject` and the other [`openpgp::PROTECTED_HEADERS`] written inside the encrypted part with `protected-headers="v1"`, outer `Subject: ...`. Both formats: inner headers read (OpenPGP: only from content that declares `protected-headers="v1"`), and used only under a good signature, and then only `Date`, `Message-ID`, `In-Reply-To`, `References`, `Keywords` and `Comments` (`Subject` also without one; trace, `List-*`, `Resent-*`, `X-*` and the like never replace the outer field), and `From`, `Sender`, `Reply-To`, `To` and `Cc` only when the signer's certificate or key names the inner `From`. | partial |
//! | [RFC 8551] S/MIME 4.0 | `multipart/signed` (3.5.3), `application/pkcs7-mime` enveloped, signed and auth-enveloped data (3.3, 3.5.2), sign then encrypt (3.6), S/MIME capabilities attribute (2.5.2), algorithm cutoffs (2.7). Not a conforming receiving agent: it reads no elliptic-curve key agreement, no RSASSA-PSS or Ed25519 signatures (RFC 8551 section 2.3 asks readers for the former), no RSAES-OAEP with a label or a hash pair beyond SHA-1 and SHA-2, and no header wrapping; mail made with those is `Unsupported`, never guessed at. | partial |
//! | [RFC 5652] CMS | SignedData (signed attributes, detached or encapsulated), EnvelopedData with key transport recipients, EncryptedData inside PKCS#12; BER with indefinite lengths is read. | partial |
//! | [RFC 5083], [RFC 5084] | AuthEnvelopedData with AES-GCM, read. | implemented (read only) |
//! | [RFC 8017], [RFC 4055] | RSA PKCS#1 v1.5 signatures and key transport, RSAES-OAEP key transport (read), with SHA-1, SHA-256, SHA-384 or SHA-512. | partial |
//! | ECDSA in CMS ([RFC 5753] and [RFC 5758] OIDs) | ECDSA on P-256 and P-384 signs and verifies. | partial |
//! | [RFC 1847] | `multipart/signed` and `multipart/encrypted` structure. | implemented |
//! | [RFC 5280] X.509 | Certificate parsing, dates, basic constraints (`cA` and `pathLenConstraint`, 4.2.1.9) and key usage (`keyCertSign`) of issuers, signature of each link (the two signature algorithm fields must agree, 4.1.1.2), a chain of at most 8, extended key usage of the signer and of each issuer that states one, refusal of a critical extension that is not processed (4.2). No revocation, no name or policy constraints (a certificate that makes them critical is refused). | partial |
//! | [RFC 8550] certificate handling | Addresses from the subject alternative name (then `emailAddress`), key usage and `emailProtection` for signing and for encrypting. | partial |
//! | [RFC 7292] PKCS#12 | Read: PBES2 or triple-DES key encryption, HMAC-SHA-256 or HMAC-SHA-1 integrity check, which the file must have. Written: PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC, HMAC-SHA-256. RC2, PBMAC1 ([RFC 9579]) and a file with no integrity check refused. | partial |
//! | BIMI Verified Mark Certificates, [RFC 3709] logotype | [`vmc::verify`]: chain, dates, the BIMI extended key usage, the domain, the embedded SVG and its hash. | partial |
//!
//! [RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580
//! [RFC 4880]: https://www.rfc-editor.org/rfc/rfc4880
//! [RFC 3156]: https://www.rfc-editor.org/rfc/rfc3156
//! [Autocrypt]: https://autocrypt.org/level1.html
//! [Web Key Directory]: https://datatracker.ietf.org/doc/draft-koch-openpgp-webkey-service/
//! [RFC 9788]: https://www.rfc-editor.org/rfc/rfc9788
//! [RFC 8551]: https://www.rfc-editor.org/rfc/rfc8551
//! [RFC 5652]: https://www.rfc-editor.org/rfc/rfc5652
//! [RFC 5083]: https://www.rfc-editor.org/rfc/rfc5083
//! [RFC 5084]: https://www.rfc-editor.org/rfc/rfc5084
//! [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017
//! [RFC 4055]: https://www.rfc-editor.org/rfc/rfc4055
//! [RFC 5753]: https://www.rfc-editor.org/rfc/rfc5753
//! [RFC 5758]: https://www.rfc-editor.org/rfc/rfc5758
//! [RFC 1847]: https://www.rfc-editor.org/rfc/rfc1847
//! [RFC 5280]: https://www.rfc-editor.org/rfc/rfc5280
//! [RFC 8550]: https://www.rfc-editor.org/rfc/rfc8550
//! [RFC 7292]: https://www.rfc-editor.org/rfc/rfc7292
//! [RFC 9579]: https://www.rfc-editor.org/rfc/rfc9579
//! [RFC 3709]: https://www.rfc-editor.org/rfc/rfc3709
//!
//! ## Not supported, and why
//!
//! The reasons are collected in [`manual::not_supported`]; in short:
//!
//! - **Fetching anything**: Web Key Directory, keyservers, LDAP, CRLs, OCSP, the BIMI record's
//!   `a=` and `l=` files. This crate has no I/O; the caller fetches and hands bytes in.
//! - **Certificate revocation** is never known (see [`manual::security`]).
//! - **Elliptic-curve key agreement** recipients of S/MIME (ECDH, RFC 5753): an EC certificate
//!   signs and verifies, but mail cannot be encrypted to it or opened with it.
//! - **RSASSA-PSS** signatures, **SHA-3**, **MD5**, **RC2**, **single DES**: not read or refused.
//! - **BZip2** in OpenPGP, and the **Sequoia** implementation: licence (see
//!   [`manual::not_supported`]).
//! - **OpenPGP keyservers' trust**, the web of trust, key certification and key management:
//!   the caller decides whose key is whose.
//! - **S/MIME header protection** (wrapped `message/rfc822`) and the Autocrypt Setup Message.
//!
//! # Untrusted input
//!
//! Every reader of bytes a stranger may have sent takes a [`Limits`]; the `TryFrom` and
//! `FromStr` impls use [`Limits::default`]. When a limit is hit the result is an
//! [`ErrorKind::LimitExceeded`] naming the [`Limit`], except where noted in the table.
//!
//! | Field | Bounds | Default | When it is hit |
//! | --- | --- | --- | --- |
//! | [`max_input`](Limits::max_input) | Bytes of one message, key file, certificate file or PKCS#12 file. | 64 MiB | [`Limit::Input`]. For an Autocrypt header, the bytes of key in it: the header is not usable (`None`). |
//! | [`max_output`](Limits::max_output) | Bytes a message decrypts or decompresses to. | 64 MiB | [`Limit::Output`]. OpenPGP stops reading one byte past the limit, so a compression bomb costs about the limit, not its inflated size. S/MIME has no compression: its plaintext is no longer than its ciphertext, which `max_input` already bounds. |
//! | [`max_parts`](Limits::max_parts) | MIME parts in one message, counted through every multipart down to 16 levels; also the decrypted content, parsed with the same limit. | 1000 | [`Limit::Parts`], also when the caller's own parser stopped at its limit: what was not parsed cannot be said not to hold a signature. |
//! | [`max_items`](Limits::max_items) | Keys in one OpenPGP key file or Autocrypt header, and in each OpenPGP key its user ids, subkeys and own signatures; certificates in one PEM bundle or carried by one S/MIME signature, bags in one PKCS#12 file. | 100 | [`Limit::Items`]. |
//! | [`max_signatures`](Limits::max_signatures) | Signatures one message is checked for: S/MIME SignerInfos, OpenPGP signature packets. | 16 | [`Limit::Signatures`], before any is checked. |
//! | [`rsa_bits`](Limits::rsa_bits) | Smallest and largest RSA modulus of an S/MIME certificate or private key (also one carried by a message), and of an OpenPGP key's primary key and subkeys, whether read or handed to [`openpgp::open`] to verify or decrypt with. The RSA implementation reads nothing over 4096 bits, so the largest is not raised. | 2048 to 4096 | [`Limit::RsaBits`] when a key is read; a message's signer whose key is outside it is [`BadSignature::Unsupported`](smime::BadSignature::Unsupported), not a forgery. |
//! | [`max_nodes`](Limits::max_nodes) | ASN.1 elements read when a BER structure is rewritten as DER. | 100,000 | [`Limit::Nodes`], from [`smime::recipients`], [`smime::open`] and the PKCS#12 reader: a structure that large is refused, not read as no S/MIME. |
//! | [`max_kdf_iterations`](Limits::max_kdf_iterations) | Key-derivation iterations summed over everything in one PKCS#12 file. | 10,000,000 | [`Limit::KdfIterations`], before the work is done. |
//!
//! Nesting depth is not a field: MIME 16 levels (parts below it are not looked into), BER 48,
//! certificate chains 8. The mark certificate check has its own fixed bounds: [`vmc::MAX_PEM`],
//! [`vmc::MAX_CERTIFICATES`] and [`vmc::MAX_SVG`].
//!
//! Work and memory are linear in the size of the input, with these exceptions. A message is
//! held a few times at once (as the caller's parse, as decoded parts, as the canonical form a
//! signature is checked over, and as the message returned), so memory is a small multiple of
//! `max_input`, plus up to `max_output` for decrypted content. What a message can make the
//! signature checks do is bounded by what [`Limits`] lets it carry, not by its size alone: at
//! most [`max_signatures`](Limits::max_signatures) signatures, each of S/MIME's against the
//! content hashed once per digest algorithm (at most four, whatever the number of signers) and
//! checked with one key; and, building the chain of each signer's certificate (at most 8 links),
//! at most one signature check per pair of certificates, of the at most
//! [`max_items`](Limits::max_items) the message carries plus those the caller holds, remembered
//! across the signers. The work therefore grows with the number of keys and certificates the
//! caller hands in and with those two limits, which the caller sets, and not with anything else
//! the message chooses. A PKCS#12 file's password check costs at most
//! [`max_kdf_iterations`](Limits::max_kdf_iterations) iterations of an HMAC in all, and only
//! PBKDF2 is read (a key derivation with another cost, scrypt's memory, is refused).
//!
//! Decrypted plaintext, keys read and secrets are not all wiped: see [`manual::security`].
//!
//! No reader panics on any input: see [Design](#design). `Passphrase`, secret keys and private
//! keys are never printed.
//!
//! # Defaults and why
//!
//! The algorithms chosen when sealing, the clock rules and the algorithm cutoffs are in
//! [`manual::defaults`]; the security trade-offs are in [`manual::security`]. The values a caller
//! might want to change, in short:
//!
//! - **[`Limits::default`]**: generous for real mail (64 MiB, 1000 parts, 16 signatures, RSA keys
//!   of 2048 to 4096 bits), cheap to hold against a hostile sender.
//! - **[`smime::Keys::allow_deprecated`] is off**: SHA-1 signatures and triple DES are refused
//!   once the caller's clock is past the cutoffs. A caller that opens an archive of old mail
//!   turns it on, knowing a forger can then choose those algorithms.
//! - **[`openpgp::Options::protected_headers`]** defaults to [`openpgp::PROTECTED_HEADERS`]
//!   (never `Bcc`), so an encrypted message's subject does not travel in the clear.
//! - **Keys made by [`openpgp::generate`]** are Ed25519 with a Curve25519 subkey, version 4, with
//!   no passphrase.
//!
//! # Crate features
//!
//! None is on by default: the crypto stack is about twenty crates, so a dependent names the half
//! it uses. With none on, the plain types a program keeps are still there:
//! [`openpgp::Fingerprint`], [`openpgp::KeyId`], [`openpgp::autocrypt::PreferEncrypt`],
//! [`smime::Fingerprint`], [`Coverage`], [`Limits`], [`Passphrase`] and [`Error`].
//!
//! - `openpgp`: OpenPGP keys, `sign`, `encrypt`, `sign_and_encrypt` and `open` for PGP/MIME and
//!   inline PGP, Autocrypt, and Web Key Directory addresses. Brings in rPGP (`pgp`),
//!   `mail-parser` and `rand`.
//! - `smime`: the same for S/MIME (CMS) and PKCS#12 identities. Independent of `openpgp`.
//! - `vmc`: the BIMI Verified Mark Certificate check, [`vmc`]. Brings `smime` in.
//! - `serde`: `Serialize` and `Deserialize` for the plain types a program stores. The
//!   fingerprints and the key id are written as upper-case hex text and read back from hex in
//!   either case; [`Coverage`] and [`openpgp::autocrypt::PreferEncrypt`] as snake_case names.
//!   Needs neither format.
//! - `testing`: throwaway certificate authorities and fixtures (`email_crypto::testing`) for
//!   this crate's tests and its dependents'. **Outside semver**: its items may change in any
//!   release, it is hidden from this documentation, and it is not for programs.
//!
//! [`manual`] explains what each feature adds in more detail.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]
// This page, the manual and each format's module describe every format, and link to what each
// feature adds; with a format off, those items are not there to link to. The docs are read as
// docs.rs builds them, with every format on, and CI fails on any broken link in that build.
#![cfg_attr(
    not(all(feature = "openpgp", feature = "smime", feature = "vmc")),
    allow(
        rustdoc::broken_intra_doc_links,
        reason = "links to the items of the formats, which are features"
    )
)]

#[cfg(any(feature = "openpgp", feature = "smime"))]
mod common;
mod coverage;
#[cfg(any(feature = "openpgp", feature = "smime"))]
mod entity;
// What the formats raise and bound is unused until one of them is on.
#[cfg_attr(
    not(any(feature = "openpgp", feature = "smime")),
    allow(dead_code, reason = "used by the formats, which are features")
)]
mod error;
#[cfg_attr(
    not(any(feature = "openpgp", feature = "smime")),
    allow(dead_code, reason = "used by the formats, which are features")
)]
mod limits;
pub mod manual;
// The plain types are there with no format on; what needs one is gated inside.
pub mod openpgp;
mod passphrase;
pub mod smime;
#[cfg(feature = "testing")]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
#[doc(hidden)]
pub mod testing;
#[cfg(feature = "serde")]
mod text;
#[cfg(any(feature = "openpgp", feature = "smime"))]
mod time;
#[cfg(feature = "vmc")]
#[cfg_attr(docsrs, doc(cfg(feature = "vmc")))]
pub mod vmc;
#[cfg(any(feature = "openpgp", feature = "smime"))]
mod wire;

#[cfg(any(feature = "openpgp", feature = "smime"))]
pub use common::Rng;
// `Rng` is rand 0.8's `CryptoRng + RngCore`, because rPGP takes that generation; a caller names
// that version of `rand` through this re-export.
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub use rand;
// The messages [`openpgp::open`], [`smime::open`] and the Autocrypt reader take are `mail-parser`
// views, so a program names the version this crate was built against through here.
pub use coverage::Coverage;
pub use error::{Error, ErrorKind, Format, Limit, Recipient, Result};
pub use limits::Limits;
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub use mail_parser;
pub use passphrase::Passphrase;

// The README's example, compiled as a doctest.
#[cfg(all(doctest, feature = "openpgp"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

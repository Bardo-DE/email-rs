//! The manual: what each feature adds, the defaults and why, what a verdict does and does not
//! promise, and what is not supported.
//!
//! This module has no items. It is documentation only, in the manner of `rustls::manual`.
//!
//! - [`features`]: what each crate feature adds.
//! - [`defaults`]: the algorithms chosen when sealing, the rules for time, and the standing of
//!   an OpenPGP key.
//! - [`security`]: known advisories, malleable encryption, revocation, protected headers,
//!   ambiguous structure, secrets in memory.
//! - [`not_supported`]: what a reader might expect and will not find, with the reason.

/// What each crate feature adds.
///
/// None is on by default (`default = []`): the crypto stack is about twenty crates, and a
/// program that only keeps a fingerprint should not build it.
///
/// | Feature | Adds | Needs |
/// | --- | --- | --- |
/// | `openpgp` | [`openpgp::generate`](crate::openpgp::generate), [`read_keys`](crate::openpgp::read_keys), [`PublicKey`](crate::openpgp::PublicKey), [`SecretKey`](crate::openpgp::SecretKey), [`sign`](crate::openpgp::sign), [`encrypt`](crate::openpgp::encrypt), [`sign_and_encrypt`](crate::openpgp::sign_and_encrypt), [`open`](crate::openpgp::open), [`recipients`](crate::openpgp::recipients), the Autocrypt header reader and writer, and [`openpgp::wkd`](crate::openpgp::wkd). | rPGP (`pgp` 0.22, without its default BZip2), `mail-parser`, `rand` 0.8 |
/// | `smime` | [`smime::sign`](crate::smime::sign), [`encrypt`](crate::smime::encrypt), [`sign_and_encrypt`](crate::smime::sign_and_encrypt), [`open`](crate::smime::open), [`recipients`](crate::smime::recipients), [`Certificate`](crate::smime::Certificate), [`read_certs`](crate::smime::read_certs), [`PrivateKey`](crate::smime::PrivateKey) and [`Identity`](crate::smime::Identity) with PKCS#12 reading and writing. Independent of `openpgp`. | the RustCrypto `cms`, `x509-cert`, `der`, `rsa`, `p256`, `p384`, `aes`, `cbc`, `aes-gcm`, `sha2`, `pkcs12` crates and others; `mail-parser`, `rand` |
/// | `vmc` | The module [`vmc`](crate::vmc): the check of a BIMI Verified Mark Certificate. | `smime`, `flate2`, `base64` |
/// | `serde` | `Serialize` and `Deserialize` for [`openpgp::Fingerprint`](crate::openpgp::Fingerprint), [`openpgp::KeyId`](crate::openpgp::KeyId), [`smime::Fingerprint`](crate::smime::Fingerprint), [`Coverage`](crate::Coverage) and [`PreferEncrypt`](crate::openpgp::autocrypt::PreferEncrypt). Fingerprints and the key id are upper-case hex text and are read back from hex in either case; the enums are snake_case names. | `serde` only, neither format |
/// | `testing` | `email_crypto::testing`: throwaway certificate authorities, identities and mark certificates made from seeded generators, for this crate's tests and the tests of programs built on it. **Outside semver**: any item may change in any release. Hidden from the documentation. Turns on `smime` and `vmc`. | `smime`, `vmc` |
///
/// Turning a format off removes its sending and reading functions and its dependencies. The
/// plain value types (fingerprints, key ids, [`Coverage`](crate::Coverage),
/// [`PreferEncrypt`](crate::openpgp::autocrypt::PreferEncrypt), [`Limits`](crate::Limits),
/// [`Passphrase`](crate::Passphrase), [`Error`](crate::Error)) are always there.
///
/// docs.rs builds with `openpgp`, `smime`, `vmc` and `serde`, and with the `docsrs` cfg so each
/// gated item carries its feature badge. It does not build `testing`.
pub mod features {}

/// The defaults: what is chosen when sealing, how time is judged, and how an OpenPGP key's
/// standing is read.
///
/// # Sealing: OpenPGP
///
/// - **Keys** ([`openpgp::generate`](crate::openpgp::generate)): version 4, an Ed25519 primary
///   key that certifies and signs, and a Curve25519 (ECDH) subkey that encrypts, in the legacy
///   algorithm ids. Why: the pair every current OpenPGP implementation reads, GnuPG 2.2
///   included. Version 6 keys and the RFC 9580 Ed25519 and X25519 algorithm ids are newer than
///   much of what correspondents run, and a key they cannot use is a key that does not work.
///   Preferences written into the key: AES-256 then AES-128, SHA-256 then SHA-512, ZLIB then
///   ZIP. The key has no passphrase. A caller that wants other algorithms builds the key with
///   another tool and reads it with [`openpgp::read_keys`](crate::openpgp::read_keys).
/// - **Signatures** (PGP/MIME `multipart/signed`, and the signature inside
///   `sign_and_encrypt`): SHA-256 (`micalg=pgp-sha256`), with the issuer fingerprint and
///   creation time hashed and the issuer key id unhashed. The creation time is the `now` the
///   caller passes, not the clock. Why: SHA-256 is read by everything.
/// - **Encryption**: SEIPD version 1 (a modification detection code, RFC 9580 section 5.13.1)
///   with AES-256, to every recipient key. Why: what every version 4 key's owner can read. The
///   newer AEAD packet (SEIPD version 2) needs the recipient to have said it reads one, and
///   version 4 keys mostly have not. The crate asks for no compression.
/// - **Where to encrypt in a key**: the newest subkey flagged for encryption that is neither
///   expired nor revoked, or the primary key when it is flagged for encryption and no subkey
///   is. A recipient key with nothing to encrypt to is
///   [`ErrorKind::CannotEncryptTo`](crate::ErrorKind::CannotEncryptTo).
/// - **What is signed or encrypted**: only the content entity, never the message's own header, so a
///   sender can rewrite `Date` as the message leaves. `Subject` (and the other
///   [`PROTECTED_HEADERS`](crate::openpgp::PROTECTED_HEADERS), never `Bcc`) is copied inside the
///   encrypted part with `protected-headers="v1"`, and the outer `Subject` becomes `...`.
///   `Date` is deliberately not protected: the outer one is replaced as the message leaves, and
///   an inner copy would disagree.
/// - **The recipients list** must contain the sender's own key if the sender wants to read the
///   sent copy: the crate encrypts to exactly the keys it is given.
///
/// # Sealing: S/MIME
///
/// - **Signing**: SHA-256, or SHA-384 for a P-384 key. RSA keys sign with PKCS#1 v1.5 and
///   `rsaEncryption` named as the signature algorithm (RFC 3370 section 3.2, which every reader
///   knows); P-256 and P-384 keys sign with ECDSA, DER-encoded. The signer's certificate and
///   the issuers that came with the identity are included, and the content type, signing time,
///   message digest and S/MIME capabilities are signed attributes. The result is a detached
///   `multipart/signed` (RFC 8551 section 3.5.3).
/// - **Encrypting**: AES-256-CBC for the content, the content key wrapped with RSA PKCS#1 v1.5
///   for each recipient certificate, recipients named by issuer and serial number. This is what
///   every S/MIME reader since RFC 3851 opens. Nothing weaker is ever produced. The crate does
///   not write AES-GCM (authenticated enveloped data) or RSAES-OAEP although it reads both,
///   because a reader that has not said it reads them may not (see [`security`] on what that
///   costs). A recipient certificate that is not RSA, whose key usage or extended key usage
///   rules out mail encryption, or that is outside its dates at `now` is
///   [`ErrorKind::CannotEncryptTo`](crate::ErrorKind::CannotEncryptTo). Whether the recipient's
///   certificate chains to a trust anchor, and whether it is revoked, are not asked when
///   encrypting: choosing whom to encrypt to is the caller's.
/// - **Sign and encrypt** signs first and encrypts the signed message (RFC 8551 section 3.6).
/// - **PKCS#12 written** ([`Identity::to_pkcs12`](crate::smime::Identity::to_pkcs12)): PBES2 with
///   PBKDF2-HMAC-SHA-256 (100,000 iterations) and AES-256-CBC, and an HMAC-SHA-256 check. What
///   OpenSSL 3 writes and every current reader opens. The certificates are in the clear beside
///   the encrypted key, since they are public.
/// - **The subject of an encrypted S/MIME message travels in the clear**, as every S/MIME program
///   has always sent it: there is no header protection for S/MIME here.
///
/// # Time
///
/// The caller's clock is the only clock. [`openpgp::Keys::now`](crate::openpgp::Keys::now) and
/// [`smime::Keys::now`](crate::smime::Keys::now) are the instants keys and certificates are
/// checked at, and the instant the algorithm cutoffs are compared with. A date the message
/// states never changes a check, because the sender writes it.
///
/// - **S/MIME certificates** are checked at `Keys::now`: the signer's dates and every issuer's
///   (an expired or not-yet-valid certificate is a
///   [`CertificateProblem`](crate::smime::CertificateProblem)). A trust anchor is trusted as
///   given, its own dates included, as RFC 5280 section 6.1.1 treats one. The `signingTime`
///   attribute the signer wrote is reported as
///   `claimed_signing_time` of [`Verification::Good`](crate::smime::Verification::Good): a claim,
///   to show and not to trust. It is not checked against anything, so a signer cannot make an
///   expired or compromised certificate good by back-dating it.
/// - **Cutoffs**: SHA-1 signatures are refused
///   ([`BadSignature::Weak`](crate::smime::BadSignature::Weak)) once `now` is on or after
///   2021-01-01, and triple DES is refused
///   ([`UnreadableReason::TripleDes`](crate::smime::UnreadableReason::TripleDes)) once `now` is
///   on or after 2024-01-01 (NIST disallowed it for encryption after 2023). MD5, RC2 and single
///   DES are always refused. **[`allow_deprecated`](crate::smime::Keys::allow_deprecated)** lifts
///   the SHA-1 and triple-DES cutoffs: it is off by default, and a caller that opens an archive of
///   old mail turns it on, knowing a forger can then choose those algorithms. A certificate that
///   is itself signed with SHA-1 or MD5 is never believed, whatever this says: the flag is for
///   the message's own signature, not for the chain it is judged through.
/// - **OpenPGP signatures** are judged by the clock, and the key that made them at the
///   signature's own creation time: a signature that says it was made more than a day after
///   `now` is refused
///   ([`SignatureProblem::MadeInTheFuture`](crate::openpgp::SignatureProblem::MadeInTheFuture),
///   a day for clocks that disagree), a signature expiration time that has passed at `now` is
///   [`Expired`](crate::openpgp::SignatureProblem::Expired), and the key that made it is
///   checked as below at the instant the signature states. A key is judged for a signature at
///   that instant and not at `now` because a signature made while the key was valid stays
///   valid after the key expires or is retired; the instant is the signer's claim (RFC 9580
///   section 5.2.3.11), which is why a revocation for compromise is hard and holds whatever
///   instant a signature states. Keys to *encrypt to* are the other way: they are judged at
///   `now`.
///
/// # OpenPGP key standing
///
/// What a key says about itself is in its self-signatures, and the newest one wins. Every
/// self-signature was verified when the key was read: one that claims the key as its issuer and
/// does not verify (a forgery, or damage) is dropped, like a third party's, and does not make
/// the key unreadable; a user id or subkey left with no valid binding is dropped with it, and a
/// key with no valid self-binding at all is refused at
/// [`read_keys`](crate::openpgp::read_keys), not half-trusted.
///
/// Only the key's own signatures are read. A signature on a user id or subkey that another key
/// made (a third party's certification, the web of trust's signatures a keyserver collects) is
/// dropped when the key is read, unread, rather than making the key unreadable; a user id left
/// with none of its own is dropped with them. A key revocation by a designated revoker (a revocation
/// key subpacket on the key's own direct-key or user id signature, RFC 4880 section 5.2.3.15,
/// deprecated by RFC 9580) is set aside rather than dropped, when the key names its issuer:
/// whether it holds needs the revoker's public key. [`open`](crate::openpgp::open) checks it
/// against [`Keys::public`](crate::openpgp::Keys::public); for a key to encrypt to, the caller
/// does it with [`PublicKey::with_revokers`](crate::openpgp::PublicKey::with_revokers) and its
/// keyring. A revocation that verifies counts as the key's own (hard or soft by its reason); one
/// that does not verify is dropped; one whose revoker's key is not held leaves the key
/// [`revocation_unverified`](crate::openpgp::PublicKey::revocation_unverified): encrypting to it
/// is refused with [`ErrorKind::CannotEncryptTo`](crate::ErrorKind::CannotEncryptTo), and a
/// signature it made is good with
/// [`KeyStatus::revocation_unverified`](crate::openpgp::KeyStatus::revocation_unverified) set, for
/// the caller to decide. A key revocation by a key the key does not name is dropped. A subkey
/// revocation by a designated revoker is read the same way, and refuses that subkey alone. A
/// revoker's own standing (expired, revoked) is not checked, and a version 6 key's Revocation Key
/// subpacket is not read, since RFC 9580 forbids it there. A signature made with MD5 or RIPEMD-160
/// is not read either; SHA-1 self-signatures are, which is how most old keys are bound. A key is
/// also bounded in size: at most [`Limits::max_items`](crate::Limits::max_items) user ids, user
/// attributes, subkeys, and signatures of its own in all.
///
/// - **User ids**: a user id stands by its own newest certification (types 0x10 to 0x13): one
///   revoked by a certification revocation (0x30) as new as that certification is not listed by
///   [`user_ids`](crate::openpgp::PublicKey::user_ids) or
///   [`emails`](crate::openpgp::PublicKey::emails), or matched by the Web Key Directory, and
///   one whose certification has expired at `now` is not listed by
///   [`user_ids_at`](crate::openpgp::PublicKey::user_ids_at) or
///   [`emails_at`](crate::openpgp::PublicKey::emails_at).
///
/// - **Expiry**: the key's creation time plus the key expiration time of its newest
///   self-signature (a direct-key signature or a user id binding for the primary key, the
///   newest subkey binding for a subkey). None, or zero, means it does not expire (RFC 9580
///   section 5.2.3.13). A key is expired from that instant on. An expired primary key takes its
///   subkeys with it. A signature is judged at its own creation time, so a signature made
///   before the key expired is still [`Good`](crate::openpgp::Verification::Good) afterwards,
///   and one made at or after it is
///   [`KeyExpired`](crate::openpgp::SignatureProblem::KeyExpired). A key to encrypt to is
///   judged at `now`: an expired key, or a subkey, is
///   [`ErrorKind::CannotEncryptTo`](crate::ErrorKind::CannotEncryptTo).
/// - **Revocation**: a revocation signature of the primary key, or a subkey revocation on a
///   subkey (RFC 9580 section 5.2.3.31). A revocation marked *key superseded* or *key retired*
///   is "soft", any other reason (including none, or *key compromised*) is "hard". A soft
///   revocation ends the key from its creation time on: a signature made at or after it is
///   [`Invalid`](crate::openpgp::Verification::Invalid) with
///   [`KeyRevoked`](crate::openpgp::SignatureProblem::KeyRevoked), and one made before it stays
///   [`Good`](crate::openpgp::Verification::Good). A hard revocation says the key was never to
///   be trusted: every signature by it is `KeyRevoked`, made before the revocation or after.
///   Choosing a key to encrypt to ignores the difference: any revocation, made at any time,
///   refuses it with [`ErrorKind::CannotEncryptTo`](crate::ErrorKind::CannotEncryptTo).
///   [`PublicKey::is_revoked`](crate::openpgp::PublicKey::is_revoked) says whether a revocation
///   holds, whenever it was made.
/// - **Not yet valid**: a key is not valid before its creation time. A signature that states
///   an earlier time than its key's is
///   [`KeyNotYetValid`](crate::openpgp::SignatureProblem::KeyNotYetValid).
/// - **Flags** (RFC 9580 section 5.2.3.29): a signing key must be flagged for signing; a key
///   states its flags in its newest self-signature that states any. When none states flags, the
///   algorithm decides (a signing algorithm may sign, an encrypting one may encrypt). A signature
///   by a key that is not for signing is
///   [`KeyCannotSign`](crate::openpgp::SignatureProblem::KeyCannotSign). For encryption, a subkey
///   needs the communications or storage encryption flag. A **subkey that signs**, by its flags or
///   by its algorithm when it has none, also needs a valid back-signature in its newest binding (a
///   primary key binding signature, type 0x19, made by the subkey over the primary key and
///   itself): without it, a primary key could adopt any other key's material as a subkey and have
///   that key's signatures read as its own.
/// - **Hashes**: MD5 and RIPEMD-160 signatures are never accepted
///   ([`WeakHash`](crate::openpgp::SignatureProblem::WeakHash)), and SHA-1 ones not once the
///   caller's clock is past 2020, unless
///   [`allow_deprecated`](crate::openpgp::Keys::allow_deprecated). The clock is the caller's
///   (`now`), never the signature's own claim.
/// - **Standing now**: a signature is judged at the time it says it was made, which is its maker's
///   claim. Someone who holds a key that has since expired or been retired can date a new
///   signature before it. A [`Good`](crate::openpgp::Verification::Good) therefore carries
///   [`KeyStatus`](crate::openpgp::KeyStatus), whether its key is expired or revoked *now*, for a
///   caller that wants to refuse such a signature.
/// - **Signing**: [`sign`](crate::openpgp::sign) and
///   [`sign_and_encrypt`](crate::openpgp::sign_and_encrypt) refuse a signing key that is expired,
///   revoked or not yet made at `now`, with
///   [`ErrorKind::CannotSign`](crate::ErrorKind::CannotSign); a subkey signs when it is flagged
///   and back-signed, and the newest such one is chosen.
/// - **Encrypting**: the encrypted-data packet is SEIPD version 2 (AEAD, OCB) when every recipient
///   key is version 6 or lists it in its Features, and SEIPD version 1 otherwise, which every
///   version 4 key reads.
/// - **Signature type**: only binary (0x00) and text (0x01) document signatures are accepted; a
///   certification or binding made to look like one is
///   [`WrongType`](crate::openpgp::SignatureProblem::WrongType).
///
/// The crate decides nothing about *whose* key it is. A [`Good`](crate::openpgp::Verification::Good)
/// verdict names the signer's fingerprint; whether that key is the sender's is the caller's to
/// decide.
pub mod defaults {}

/// Security notes: advisories this crate lives with, what the crate does about unauthenticated
/// encryption and revocation, and what a caller should do.
///
/// The policy for reporting a vulnerability is in the repository's `SECURITY.md`.
///
/// # Known advisories in dependencies
///
/// Three advisories are listed in the repository's `deny.toml`, each with its reason, and CI
/// fails on any other. None has a fixed release in the dependency yet.
///
/// - **RUSTSEC-2023-0071** (`rsa` 0.9, the Marvin attack): RSA decryption time depends on the
///   ciphertext. This crate decrypts with `rsa` in S/MIME (PKCS#1 v1.5 and RSAES-OAEP key
///   transport), and rPGP decrypts OpenPGP session keys with RSA keys through the same crate.
///   *Exposure*: a program that decrypts attacker-chosen ciphertexts and lets the attacker time
///   each attempt, over many attempts, gives an oracle. A mail client that decrypts a person's
///   own mail on their own machine, and sends no answer anywhere, does not. A service that opens
///   mail for others, or that reports the result of each decryption to the sender, does. *Why it
///   is accepted*: the crate's callers are mail clients, the keys are the user's own, there is
///   no remote timing channel, and no fixed `rsa` release exists. If you build a service, do not
///   use RSA decryption in this crate for ciphertexts you did not expect, and do not report to
///   the sender how long a step took, as the `rsa` crate's decryption is not constant time. The
///   reasons this crate gives, and the path to them, do not tell the failures apart: a key that
///   does not unwrap and a key of the wrong size are rejected implicitly (see below), and with
///   the padding that does not decode and the tag that does not hold they are all
///   [`Damaged`](crate::smime::UnreadableReason::Damaged). RSA signing
///   (S/MIME) is blinded with the random number generator it is given, which closes the timing
///   channel of the same advisory for signatures; decryption is not blinded, because opening a
///   message takes no random number generator to blind it with. What stays is the `rsa` crate's
///   own non-constant-time decryption, which this crate cannot fix.
/// - **RUSTSEC-2026-0387** (`crypto-bigint` 0.5, reached through rPGP's X448): non-constant-time
///   arithmetic, with the same local-key reasoning as above. It goes when rPGP moves past
///   `crypto-bigint` 0.5.
/// - **RUSTSEC-2026-0620** (`curve25519-dalek` 4, reached through rPGP's X25519 and Ed25519): a
///   wrong result in the AVX-512 backend, which version 4 selects only when built with nightly
///   Rust. Builds on stable Rust are not affected. It goes when rPGP moves to
///   `curve25519-dalek` 5.
///
/// # Malleable encryption (EFAIL)
///
/// CBC-mode encryption (most S/MIME mail, and the only kind this crate writes) does not prove
/// the content unchanged: a changed ciphertext decrypts to changed text, and an attacker who can
/// predict part of the plaintext can arrange for remote content in a decrypted HTML message to
/// carry the rest of the message away (EFAIL, 2018).
///
/// What the crate does about it is report what it knows, and not render anything:
///
/// - S/MIME: [`Encryption::Decrypted`](crate::smime::Encryption::Decrypted) is CBC, which did
///   not prove the content unchanged. [`Encryption::DecryptedAuthenticated`](crate::smime::Encryption::DecryptedAuthenticated)
///   is AES-GCM in authenticated enveloped data (RFC 5083), whose tag was checked. AES-GCM
///   outside authenticated enveloped data is refused
///   ([`GcmOutsideAuthenticatedData`](crate::smime::UnreadableReason::GcmOutsideAuthenticatedData)),
///   and so is CBC inside authenticated enveloped data
///   ([`CbcInAuthenticatedData`](crate::smime::UnreadableReason::CbcInAuthenticatedData)): CBC
///   has no tag, so a message of it re-wrapped as authenticated would otherwise be called
///   authenticated. A failed tag and CBC padding that does not decode are both
///   [`Damaged`](crate::smime::UnreadableReason::Damaged), as is every other failure once the
///   content key is looked for: the reason is no oracle.
///   Key-unwrap failures are rejected implicitly, as draft-irtf-cfrg-rsa-guidance and OpenSSL 3.2
///   do for PKCS#1 v1.5: a key that does not unwrap, or unwraps to a size the content algorithm
///   does not take, is replaced by a stand-in derived from the private key and the wrapped bytes,
///   and the content is decrypted with it by the same code as with a real key, so it fails at
///   the padding or the tag with the same reason by the same path (RSAES-OAEP is treated the
///   same, for uniformity). With several recipient infos for the user's identities, each is tried
///   in the message's order, which is not secret. The remaining caveat is the one of the Marvin
///   note above, the `rsa` crate's own decryption.
/// - OpenPGP: only the integrity-protected packet (SEIPD, RFC 9580 section 5.13) is decrypted.
///   Its modification detection code is checked as the content is read to its end, and a failure
///   is [`UnreadableReason::Content`](crate::openpgp::UnreadableReason::Content). The obsolete
///   symmetrically encrypted data packet (RFC 4880 tag 9) has no integrity code, and RFC 9580
///   section 5.7 forbids decrypting it without the user's opt-in, which this crate has no way
///   to give: such a message is refused before any key is tried, as
///   [`Encryption::Unreadable`](crate::openpgp::Encryption::Unreadable) with
///   [`UnreadableReason::Decryption`](crate::openpgp::UnreadableReason::Decryption), so
///   [`Encryption::Decrypted`](crate::openpgp::Encryption::Decrypted) always means the
///   integrity code held.
///
/// A caller that shows decrypted mail should never load remote content (images, stylesheets,
/// links followed automatically) from a message that is
/// [`Decrypted`](crate::smime::Encryption::Decrypted) rather than authenticated, should not mix
/// decrypted content with other content in one rendering, and should treat a good signature
/// *inside* CBC encryption as covering the content it signs, not the unsigned wrapper. A good
/// signature is the authentication; the encryption alone is not.
///
/// # No certificate revocation checking
///
/// There is no CRL download and no OCSP request: nothing here touches the network, so an X.509
/// certificate's revocation is never known. A revoked S/MIME certificate whose chain is
/// otherwise sound is
/// [`Good`](crate::smime::Verification::Good). The same holds for a BIMI mark certificate in
/// [`vmc::verify`](crate::vmc::verify).
///
/// What the caller should do: if revocation matters to it, fetch the CRLs or OCSP responses (or
/// ask its operating system's verifier) itself, over a channel it controls, and check the
/// certificate it got from [`Opened::signer`](crate::smime::Opened::signer) or
/// [`Signer::cert`](crate::smime::Signer::cert) before it says "good" to the user; and keep a
/// list of certificates it has been told are revoked. OpenPGP is different: revocation signatures
/// are part of the key and are honoured (see [`defaults`]), but only if the caller has the
/// current key (refresh keys from the user's sources before relying on them).
///
/// The certificate path check is also short of RFC 5280 in these ways: no name constraints, no
/// policy constraints (and policy qualifiers, mappings and `inhibitAnyPolicy` are not read), and a
/// chain of at most 8 certificates. What it does check of an issuer (also for
/// [`vmc::verify`](crate::vmc::verify)): basic constraints with `cA` set, `keyCertSign` when it
/// states a key usage, a `pathLenConstraint` (RFC 5280 section 4.2.1.9) that allows the
/// certification authorities below it, not counting self-issued ones, and an extended key usage,
/// when it states one, that allows the purpose (mail, or marks). A trust anchor's own constraint
/// binds the whole path, and an anchor's other extensions are not looked at. A certificate in the
/// path, the signer's included, with a critical extension this crate does not process is not
/// believed (RFC 5280 section 4.2): that includes name constraints and policy constraints marked
/// critical, so a CA that depends on them to stay within its names is refused, not trusted
/// without them. The signed and the outer signature algorithm fields of a certificate must be
/// the same (section 4.1.1.2). A certificate signed with SHA-1 or MD5 is never believed as an
/// issuer's work, [`allow_deprecated`](crate::smime::Keys::allow_deprecated) or not: that flag
/// is for the signature on the message, not for the chain.
///
/// # Several signers
///
/// An S/MIME signature may carry several signers. The verdict is the best of theirs: a good one,
/// else one whose certificate falls short, else a bad one, else an unknown one, and
/// [`Opened::signer`](crate::smime::Opened::signer) is the signer who earned it. The signers are
/// not alternatives to each other and none of them is the others' business: one that is good
/// for the sender is enough, and a gateway, a list or an attacker adding a signer that is bad
/// cannot take the verdict away from the real one. It cannot give it either: each signer's
/// certificate must still name every address of the `From`, so a signer who is somebody else
/// earns nothing. At most [`Limits::max_signatures`](crate::Limits::max_signatures) are checked.
///
/// # Protected headers
///
/// Headers carried inside a signed or encrypted entity (RFC 9788, in its widely read
/// `protected-headers="v1"` form) replace the outer ones in
/// [`Opened::message`](crate::openpgp::Opened::message) by two rules.
///
/// - The fields that name people, `From`, `Sender`, `Reply-To`, `To` and `Cc`, replace the
///   outer ones only under a good signature that covers the entity **and** only when the inner
///   `From` is one field with one mailbox that the signer's certificate (S/MIME) or key's user
///   ids (OpenPGP) names. A good signature proves who signed, not that the headers the signed
///   content claims are theirs: without the second condition a correspondent whose certificate
///   is valid for their own address could sign a content whose `From` and `To` say anything, and
///   the reader would see it as the sender's. Otherwise whoever holds the recipient's public key
///   could encrypt a message that claims any `From`, and without a good signature the outer
///   fields stay in every case.
/// - `Date`, `Message-ID`, `In-Reply-To`, `References`, `Keywords` and `Comments` replace under
///   any good signature that covers the entity. Nothing else does: trace and policy fields a
///   signer could forge to steer the reader (`Received`, `Return-Path`,
///   `Authentication-Results`, `ARC-*`, `DKIM-Signature`, `List-*`, `Resent-*`,
///   `Mail-Reply-To`, `Mail-Followup-To`, `Disposition-Notification-To`, `BIMI-*`, `X-*`, and
///   so on) keep the outer value even under a good signature, and are only listed in
///   `protected_headers`. `Subject` also replaces without a signature: the
///   outer header hides it on purpose (`...`) and it names nobody, so it is shown from inside
///   an encrypted part whether or not a signature covers it.
///
/// An OpenPGP entity that does not declare `protected-headers="v1"` on its `Content-Type` has no
/// protected headers: what is in it besides its `Content-*` fields is not read as header fields
/// of the message.
///
/// A good signature does not say who the message was for: whoever can read a message that is
/// signed and encrypted can encrypt it again to someone else, unchanged (surreptitious
/// forwarding), and the `To` inside will still be the original's. Treat the inner recipients as
/// the sender's claim, not as proof that the message was meant for the reader.
///
/// What does not replace stays as the outer message had it, and the inner fields are all listed
/// apart as `protected_headers` for a caller that wants to decide for itself. `Content-*` and
/// `MIME-Version` always come from the inner entity, since they describe it. `Autocrypt-Gossip`
/// is for the program and is left out of the shown message.
///
/// A signed message can still be forwarded to someone it was not written to, with its
/// signature intact (surreptitious forwarding): the signature does not name the recipients, and
/// the inner `To` is the signer's claim of them, shown only when it is the signer's own. A
/// caller that must know a message was meant for it compares the recipients itself.
///
/// # Ambiguous structure is refused
///
/// A part that more than one reader could read differently is an error
/// ([`ErrorKind::Malformed`](crate::ErrorKind::Malformed)), never a guess. A signed or encrypted
/// part, or either of its first two children, with more than one `Content-Type` or more than one
/// `Content-Transfer-Encoding` field is refused: `mail-parser` takes the last of them, other
/// readers the first, and a forger could choose which one the signature or the decryption is
/// judged by and which one the user sees. A message with more than one `From` field, which an
/// S/MIME signature is about to be judged against, is refused for the same reason, and so is a
/// `multipart/signed` with other than two parts (RFC 1847 section 2.1: a reader that takes the
/// first two and one that takes the last two would verify different bytes). A `From` with several
/// mailboxes is allowed, and the certificate must name every one of them. A `multipart/signed` whose delimiter or whose two
/// parts' ends were found only in the middle of a line (`FALLBACK_DELIMITER`) is not split, so
/// a signature is checked over the parts as a strict reader of RFC 2046 finds them. A message its
/// parser cut short at a part or depth limit is
/// [`Limit::Parts`](crate::Limit::Parts), not a message with nothing in it: what was not parsed
/// cannot be said not to hold a signature. Nesting below 16 levels is not looked into.
///
/// # Secrets in memory
///
/// - [`Passphrase`](crate::Passphrase) holds its text in a `Zeroizing<String>`: wiped when
///   dropped, and never printed (`Debug` prints `Passphrase(<redacted>)`; it is not `Display`,
///   `PartialEq` or `Hash`).
/// - The `Debug` of an OpenPGP [`SecretKey`](crate::openpgp::SecretKey), an
///   [`Unlocking`](crate::openpgp::Unlocking), an S/MIME [`PrivateKey`](crate::smime::PrivateKey)
///   and an [`Identity`](crate::smime::Identity) prints what it is and nothing of its material.
/// - [`SecretKey::to_armored_string`](crate::openpgp::SecretKey::to_armored_string),
///   [`PrivateKey::to_pkcs8_der`](crate::smime::PrivateKey::to_pkcs8_der) and
///   [`to_pkcs8_pem`](crate::smime::PrivateKey::to_pkcs8_pem) return `Zeroizing` values. Inside
///   S/MIME decryption the unwrapped content key and the decrypted content are `Zeroizing`
///   until they are handed back. The RustCrypto key types an S/MIME private key holds wipe
///   themselves on drop.
/// - What is **not** wiped: the `message` of an [`Opened`](crate::openpgp::Opened), which is
///   plaintext the caller is to show and not to keep (this crate keeps it nowhere), the copies
///   of decrypted plaintext made once it leaves decryption (the part tree and the message built
///   from it, in both formats; the buffers hold nothing the caller does not get back), and
///   whatever rPGP holds of a secret key or a passphrase it was given: this crate hands rPGP a
///   copy of the passphrase's text, and does not audit rPGP's own handling of it.
pub mod security {}

/// What a reader might expect and will not find, and why.
///
/// # Things that need I/O
///
/// This crate has none, by design. These belong to the caller:
///
/// - **Fetching Web Key Directory keys, keyserver lookups, LDAP and DNS (DANE) lookups of
///   certificates and keys.** [`openpgp::wkd::Urls`](crate::openpgp::wkd::Urls) says where to
///   fetch, and [`key_for_address`](crate::openpgp::wkd::key_for_address) says what the answer
///   means. Fetching is the caller's, over its own HTTP client with its own redirect and size
///   policy.
/// - **CRL and OCSP revocation checking.** See [`security`].
/// - **The system's trust anchors, a keyring, a certificate store.** Keys and anchors arrive as
///   values.
/// - **Fetching a BIMI record's `a=` and `l=` files**, and the DNS lookup of the record.
///   [`vmc::verify`](crate::vmc::verify) takes the PEM bytes.
/// - **The clock and randomness.** Both are arguments.
///
/// # Algorithms refused or not read
///
/// - **S/MIME version 2 algorithms and weak ones.** MD5 anywhere, RC2 (including the 40-bit and
///   128-bit RC2 of old PKCS#12 files) and single DES are always refused (RFC 8551 section 2.7,
///   RFC 8550 section 6). SHA-1 signatures and triple DES are refused once the caller's clock is
///   past their cutoffs unless [`allow_deprecated`](crate::smime::Keys::allow_deprecated). An
///   RC2-protected PKCS#12 file is refused with a word on exporting it again.
/// - **Elliptic-curve key agreement for S/MIME encryption.** An ECDH recipient is
///   [`RecipientId::KeyAgreement`](crate::smime::RecipientId::KeyAgreement): an EC certificate
///   signs and can be verified, but mail cannot be encrypted to it or decrypted by it here.
/// - **RSASSA-PSS signatures, DSA, EdDSA in S/MIME, ECDSA on other curves than P-256 and P-384,
///   SHA-3.** Unsupported ([`BadSignature::Unsupported`](crate::smime::BadSignature::Unsupported)
///   or [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported) for a key). RFC 8551 section
///   2.3 asks a receiving agent for RSASSA-PSS, so this crate is not a conforming S/MIME 4.0
///   receiver, and mail from programs that sign with it is reported unsupported. A signature
///   by an RSA key past [`Limits::rsa_bits`](crate::Limits::rsa_bits) (the RSA implementation
///   reads at most 4096 bits) is
///   [`BadSignature::Unsupported`](crate::smime::BadSignature::Unsupported), not a forgery.
///   With the default `rsa_bits` (2048 to 4096) a message signed with a 1024-bit certificate
///   therefore reads as that, not as a bad signature; [`Limits::with_rsa_bits`](crate::Limits::with_rsa_bits)
///   lowers the floor for a caller that accepts such keys.
///   RSAES-OAEP is read with SHA-1 or SHA-2 hashes and MGF1; the label is taken as empty, as
///   S/MIME has it.
/// - **CMS compressed data (RFC 3274)** and other CMS content types than signed, enveloped,
///   authenticated-enveloped and (inside PKCS#12) encrypted data:
///   [`UnreadableReason::ContentType`](crate::smime::UnreadableReason::ContentType).
/// - **PKCS#12 files protected by a public key, PBMAC1 (RFC 9579), and files with no integrity
///   check.** Refused as [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported). A file with
///   no MAC is one nothing vouches for, from its password to its contents; export it again with
///   one.
/// - **OpenPGP BZip2 compression.** rPGP's default feature that provides it is off: its C-derived
///   implementation is under the bzip2-1.0.6 licence, which the workspace's licence allow-list
///   does not name. GnuPG compresses with ZIP or ZLIB, which rPGP reads without it. A
///   BZip2-compressed message is reported as
///   [`UnreadableReason::Decompression`](crate::openpgp::UnreadableReason::Decompression), not
///   guessed at.
/// - **Version 3 OpenPGP keys.** Their MD5 fingerprint is neither of the two lengths a
///   [`Fingerprint`](crate::openpgp::Fingerprint) has; they are refused when read.
///
/// # Other implementations
///
/// - **Sequoia (`sequoia-openpgp`).** LGPL, and it stays out. rPGP is MIT OR Apache-2.0, which
///   this workspace's licence allow-list permits.
///
/// # Out of scope: belongs to the caller
///
/// - **Trust.** Whose key or certificate is whose, the web of trust, key certification, trust
///   on first use, and what to show the user. A good verdict names the signer; the caller maps
///   it to a person. The Autocrypt state machine (keeping a peer's last-seen key, deciding when
///   to encrypt by default) is the caller's; the crate reads and writes the header.
/// - **Key management.** Storing keys, locking them with a passphrase prompt, refreshing from
///   a keyserver. The crate can lock a key
///   ([`SecretKey::with_passphrase`](crate::openpgp::SecretKey::with_passphrase)) and read a
///   PKCS#12 file, and does no more.
/// - **The Autocrypt Setup Message** (key transfer between devices).
/// - **S/MIME header protection** (RFC 8551 section 3.1 wrapped `message/rfc822`): the subject of
///   an encrypted message travels in the clear, as every S/MIME program has always sent it.
///   OpenPGP has header protection ([`defaults`]).
/// - **Message building and parsing.** The crate signs and encrypts the bytes it is given; the
///   caller's mail library built them. The crate does not render, sanitize or interpret the
///   decrypted body.
/// - **SVG safety of a BIMI logo**, and the SVG Tiny PS profile, the mark type and the
///   trademark claims of a mark certificate. [`vmc::verify`](crate::vmc::verify) proves the
///   certificate vouches for the bytes of the logo, nothing about what the logo does; the
///   caller must sanitize the SVG before it renders it.
pub mod not_supported {}

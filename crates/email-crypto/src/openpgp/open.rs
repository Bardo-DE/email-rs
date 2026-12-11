//! Reading: a received message decrypted and its signature checked, on demand.
//!
//! Handles PGP/MIME (RFC 3156) — `multipart/encrypted` and `multipart/signed`, at the top or,
//! for a signature, nested inside something else — and inline PGP in a plain-text message as a
//! read-only fallback. The message is read as the caller's own `mail-parser` read it: [`open`] and
//! [`recipients`] take its [`MessageRef`]. What comes back is a whole message again, ready for a
//! message parser: the decrypted or signed content under the original header, with any protected
//! headers from inside the encrypted part in place of the outer ones.
//!
//! Which of those fields a reader may believe is narrow. A field written inside the content is
//! the sender's statement only when the content declares `protected-headers="v1"` on its
//! `Content-Type` (RFC 9788 section 2), and it replaces the outer one only under a good
//! signature, and, for the fields that name people, only when the signer's key names the address
//! the message says it is from. A good signature does not say who the message was for: whoever
//! can read an encrypted-and-signed message can encrypt it again, unchanged, to somebody else
//! (surreptitious forwarding), and the `To` and `Cc` inside will still say what they said. Treat
//! them as the sender's claim about the recipients, and not as proof the message was meant for
//! the reader.

use super::autocrypt::{Header, gossip_of};
use super::keys::{find, find_line};
use super::rpgp::{convert_fingerprint, convert_key_id, is_refused_hash};
use super::standing::{self, Problem};
use super::{Fingerprint, KeyId, Keys, PublicKey, Unlocking};
use crate::common::comma_separated;
use crate::coverage::covering;
use crate::entity::{
    MAX_DEPTH, check_parts, check_unambiguous, concat, crlf, entity, has_protocol, is_type, parser,
    shown, signed_pair,
};
use crate::time::unix_secs;
use crate::wire::{self, CRLF};
use crate::{Coverage, Error, Format, Limit, Limits, Result};
use mail_parser::{HeaderName, Headers, MessagePart, MessageRef};
use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, Message, TheRing};
use pgp::composed::{Edata, SignedPublicSubKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::types::{Password, VerifyingKey};
use std::borrow::Cow;
use std::fmt;
use std::ops::ControlFlow;

/// How far past the reader's clock a signature's creation time may be before it is refused as
/// made in the future: a day, for clocks that disagree.
const CLOCK_SKEW: u64 = 24 * 60 * 60;

/// When a SHA-1 signature stops being believed, as seconds after the epoch: 2021-01-01T00:00:00Z,
/// the cutoff S/MIME uses. Compared with the caller's clock and never with the signature's own
/// date, which its maker chooses: a forger would choose one before the cutoff.
const SHA1_CUTOFF: u64 = 1_609_459_200;

/// A key a signature may have been made by: a certificate's primary key or one of its subkeys.
#[derive(Clone, Copy)]
enum Candidate<'a> {
    Primary(&'a PublicKey),
    Sub(&'a PublicKey, &'a SignedPublicSubKey),
}

impl Candidate<'_> {
    fn key(&self) -> &dyn VerifyingKey {
        match self {
            Candidate::Primary(cert) => &cert.inner.primary_key,
            Candidate::Sub(_, sub) => *sub,
        }
    }

    /// Whether `signature` is this key's over exactly `data`.
    fn signed(&self, signature: &Signature, data: &[u8]) -> bool {
        match self {
            Candidate::Primary(cert) => signature.verify(&cert.inner.primary_key, data).is_ok(),
            Candidate::Sub(_, sub) => signature.verify(*sub, data).is_ok(),
        }
    }

    /// Whether the key is for signing (RFC 9580 section 5.2.3.29).
    fn signs(&self) -> bool {
        match self {
            Candidate::Primary(cert) => {
                use pgp::types::KeyDetails as _;
                standing::primary_signs(
                    &cert.inner.details,
                    cert.inner.primary_key.algorithm().can_sign(),
                )
            }
            // A subkey is a signer only when the primary key has the subkey's own word that it
            // belongs to it (the back-signature), whatever its flags: see `standing::backsigned`.
            Candidate::Sub(cert, sub) => {
                standing::subkey_signs(sub) && standing::backsigned(&cert.inner, sub)
            }
        }
    }

    /// What the key says about itself at `now` (whole seconds since the epoch), which a good
    /// signature made while it was valid does not depend on.
    fn status(&self, now: u64) -> KeyStatus {
        let standings = self.standings();
        KeyStatus {
            expired: standings.iter().any(|standing| standing.expired_at(now)),
            revoked: standings.iter().any(standing::Standing::is_revoked),
            revocation_unverified: match self {
                Candidate::Primary(cert) => cert.primary_unverified(),
                Candidate::Sub(cert, sub) => {
                    cert.primary_unverified() || cert.subkey_unverified(sub)
                }
            },
        }
    }

    /// The standing of every key a signature by this one depends on: the primary key, and for a
    /// subkey, the subkey too.
    fn standings(&self) -> Vec<standing::Standing> {
        match self {
            Candidate::Primary(cert) => vec![cert.standing()],
            Candidate::Sub(cert, sub) => vec![cert.standing(), cert.subkey_standing(sub)],
        }
    }
}

/// Why a signature that matches its bytes is still not accepted: something about the signature
/// itself, checked at the reader's clock, or about the key that made it, checked at the moment
/// the signature says it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureProblem {
    /// It is not a signature over a document: its type is not binary (0x00) or text (0x01)
    /// (RFC 9580 section 5.2.1). A certification or a binding made to look like one is refused.
    WrongType,
    /// It states no creation time (RFC 9580 section 5.2.3.11), so no time can be checked.
    NoCreationTime,
    /// It says it was made more than a day after now.
    MadeInTheFuture,
    /// Its signature expiration time (RFC 9580 section 5.2.3.18) has passed.
    Expired,
    /// The key that made it is not for signing: not flagged for it (RFC 9580 section 5.2.3.29),
    /// or a subkey that does not carry a valid back-signature (a primary key binding signature,
    /// RFC 9580 section 5.2.1, type 0x19) proving it agrees to belong to the primary key.
    KeyCannotSign,
    /// The key that made it did not exist yet at the signature's time.
    KeyNotYetValid,
    /// The key that made it, or the key it belongs to, had expired by the signature's time
    /// (RFC 9580 section 5.2.3.13). A key that expired after the signature was made still made a
    /// good signature.
    KeyExpired,
    /// The key that made it, or the key it belongs to, is revoked (RFC 9580 section 5.2.3.31):
    /// by a hard revocation (compromised, no reason, or any other reason than the two below),
    /// whenever the signature was made, or by a soft one (superseded, retired) made at or before
    /// the signature's time. A signature made before a soft revocation stands.
    KeyRevoked,
    /// It was made with a hash that is not accepted: MD5 or RIPEMD-160 always, and SHA-1 once the
    /// reader's clock is past 2020, unless [`Keys::allow_deprecated`] says to read old mail.
    WeakHash,
}

impl fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignatureProblem::WrongType => "it is not a signature over a document",
            SignatureProblem::NoCreationTime => "it states no creation time",
            SignatureProblem::MadeInTheFuture => "it was made in the future",
            SignatureProblem::Expired => "the signature has expired",
            SignatureProblem::KeyCannotSign => "the key is not for signing",
            SignatureProblem::KeyNotYetValid => "the key did not exist yet",
            SignatureProblem::KeyExpired => "the key has expired",
            SignatureProblem::KeyRevoked => "the key is revoked",
            SignatureProblem::WeakHash => "it was made with a hash that is not accepted",
        })
    }
}

impl From<Problem> for SignatureProblem {
    fn from(problem: Problem) -> SignatureProblem {
        match problem {
            Problem::NotYetValid => SignatureProblem::KeyNotYetValid,
            Problem::Expired => SignatureProblem::KeyExpired,
            Problem::Revoked => SignatureProblem::KeyRevoked,
        }
    }
}

/// What is wrong with `signature` as made by `candidate`, `now` being the reader's clock (seconds
/// since the epoch), besides its bytes not matching: `None` when nothing is. The signature is
/// judged by the clock, and the key at the signature's own creation time.
fn problem_with(
    signature: &Signature,
    candidate: Candidate<'_>,
    now: u64,
    allow_deprecated: bool,
) -> Option<SignatureProblem> {
    let weak = signature.hash_alg().is_some_and(|hash| {
        is_refused_hash(hash)
            || (hash == HashAlgorithm::Sha1 && !allow_deprecated && now >= SHA1_CUTOFF)
    });
    if weak {
        return Some(SignatureProblem::WeakHash);
    }
    if !matches!(
        signature.typ(),
        Some(SignatureType::Binary | SignatureType::Text)
    ) {
        return Some(SignatureProblem::WrongType);
    }
    let Some(created) = signature.created().map(|at| u64::from(at.as_secs())) else {
        return Some(SignatureProblem::NoCreationTime);
    };
    if created > now.saturating_add(CLOCK_SKEW) {
        return Some(SignatureProblem::MadeInTheFuture);
    }
    if let Some(secs) = signature
        .signature_expiration_time()
        .and_then(|duration| duration.as_secs())
        && now >= created.saturating_add(u64::from(secs))
    {
        return Some(SignatureProblem::Expired);
    }
    if !candidate.signs() {
        return Some(SignatureProblem::KeyCannotSign);
    }
    // Each key's standing at the signature's time, the first problem found: a key that expired
    // or was retired afterwards still made this signature while it was valid, and a hard
    // revocation fails it at any time (RFC 9580 section 5.2.3.31).
    candidate
        .standings()
        .into_iter()
        .find_map(|standing| standing.problem_when_signed(created))
        .map(SignatureProblem::from)
}

/// What a signer's key says about itself at the reader's clock, beside the verdict on the
/// signature, which judges the key at the moment the signature says it was made.
///
/// That moment is the signer's own claim: a signature carries a creation time its maker chooses.
/// Someone who holds a key that has since expired, or that its owner retired or superseded
/// (a soft revocation, which leaves what it signed before standing), can sign now and date the
/// signature before that, and it is [`Verification::Good`]. Only a hard revocation (compromised,
/// or with no reason) voids what a key signed at any time. A caller that does not want to believe
/// a key that is no longer in good standing, whatever the signature says of the time it was made,
/// reads this: the clock is [`Keys::now`], and the key is the signing key and the primary key it
/// is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct KeyStatus {
    /// The key's expiration time has passed at `now`.
    pub expired: bool,
    /// A revocation signature on the key holds, soft or hard, made at any time.
    pub revoked: bool,
    /// A revocation by a key this one names as its designated revoker is there, and the revoker's
    /// public key was not among [`Keys::public`], so it could not be checked: whether the key is
    /// revoked is not known. A caller that wants to be sure treats it as revoked.
    pub revocation_unverified: bool,
}

impl KeyStatus {
    /// Whether the key is neither expired nor revoked now, and no revocation of it is waiting for
    /// its revoker's key to be checked.
    #[must_use]
    pub fn is_current(self) -> bool {
        !self.expired && !self.revoked && !self.revocation_unverified
    }
}

/// What checking a message's signature found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verification {
    /// The message carries no OpenPGP signature.
    NoSignature,
    /// Signed by the key named, and the signed bytes are the bytes here.
    Good {
        /// The fingerprint of the public key that made the signature.
        signer: Fingerprint,
        /// How much of the message it covers.
        coverage: Coverage,
        /// Whether the signer's key is expired or revoked now. A good signature was made while
        /// the key was valid by its own account of the time; see [`KeyStatus`].
        key_now: KeyStatus,
    },
    /// The signature matches the bytes and a key given, and is still not accepted: the
    /// signature or the key fails a check that needs the clock or the key's own statements.
    Invalid {
        /// The fingerprint of the public key that made the signature.
        signer: Fingerprint,
        /// What is wrong.
        problem: SignatureProblem,
        /// How much of the message it covers.
        coverage: Coverage,
    },
    /// A signature is there, and it does not match the bytes, or the key it claims.
    Bad {
        /// How much of the message it claims to cover.
        coverage: Coverage,
    },
    /// Signed by a key among none given, so nothing can be said either way.
    UnknownKey {
        /// The id of the key that made the signature.
        issuer: KeyId,
        /// How much of the message it covers.
        coverage: Coverage,
    },
}

/// What opening a message's encryption found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Encryption {
    /// Not encrypted.
    NotEncrypted,
    /// Encrypted, and opened with a key given; what comes back is the decrypted content.
    Decrypted,
    /// Encrypted to keys none of which was given as a secret key.
    CannotDecrypt {
        /// The keys it is encrypted to.
        to: Vec<KeyId>,
    },
    /// Encrypted to the given key `key`, whose secret half is passphrase-protected, and no
    /// passphrase (or the wrong one) was given.
    Locked {
        /// The key that needs the passphrase.
        key: Fingerprint,
    },
    /// Encrypted to a key given, and the content could not be read: damaged, tampered with, or
    /// in a form this library does not read.
    Unreadable {
        /// What went wrong.
        why: UnreadableReason,
    },
}

impl fmt::Display for Verification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verification::NoSignature => f.write_str("no signature"),
            Verification::Good {
                signer,
                coverage,
                key_now,
            } => write!(
                f,
                "good signature from key {signer}{}{}",
                covering(*coverage),
                match (key_now.revoked, key_now.expired) {
                    (true, _) => ", a key that has since been revoked",
                    (false, true) => ", a key that has since expired",
                    (false, false) => "",
                }
            ),
            Verification::Invalid {
                signer,
                problem,
                coverage,
            } => write!(
                f,
                "signature from key {signer} is not accepted: {problem}{}",
                covering(*coverage)
            ),
            Verification::Bad { coverage } => {
                write!(f, "bad signature{}", covering(*coverage))
            }
            Verification::UnknownKey { issuer, coverage } => {
                write!(f, "signed by unknown key {issuer}{}", covering(*coverage))
            }
        }
    }
}

impl fmt::Display for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Encryption::NotEncrypted => f.write_str("not encrypted"),
            Encryption::Decrypted => f.write_str("encrypted"),
            Encryption::CannotDecrypt { to } => {
                f.write_str("encrypted to keys none of which is held: ")?;
                comma_separated(f, to)
            }
            Encryption::Locked { key } => {
                write!(f, "encrypted to key {key}, which needs its passphrase")
            }
            Encryption::Unreadable { why } => write!(f, "encrypted, and unreadable: {why}"),
        }
    }
}

/// Why an OpenPGP message that should be readable could not be (RFC 9580 sections 5.13, 5.6
/// and 5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnreadableReason {
    /// The packets, or their ASCII armor, do not parse as an OpenPGP message.
    Message,
    /// The session key or the encrypted data could not be decrypted: damaged, an algorithm
    /// this library does not read, or encrypted data with no integrity protection (the
    /// symmetrically encrypted data packet of RFC 4880, which RFC 9580 section 5.7 forbids
    /// decrypting without the user's opt-in, and which this library never decrypts).
    Decryption,
    /// The compressed data could not be unpacked: damaged, or compressed with BZip2, which this
    /// library does not read.
    Decompression,
    /// The content could not be read to its end, where the integrity code is checked: damaged
    /// or tampered with.
    Content,
}

impl fmt::Display for UnreadableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UnreadableReason::Message => "the OpenPGP message could not be read",
            UnreadableReason::Decryption => "the message could not be decrypted",
            UnreadableReason::Decompression => "the compressed data could not be unpacked",
            UnreadableReason::Content => {
                "the content failed its integrity check: damaged or tampered with"
            }
        })
    }
}

/// A message opened for reading.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Opened {
    /// The message as the reader should show it: decrypted, or with the signature part taken
    /// off, under the original header. Parse it with a message parser such as `mail-parser`.
    /// Plaintext: not to be stored, and it is kept nowhere by this crate.
    pub message: Vec<u8>,
    /// Whether and how the message was encrypted.
    pub encryption: Encryption,
    /// What checking its signature found.
    pub verification: Verification,
    /// The header fields the decrypted or signed content carried itself (protected headers), as
    /// name and unfolded value, whether or not the message above shows them. Only content that
    /// declares `protected-headers="v1"` on its `Content-Type` (RFC 9788 section 2) has any;
    /// without that, what the content holds besides its `Content-*` fields is not read as
    /// header fields of the message.
    ///
    /// They replace the outer ones in [`message`](Opened::message) only under a good signature
    /// whose key names the address the inner `From` is — otherwise whoever holds the recipient's
    /// public key could encrypt a message that claims any `From` — except `Subject`, which the
    /// outer header hides on purpose and which names nobody, and which is replaced without a
    /// signature too. A caller that wants an unsigned inner field decides for itself.
    pub protected_headers: Vec<(String, String)>,
    /// `Autocrypt-Gossip` headers found inside the encrypted part: what the sender's program
    /// says the other recipients' keys are. Only when the message was decrypted here (an
    /// unencrypted one has none, since anybody could have written them), and only those whose
    /// address is a `To` or `Cc` recipient of the message, inside or outside. Whether to believe
    /// them is the caller's to decide: they are as good as the sender, which a
    /// [`Verification::Good`] signature on the message is the evidence for.
    pub gossip: Vec<Header>,
}

/// The key ids an encrypted message is encrypted to (its public-key encrypted session key
/// packets, RFC 9580 section 5.1), so the caller can fetch only those secret keys. `None` when
/// the message is not encrypted.
///
/// `message` is the message the caller parsed. A message larger than [`Limits::max_input`], with
/// more than [`Limits::max_parts`] MIME parts, or that its parser cut short at its own limit is
/// an [`ErrorKind::LimitExceeded`](crate::ErrorKind) error rather than a message with nobody in
/// it.
///
/// # Errors
///
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind) as described, with [`Limit::Input`] or
/// [`Limit::Parts`]; [`ErrorKind::Malformed`](crate::ErrorKind) with
/// [`Format::OpenPgp`] when the encrypted part has more than one `Content-Type` or
/// `Content-Transfer-Encoding` field (ambiguous structure is refused). A message that holds no
/// OpenPGP, or an OpenPGP message that does not parse, is `Ok(None)`.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use email_crypto::mail_parser::MessageParser;
/// use email_crypto::openpgp::{self, Options};
/// use email_crypto::rand::rngs::OsRng;
/// use email_crypto::Limits;
/// use std::time::SystemTime;
///
/// let now = SystemTime::now();
/// let bob = openpgp::generate("Bob <bob@example.org>", now, &mut OsRng)?;
/// let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
///                 MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
/// let sealed = openpgp::encrypt(message, &[bob.public()], now, &Options::default(), &mut OsRng)?;
/// let parsed = MessageParser::new().parse(&sealed).ok_or("not a message")?;
/// let to = openpgp::recipients(parsed.root(), &Limits::default())?.ok_or("not encrypted")?;
/// assert!(bob.public().key_ids().iter().any(|id| to.contains(id)));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
pub fn recipients(message: MessageRef<'_>, limits: &Limits) -> Result<Option<Vec<KeyId>>> {
    limits.check_input(message.raw().len())?;
    check_parts(message, limits)?;
    let Some(payload) = encrypted_payload(message.root_part())? else {
        return Ok(None);
    };
    let Ok(encrypted) = message_from(&payload) else {
        return Ok(None);
    };
    Ok(match &encrypted {
        Message::Encrypted { esk, .. } => Some(key_ids_of(esk)),
        _ => None,
    })
}

/// `message` opened with `keys`: decrypted if it is encrypted and one of `keys.secret` opens it,
/// its signature checked against `keys.public` at `keys.now`. `None` when it carries no OpenPGP
/// at all.
///
/// `message` is the message the caller parsed, the root of a `mail_parser::Message` or a message
/// nested in one; the header forms the caller's parser was given do not matter. A message larger
/// than [`Limits::max_input`], with more than [`Limits::max_parts`] MIME parts (or that its
/// parser cut short at its own limit), or decrypting or decompressing to more than
/// [`Limits::max_output`] bytes is an [`ErrorKind::LimitExceeded`](crate::ErrorKind) error
/// rather than a message with nothing in it.
///
/// A signature is `Good` only when its bytes match, it is of a signing type, it has not expired
/// at `keys.now`, its hash is accepted (MD5 and RIPEMD-160 never, SHA-1 not once `keys.now` is
/// past 2020, unless [`Keys::allow_deprecated`]), and the key that made it is for signing (a
/// subkey only when its binding carries a valid back-signature) and, at the moment the signature
/// says it was made, was neither expired nor revoked (RFC 9580 sections 5.2.3.13, 5.2.3.29 and
/// 5.2.3.31). A key that has expired since, or been revoked as superseded or retired since, still
/// made a good signature before; a key revoked as compromised, or for no reason, made none.
/// Because the moment is the signer's claim, a `Good` carries [`KeyStatus`], what its key is
/// now, for a caller that wants to refuse a signature from a key no longer in good standing.
/// Whether the key is the sender's is the caller's to decide from the signer's fingerprint.
///
/// At most [`Limits::max_signatures`] signatures are considered: a message with more is a
/// [`Limit::Signatures`] error, as the check of each is work the sender chooses. rPGP verifies a
/// signature by hashing the data afresh, and offers no way to hash it once for several, so the
/// bound is what keeps the work in check.
///
/// A message that is encrypted and that no key given opens, or that cannot be read, is still
/// `Ok(Some(..))` with the reason in [`Opened::encryption`]: a verdict, not an error. The
/// returned [`Opened::message`] is then the original.
///
/// # Errors
///
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind) with [`Limit::Input`], [`Limit::Parts`],
/// [`Limit::Output`] or, for an RSA key in `keys` outside [`Limits::rsa_bits`],
/// [`Limit::RsaBits`] or [`Limit::Signatures`]; [`ErrorKind::Malformed`](crate::ErrorKind) with
/// [`Format::OpenPgp`] for
/// ambiguous structure (more than one `Content-Type` or `Content-Transfer-Encoding` field on a
/// signed or encrypted part, or one of its first two children).
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use email_crypto::mail_parser::MessageParser;
/// use email_crypto::openpgp::{self, Encryption, Keys, Options, Unlocking, Verification};
/// use email_crypto::rand::rngs::OsRng;
/// use email_crypto::Limits;
/// use std::time::SystemTime;
///
/// let now = SystemTime::now();
/// let ada = openpgp::generate("Ada <ada@example.org>", now, &mut OsRng)?;
/// let bob = openpgp::generate("Bob <bob@example.org>", now, &mut OsRng)?;
/// let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
///                 MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
/// let sealed = openpgp::sign_and_encrypt(
///     message,
///     &Unlocking::new(ada.clone(), ""),
///     &[bob.public(), ada.public()],
///     now,
///     &Options::default(),
///     &mut OsRng,
/// )?;
///
/// let keys = Keys::new(vec![ada.public()], vec![Unlocking::new(bob, "")], now);
/// let parsed = MessageParser::new().parse(&sealed).ok_or("not a message")?;
/// let opened = openpgp::open(parsed.root(), &keys, &Limits::default())?.ok_or("no OpenPGP")?;
/// assert_eq!(opened.encryption, Encryption::Decrypted);
/// assert!(matches!(opened.verification, Verification::Good { .. }));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
pub fn open(message: MessageRef<'_>, keys: &Keys, limits: &Limits) -> Result<Option<Opened>> {
    limits.check_input(message.raw().len())?;
    check_parts(message, limits)?;
    // A key handed in to verify or decrypt with is held to the same RSA bounds as one read.
    keys.public
        .iter()
        .try_for_each(|key| key.check_rsa_bits(limits))?;
    keys.secret
        .iter()
        .try_for_each(|unlocking| unlocking.key().check_rsa_bits(limits))?;
    open_checked(message, keys, limits)
}

fn open_checked(message: MessageRef<'_>, keys: &Keys, limits: &Limits) -> Result<Option<Opened>> {
    let top = message.root_part();
    if is_encrypted(top) {
        let Some(payload) = encrypted_payload(top)? else {
            return Ok(None);
        };
        return open_encrypted(message, &payload, keys, limits).map(Some);
    }
    if is_signed(top) {
        check_unambiguous(top, Format::OpenPgp)?;
        let Some((content, verification)) = verify_signed(top, keys, Coverage::Whole, limits)?
        else {
            return Ok(None);
        };
        let view = shown(
            message,
            &protected_view(&content, limits),
            signer_addresses(&verification, keys).as_deref(),
            limits,
        );
        return Ok(Some(Opened {
            message: view.message,
            encryption: Encryption::NotEncrypted,
            verification,
            protected_headers: view.protected,
            gossip: Vec::new(),
        }));
    }
    if top.is_multipart() {
        // A signed part inside something larger: a mailing list's footer appended beside it,
        // most often. Whatever sits beside it is unsigned, so the signature covers only part.
        let Some((_, verification)) = nested_signed(top, keys, 0, limits)? else {
            return Ok(None);
        };
        return Ok(Some(Opened {
            message: message.raw().to_vec(),
            encryption: Encryption::NotEncrypted,
            verification,
            protected_headers: Vec::new(),
            gossip: Vec::new(),
        }));
    }
    if is_type(top, wire::TEXT, wire::PLAIN) {
        return inline(message, keys, limits);
    }
    Ok(None)
}

/// Whether `part` is the `multipart/encrypted` of PGP/MIME (RFC 3156 section 4).
fn is_encrypted(part: MessagePart<'_>) -> bool {
    is_type(part, wire::MULTIPART, wire::ENCRYPTED) && has_protocol(part, wire::PGP_ENCRYPTED)
}

/// Whether `part` is the `multipart/signed` of PGP/MIME (RFC 3156 section 5).
fn is_signed(part: MessagePart<'_>) -> bool {
    is_type(part, wire::MULTIPART, wire::SIGNED) && has_protocol(part, wire::PGP_SIGNATURE)
}

/// The armored OpenPGP message in the second part of a `multipart/encrypted`, or in a plain
/// text body, with the part's transfer encoding removed.
fn encrypted_payload(top: MessagePart<'_>) -> Result<Option<Vec<u8>>> {
    if is_encrypted(top) {
        check_unambiguous(top, Format::OpenPgp)?;
        // The control part says which version of PGP/MIME this is (RFC 3156 section 4): one
        // that does not say `Version: 1` is not one this reads.
        if !top.children().next().is_some_and(is_version_one) {
            return Ok(None);
        }
        return Ok(top
            .children()
            .nth(1)
            .map(|payload| payload.decoded().into_owned()));
    }
    if is_type(top, wire::TEXT, wire::PLAIN) {
        let text = top.decoded();
        let Some(Armored {
            kind: Armor::Message,
            block,
            ..
        }) = first_armor(&text)
        else {
            return Ok(None);
        };
        check_unambiguous(top, Format::OpenPgp)?;
        return Ok(Some(block.to_vec()));
    }
    Ok(None)
}

/// Whether `control` is the `application/pgp-encrypted` part of a PGP/MIME message with the
/// field `Version: 1` (RFC 3156 section 4).
fn is_version_one(control: MessagePart<'_>) -> bool {
    String::from_utf8_lossy(&control.decoded())
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| name.trim().eq_ignore_ascii_case("version") && value.trim() == "1")
}

fn message_from(bytes: &[u8]) -> pgp::errors::Result<Message<'_>> {
    if find(bytes, wire::PGP_ARMOR_MARK).is_some() {
        Message::from_armor(bytes).map(|(message, _)| message)
    } else {
        Message::from_bytes(bytes)
    }
}

/// The key ids a message is encrypted to. A version 3 session key packet names its recipient by
/// key id; a version 6 one, which goes with the AEAD packet, by fingerprint, and names no one
/// for an anonymous recipient (RFC 9580 sections 5.1.1 and 5.1.2): the id of a fingerprint is
/// the one its key has, and no one is the all-zero wildcard id.
fn key_ids_of(esk: &[pgp::composed::Esk]) -> Vec<KeyId> {
    esk.iter()
        .filter_map(|esk| match esk {
            pgp::composed::Esk::PublicKeyEncryptedSessionKey(pkesk) => match pkesk.fingerprint() {
                Ok(Some(fingerprint)) => convert_fingerprint(fingerprint).map(|fp| fp.key_id()),
                Ok(None) => Some(KeyId::from([0; 8])),
                Err(_) => pkesk.id().ok().map(convert_key_id),
            },
            pgp::composed::Esk::SymKeyEncryptedSessionKey(_) => None,
        })
        .collect()
}

/// Why [`decrypt`] produced nothing: the message is not readable, which is a verdict, or it went
/// past a limit, which is an error.
enum Stop {
    Unreadable(Encryption),
    Limit(Error),
}

impl From<Encryption> for Stop {
    fn from(encryption: Encryption) -> Stop {
        Stop::Unreadable(encryption)
    }
}

fn open_encrypted(
    message: MessageRef<'_>,
    payload: &[u8],
    keys: &Keys,
    limits: &Limits,
) -> Result<Opened> {
    match decrypt(payload, keys, limits) {
        Err(Stop::Limit(error)) => Err(error),
        Err(Stop::Unreadable(encryption)) => Ok(Opened {
            message: message.raw().to_vec(),
            encryption,
            verification: Verification::NoSignature,
            protected_headers: Vec::new(),
            gossip: Vec::new(),
        }),
        Ok(plain) => {
            // The decrypted content is read with the caller's limits, as the message it came
            // out of was.
            let inner = parser(limits).parse(plain.data.as_slice());
            let (gossip, nested) = match &inner {
                Some(inner) => {
                    check_parts(inner.root(), limits)?;
                    // Signed, then encrypted, as two MIME layers (RFC 3156 §6.1) rather than one
                    // OpenPGP message: the signature is on the inner multipart/signed.
                    let top = inner.root().root_part();
                    let nested = if is_signed(top) {
                        check_unambiguous(top, Format::OpenPgp)?;
                        verify_signed(top, keys, Coverage::Whole, limits)?
                    } else {
                        None
                    };
                    // Gossip is a statement made inside the encryption, so it counts only when
                    // this decrypted something: unencrypted bytes could be written by anyone.
                    // And only about the people the message went to.
                    let gossip = if plain.encryption == Encryption::Decrypted {
                        gossip_of(inner.headers(), limits)
                            .into_iter()
                            .filter(|header| {
                                addressed(inner.headers(), &header.addr)
                                    || addressed(message.headers(), &header.addr)
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    (gossip, nested)
                }
                None => (Vec::new(), None),
            };
            let (content, verification) = match nested {
                Some(found) => found,
                None => (
                    plain.data.clone(),
                    plain.verification.unwrap_or(Verification::NoSignature),
                ),
            };
            let view = shown(
                message,
                &protected_view(&content, limits),
                signer_addresses(&verification, keys).as_deref(),
                limits,
            );
            Ok(Opened {
                message: view.message,
                encryption: plain.encryption,
                verification,
                protected_headers: view.protected,
                gossip,
            })
        }
    }
}

/// Whether `address` (lower-case) is a `To` or `Cc` recipient in `headers`.
fn addressed(headers: Headers<'_>, address: &str) -> bool {
    headers.to().is_some_and(|list| list.contains(address))
        || headers.cc().is_some_and(|list| list.contains(address))
}

/// The addresses the good signer's key names at the reader's clock, when `verification` is a good
/// signature by one of `keys.public`: what the content's identity fields may be checked against.
/// `None` for anything but a good signature.
fn signer_addresses(verification: &Verification, keys: &Keys) -> Option<Vec<String>> {
    let Verification::Good { signer, .. } = verification else {
        return None;
    };
    keys.public
        .iter()
        .find(|key| key.fingerprint() == *signer)
        .map(|key| key.emails_at(keys.now))
}

/// Whether a `Content-Type` field value carries `protected-headers="v1"` (RFC 9788 section 2).
fn declares_protected_headers(content_type: &str) -> bool {
    content_type
        .split(';')
        .skip(1)
        .filter_map(|parameter| parameter.split_once('='))
        .any(|(name, value)| {
            name.trim().eq_ignore_ascii_case("protected-headers")
                && value.trim().trim_matches('"').eq_ignore_ascii_case("v1")
        })
}

/// `content`, the entity a good or bad signature or an encryption covers, as far as it may speak
/// for the message it is in: always its `Content-*` fields and body, and its other header fields
/// only when its `Content-Type` declares `protected-headers="v1"` (RFC 9788 section 2). A sender
/// who protects headers says so; without it a `From` or `Subject` inside is a line of the
/// content, which whoever wrote the content wrote, not a header field of the message.
fn protected_view<'a>(content: &'a [u8], limits: &Limits) -> Cow<'a, [u8]> {
    let inner = entity(content, limits);
    let declared = inner
        .fields
        .iter()
        .filter(|field| field.is_named(&HeaderName::ContentType))
        .any(|field| declares_protected_headers(&field.value()));
    if declared {
        return Cow::Borrowed(content);
    }
    let described: Vec<_> = inner
        .fields
        .iter()
        .filter(|field| field.is_content())
        .cloned()
        .collect();
    Cow::Owned([&concat(&described)[..], CRLF.as_bytes(), inner.body].concat())
}

/// What decrypting (or just reading) an OpenPGP message produced.
struct Plain {
    data: Vec<u8>,
    encryption: Encryption,
    /// The OpenPGP message's own signature, when it was signed inside; `None` when it was not.
    verification: Option<Verification>,
}

/// Decrypt `payload` with whichever of `keys.secret` it is encrypted to. A message that turns
/// out not to be encrypted — an inline signed-only `PGP MESSAGE` — is read as it is.
fn decrypt(payload: &[u8], keys: &Keys, limits: &Limits) -> std::result::Result<Plain, Stop> {
    let unreadable = |why: UnreadableReason| Stop::Unreadable(Encryption::Unreadable { why });
    let message = message_from(payload).map_err(|_| unreadable(UnreadableReason::Message))?;
    let (message, encryption) = match message {
        Message::Encrypted {
            ref esk, ref edata, ..
        } => {
            // Only the integrity-protected packet is decrypted. The symmetrically encrypted data
            // packet of RFC 4880 (tag 9) has no modification detection code: RFC 9580 section
            // 5.7 forbids reading it without the user's opt-in, and the EFAIL attacks rely on a
            // reader that does. Refused before any key is tried, so nothing of it is decrypted.
            if !matches!(edata, Edata::SymEncryptedProtectedData { .. }) {
                return Err(unreadable(UnreadableReason::Decryption));
            }
            let to = key_ids_of(esk);
            let anonymous = to.iter().any(KeyId::is_wildcard);
            let candidates: Vec<&Unlocking> = keys
                .secret
                .iter()
                .filter(|s| {
                    anonymous || s.key().public().key_ids().iter().any(|id| to.contains(id))
                })
                .collect();
            if candidates.is_empty() {
                return Err(Encryption::CannotDecrypt { to }.into());
            }
            let usable: Vec<&Unlocking> = candidates
                .iter()
                .copied()
                .filter(|s| !s.key().is_locked() || s.key().unlocks_with(s.passphrase()))
                .collect();
            if usable.is_empty() {
                return Err(match candidates.first() {
                    Some(first) => Encryption::Locked {
                        key: first.key().fingerprint(),
                    },
                    None => Encryption::CannotDecrypt { to },
                }
                .into());
            }
            let passwords: Vec<Password> = usable
                .iter()
                .map(|s| Password::from(s.passphrase().expose()))
                .collect();
            let ring = TheRing {
                secret_keys: usable.iter().map(|s| &s.key().inner).collect(),
                key_passwords: passwords.iter().collect(),
                ..TheRing::default()
            };
            let (message, _) = message
                .decrypt_the_ring(ring, true)
                .map_err(|_| unreadable(UnreadableReason::Decryption))?;
            (message, Encryption::Decrypted)
        }
        other => (other, Encryption::NotEncrypted),
    };
    // The message is a reader, and reading it takes `&mut`.
    let mut message = if message.is_compressed() {
        message
            .decompress()
            .map_err(|_| unreadable(UnreadableReason::Decompression))?
    } else {
        message
    };
    // Reading to the end is what checks the integrity code: a tampered ciphertext fails here.
    // The read stops one byte past the limit, so a compressed bomb is refused, not inflated.
    let data = limits
        .read_output(&mut message)
        .map_err(|_| unreadable(UnreadableReason::Content))?
        .ok_or_else(|| Stop::Limit(Error::limit(Limit::Output)))?;
    let verification = match &message {
        Message::Signed { reader, .. } => {
            let broken = |_| unreadable(UnreadableReason::Content);
            let count = reader.num_signatures().map_err(broken)?;
            if count > limits.max_signatures() {
                return Err(Stop::Limit(Error::limit(Limit::Signatures)));
            }
            let signatures = (0..count)
                .filter_map(|i| {
                    reader
                        .signature(i)
                        .map(|sig| sig.map(|sig| (i, sig.clone())))
                        .map_err(broken)
                        .transpose()
                })
                .collect::<std::result::Result<Vec<(usize, Signature)>, Stop>>()?;
            Some(judge(&signatures, keys, Coverage::Whole, |index, key| {
                message.verify_nested_explicit(index, key.key()).is_ok()
            }))
        }
        _ => None,
    };
    Ok(Plain {
        data,
        encryption,
        verification,
    })
}

/// A `multipart/signed` part checked: its signed content, and what the check found. A signature
/// part with more than [`Limits::max_signatures`] signatures is a limit error.
fn verify_signed(
    entity: MessagePart<'_>,
    keys: &Keys,
    coverage: Coverage,
    limits: &Limits,
) -> Result<Option<(Vec<u8>, Verification)>> {
    let Some((signed, signature)) = signed_pair(entity) else {
        return Ok(None);
    };
    let data = crlf(signed.raw());
    let armored = signature.decoded();
    let cap = limits.max_signatures();
    let signatures: Vec<(usize, Signature)> = match DetachedSignature::from_reader_many(&*armored) {
        // One past the cap says there are too many, and stops reading a stream of them.
        Ok((found, _)) => found
            .filter_map(std::result::Result::ok)
            .map(|detached| detached.signature)
            .take(cap.saturating_add(1))
            .enumerate()
            .collect(),
        Err(_) => Vec::new(),
    };
    if signatures.len() > cap {
        return Err(Error::limit(Limit::Signatures));
    }
    let verification = if signatures.is_empty() {
        // A signature part that holds no signature is a signature that does not verify.
        Verification::Bad { coverage }
    } else {
        judge(&signatures, keys, coverage, |index, key| {
            signatures
                .iter()
                .find(|(i, _)| *i == index)
                .is_some_and(|(_, sig)| key.signed(sig, &data))
        })
    };
    Ok(Some((signed.raw().to_vec(), verification)))
}

/// The first `multipart/signed` anywhere below `entity`, checked, with [`Coverage::Part`].
fn nested_signed(
    entity: MessagePart<'_>,
    keys: &Keys,
    depth: usize,
    limits: &Limits,
) -> Result<Option<(Vec<u8>, Verification)>> {
    if depth > MAX_DEPTH {
        return Ok(None);
    }
    // The first child with a signed part below it, or the first error; the children after it are
    // not read.
    entity
        .children()
        .map(|child| -> Result<Option<(Vec<u8>, Verification)>> {
            if is_signed(child) {
                check_unambiguous(child, Format::OpenPgp)?;
                verify_signed(child, keys, Coverage::Part, limits)
            } else {
                nested_signed(child, keys, depth + 1, limits)
            }
        })
        .find_map(Result::transpose)
        .transpose()
}

/// One signature, and one key it may have been made by.
struct Attempt<'a> {
    /// The signature's place among those being judged.
    index: usize,
    signature: &'a Signature,
    /// The certificate the key belongs to.
    signer: &'a PublicKey,
    candidate: Candidate<'a>,
}

/// What one [`Attempt`] came to.
enum Outcome {
    /// It verifies and is acceptable, as made by the certificate with this fingerprint, a key
    /// that is now as the status says.
    Good(Fingerprint, KeyStatus),
    /// It verifies and is not acceptable.
    Invalid(Fingerprint, SignatureProblem),
    /// It does not verify.
    Bad,
}

/// What the attempts so far have said short of a good one.
#[derive(Default)]
struct Tally {
    bad: bool,
    /// The first that verified and was not acceptable.
    invalid: Option<(Fingerprint, SignatureProblem)>,
}

/// The ids a signature names its signer by: the issuer key id, and the key id of the issuer
/// fingerprint.
fn issuer_ids(signature: &Signature) -> Vec<KeyId> {
    signature
        .issuer_key_id()
        .into_iter()
        .map(convert_key_id)
        .chain(
            signature
                .issuer_fingerprint()
                .into_iter()
                .filter_map(convert_fingerprint)
                .map(|fp| fp.key_id()),
        )
        .collect()
}

/// The keys of `known`, the primary key then each subkey, that one of `ids` names.
fn candidates<'a>(known: &'a PublicKey, ids: &[KeyId]) -> Vec<Candidate<'a>> {
    std::iter::once(Candidate::Primary(known))
        .chain(
            known
                .inner
                .public_subkeys
                .iter()
                .map(|sub| Candidate::Sub(known, sub)),
        )
        .filter(|k| ids.contains(&convert_key_id(&k.key().legacy_key_id())))
        .collect()
}

/// Every key of `certs` that `signature`, the one at `index`, names as its signer.
fn attempts_for<'a>(
    index: usize,
    signature: &'a Signature,
    certs: &'a [Cow<'a, PublicKey>],
) -> Vec<Attempt<'a>> {
    let ids = issuer_ids(signature);
    certs
        .iter()
        .flat_map(|signer| {
            candidates(signer, &ids)
                .into_iter()
                .map(move |candidate| Attempt {
                    index,
                    signature,
                    signer,
                    candidate,
                })
        })
        .collect()
}

/// The verdict on a set of signatures at the clock of `keys` (`keys.now`, seconds since the
/// epoch): good if any signature by a known key verifies and is acceptable, invalid if one
/// verifies and is not, bad if one by a known key does not verify, unknown if no signer is known.
fn judge(
    signatures: &[(usize, Signature)],
    keys: &Keys,
    coverage: Coverage,
    verifies: impl Fn(usize, Candidate<'_>) -> bool,
) -> Verification {
    let now = unix_secs(keys.now);
    // Each key with its designated revokers' revocations checked against the others given.
    let public: Vec<Cow<'_, PublicKey>> = keys
        .public
        .iter()
        .map(|key| key.resolved(&keys.public))
        .collect();
    // The first good one settles it, and the rest are not checked.
    let tally = match signatures
        .iter()
        .flat_map(|(index, signature)| attempts_for(*index, signature, &public))
        .map(|attempt| {
            if !verifies(attempt.index, attempt.candidate) {
                Outcome::Bad
            } else {
                let signer = attempt.signer.fingerprint();
                match problem_with(
                    attempt.signature,
                    attempt.candidate,
                    now,
                    keys.allow_deprecated,
                ) {
                    None => Outcome::Good(signer, attempt.candidate.status(now)),
                    Some(problem) => Outcome::Invalid(signer, problem),
                }
            }
        })
        .try_fold(Tally::default(), |tally, outcome| match outcome {
            Outcome::Good(signer, key_now) => ControlFlow::Break((signer, key_now)),
            Outcome::Invalid(signer, problem) => ControlFlow::Continue(Tally {
                invalid: tally.invalid.or(Some((signer, problem))),
                ..tally
            }),
            Outcome::Bad => ControlFlow::Continue(Tally { bad: true, ..tally }),
        }) {
        ControlFlow::Break((signer, key_now)) => {
            return Verification::Good {
                signer,
                coverage,
                key_now,
            };
        }
        ControlFlow::Continue(tally) => tally,
    };
    if let Some((signer, problem)) = tally.invalid {
        return Verification::Invalid {
            signer,
            problem,
            coverage,
        };
    }
    if tally.bad {
        return Verification::Bad { coverage };
    }
    let issuer = signatures
        .iter()
        .find_map(|(_, sig)| {
            sig.issuer_fingerprint()
                .into_iter()
                .filter_map(convert_fingerprint)
                .map(|fp| fp.key_id())
                .next()
                .or_else(|| sig.issuer_key_id().into_iter().map(convert_key_id).next())
        })
        .unwrap_or(KeyId::from([0; 8]));
    Verification::UnknownKey { issuer, coverage }
}

/// Inline PGP in a plain-text body: an armored `PGP MESSAGE` decrypted in place, or a
/// cleartext-signed block checked. Text outside the block makes the coverage partial.
///
/// Only a marker that starts a line begins a block, and the first block in the text is the one
/// read: a cleartext-signed message that quotes `-----BEGIN PGP MESSAGE-----` in its text is
/// read as the signed message it is.
fn inline(message: MessageRef<'_>, keys: &Keys, limits: &Limits) -> Result<Option<Opened>> {
    let text = message.root_part().decoded();
    let Some(Armored {
        kind,
        before,
        block,
        after,
    }) = first_armor(&text)
    else {
        return Ok(None);
    };
    check_unambiguous(message.root_part(), Format::OpenPgp)?;
    let coverage = coverage_of(before, after);
    if kind == Armor::Message {
        return Ok(Some(match decrypt(block, keys, limits) {
            Err(Stop::Limit(error)) => return Err(error),
            Err(Stop::Unreadable(encryption)) => Opened {
                message: message.raw().to_vec(),
                encryption,
                verification: Verification::NoSignature,
                protected_headers: Vec::new(),
                gossip: Vec::new(),
            },
            Ok(plain) => Opened {
                message: shown(
                    message,
                    &plain_text(&[before, &plain.data, after].concat()),
                    None,
                    limits,
                )
                .message,
                encryption: plain.encryption,
                verification: match plain.verification {
                    Some(Verification::Good {
                        signer, key_now, ..
                    }) => Verification::Good {
                        signer,
                        coverage,
                        key_now,
                    },
                    Some(Verification::Invalid {
                        signer, problem, ..
                    }) => Verification::Invalid {
                        signer,
                        problem,
                        coverage,
                    },
                    Some(Verification::Bad { .. }) => Verification::Bad { coverage },
                    Some(Verification::UnknownKey { issuer, .. }) => {
                        Verification::UnknownKey { issuer, coverage }
                    }
                    Some(Verification::NoSignature) | None => Verification::NoSignature,
                },
                protected_headers: Vec::new(),
                gossip: Vec::new(),
            },
        }));
    }
    let block = String::from_utf8_lossy(block);
    let Ok((signed, _)) = CleartextSignedMessage::from_string(&block) else {
        return Ok(None);
    };
    if signed.signatures().len() > limits.max_signatures() {
        return Err(Error::limit(Limit::Signatures));
    }
    let signatures: Vec<(usize, Signature)> =
        signed.signatures().iter().cloned().enumerate().collect();
    // What the signature covers, and what is shown: the text with its dash escapes taken off and
    // its trailing blanks and line endings as they were hashed (RFC 9580 section 7.1), not the
    // armored form, which differs from it by exactly what an attacker may vary.
    let signed_text = signed.signed_text();
    let verification = judge(&signatures, keys, coverage, |index, key| {
        signed
            .signatures()
            .get(index)
            .is_some_and(|sig| key.signed(sig, signed_text.as_bytes()))
    });
    Ok(Some(Opened {
        message: shown(
            message,
            &plain_text(&[before, signed_text.as_bytes(), after].concat()),
            None,
            limits,
        )
        .message,
        encryption: Encryption::NotEncrypted,
        verification,
        protected_headers: Vec::new(),
        gossip: Vec::new(),
    }))
}

/// Which kind of armored block begins a stretch of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Armor {
    /// `-----BEGIN PGP MESSAGE-----`
    Message,
    /// `-----BEGIN PGP SIGNED MESSAGE-----`
    Signed,
}

/// An armored block cut out of the text around it.
struct Armored<'a> {
    kind: Armor,
    /// The text before the block.
    before: &'a [u8],
    /// The block, through its `-----END PGP …-----` line.
    block: &'a [u8],
    /// The text after the block.
    after: &'a [u8],
}

/// The first armored block in `text`, whichever kind it is. A marker counts only at the start
/// of a line (RFC 9580 section 6.2).
fn first_armor(text: &[u8]) -> Option<Armored<'_>> {
    let message = find_line(text, wire::PGP_BEGIN_MESSAGE);
    let signed = find_line(text, wire::PGP_BEGIN_SIGNED_MESSAGE);
    let (kind, start) = match (message, signed) {
        (Some(message), Some(signed)) if signed < message => (Armor::Signed, signed),
        (Some(message), _) => (Armor::Message, message),
        (None, Some(signed)) => (Armor::Signed, signed),
        (None, None) => return None,
    };
    let end_marker = start + find_line(text.get(start..)?, wire::PGP_END)?;
    let end = text
        .get(end_marker..)?
        .iter()
        .position(|&b| b == b'\n')
        .map_or(text.len(), |at| end_marker + at + 1);
    Some(Armored {
        kind,
        before: text.get(..start)?,
        block: text.get(start..end)?,
        after: text.get(end..)?,
    })
}

fn coverage_of(before: &[u8], after: &[u8]) -> Coverage {
    if before.trim_ascii().is_empty() && after.trim_ascii().is_empty() {
        Coverage::Whole
    } else {
        Coverage::Part
    }
}

/// A plain-text entity holding `text`.
fn plain_text(text: &[u8]) -> Vec<u8> {
    [wire::PLAIN_TEXT_HEAD.as_bytes(), text].concat()
}

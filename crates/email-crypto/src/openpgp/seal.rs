//! Sending: a built message made PGP/MIME — signed (RFC 3156 §5), encrypted (§4), or both in
//! one OpenPGP message (§6.2): [`sign`], [`encrypt`] and [`sign_and_encrypt`].
//!
//! Only the content entity is signed or encrypted — its `Content-*` fields and body — never the
//! message's own header. That is RFC 3156's design, and it is what lets a sender rewrite
//! `Date` as the message leaves without breaking the signature made when the user pressed Send.
//!
//! An encrypted message's subject would otherwise travel in the clear, so, while `Subject` is among
//! the protected fields, it is carried inside the encrypted part as a protected header, with `...`
//! outside (the header protection of RFC 9788, in its widely read "protected-headers=v1" form).
//! `Date` is deliberately not among the protected fields: the outer one is replaced as the
//! message leaves, and an inner copy would disagree with it.

use super::Unlocking;
use super::autocrypt::Header;
use super::keys::{PublicKey, timestamp};
use super::rpgp::pgp_error;
use super::standing;
use crate::common::random_bytes;
use crate::entity::{Field, concat, crlf, entity};
use crate::time::unix_secs;
use crate::wire::{self, CRLF};
use crate::{Error, ErrorKind, Limits, Recipient, Result, Rng};
use mail_parser::HeaderName;
use pgp::composed::{
    ArmorOptions, DetachedSignature, DummyReader, Encryption, MessageBuilder, SignedPublicKey,
    SignedPublicSubKey, SignedSecretKey, SubpacketConfig,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{KeyFlags, Subpacket, SubpacketData};
use pgp::types::{KeyDetails, Password, SigningKey};
use std::borrow::Cow;
use std::time::SystemTime;

/// The fields copied into the encrypted part as protected headers unless [`Options`] names
/// others (RFC 9788 header protection, in its widely read `protected-headers="v1"` form).
/// `Bcc` never: those addresses are exactly what the recipients must not learn.
pub const PROTECTED_HEADERS: &[&str] = &[
    "From",
    "To",
    "Cc",
    "Reply-To",
    "Subject",
    "Message-ID",
    "In-Reply-To",
    "References",
];

/// What else shapes a message made by [`sign`], [`encrypt`] or [`sign_and_encrypt`]. Build one
/// with [`Options::default`] and the `with_*` methods.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Options<'a> {
    /// What the MIME boundary opens with, before `-pgp-` and the random part. Cosmetic: it lets
    /// a mail program's own token show in the raw message, and changes nothing else. Empty by
    /// default.
    pub boundary_prefix: &'a str,
    /// The fields of the message that are copied inside the encrypted part, by name. Used by
    /// [`encrypt`] and [`sign_and_encrypt`]. [`PROTECTED_HEADERS`] by default.
    pub protected_headers: &'a [&'a str],
    /// Keys to gossip inside the encrypted part (Autocrypt Level 1 key gossip): the other
    /// recipients' addresses and keys, so a reply-all can be encrypted too. Used by [`encrypt`]
    /// and [`sign_and_encrypt`]. Empty for one recipient, where there is nobody to tell.
    pub gossip: &'a [Header],
}

impl Default for Options<'_> {
    fn default() -> Self {
        Options {
            boundary_prefix: "",
            protected_headers: PROTECTED_HEADERS,
            gossip: &[],
        }
    }
}

impl<'a> Options<'a> {
    /// With `prefix` before the boundary's `-pgp-`.
    #[must_use]
    pub fn with_boundary_prefix(mut self, prefix: &'a str) -> Self {
        self.boundary_prefix = prefix;
        self
    }

    /// With these fields protected instead of [`PROTECTED_HEADERS`].
    #[must_use]
    pub fn with_protected_headers(mut self, names: &'a [&'a str]) -> Self {
        self.protected_headers = names;
        self
    }

    /// With these keys gossiped.
    #[must_use]
    pub fn with_gossip(mut self, gossip: &'a [Header]) -> Self {
        self.gossip = gossip;
        self
    }
}

/// A whole message split for sealing: the fields that stay outside, the content fields, the body.
struct Split<'a> {
    outer: Vec<Field<'a>>,
    content: Vec<Field<'a>>,
    body: &'a [u8],
}

/// `frozen` read with the crate's parser, which finds where each header field starts and ends;
/// the fields themselves are cut from `frozen` as they were written.
///
/// Fails when a line of the header block is not a header field the parser reads: sealing would
/// leave it out of the message, and it is the caller's own message.
fn split(frozen: &[u8]) -> Result<Split<'_>> {
    let message = entity(frozen, &Limits::default());
    if message.unread {
        return Err(Error::openpgp(
            "the message has a header line that is not a header field",
        ));
    }
    let (content, outer): (Vec<Field<'_>>, Vec<Field<'_>>) =
        message.fields.into_iter().partition(Field::is_content);
    let content = content
        .into_iter()
        .filter(|field| !field.is_named(&HeaderName::MimeVersion))
        .collect();
    Ok(Split {
        outer,
        content,
        body: message.body,
    })
}

/// `message` — a whole message as a message builder writes it — as PGP/MIME `multipart/signed`
/// (RFC 3156 section 5), signed by `signer` at `now`.
///
/// The signature is a detached one over the content entity (its `Content-*` fields and body),
/// SHA-256, with `now` as its creation time. The message's own header is not signed.
///
/// # Errors
///
/// [`ErrorKind::Malformed`] with [`Format::OpenPgp`](crate::Format) when `message` has a header
/// line that is not a header field, or rPGP fails;
/// [`ErrorKind::KeyLocked`] when the signing key needs a passphrase the
/// [`Unlocking`] does not hold; [`ErrorKind::CannotSign`] when no part of the key is flagged
/// for signing, or the key that would sign (the primary key, or the newest signing subkey whose
/// binding carries a valid back-signature) is expired, revoked or not yet made at `now`.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::openpgp::{self, Options, Unlocking};
/// use email_crypto::rand::rngs::OsRng;
/// use std::time::SystemTime;
///
/// let now = SystemTime::now();
/// let key = openpgp::generate("Ada <ada@example.org>", now, &mut OsRng)?;
/// let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
///                 MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
/// let signed = openpgp::sign(message, &Unlocking::new(key, ""), now, &Options::default(), &mut OsRng)?;
/// assert!(String::from_utf8_lossy(&signed).contains("multipart/signed"));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
pub fn sign(
    message: &[u8],
    signer: &Unlocking,
    now: SystemTime,
    options: &Options<'_>,
    rng: &mut impl Rng,
) -> Result<Vec<u8>> {
    let parts = split(message)?;
    let boundary = boundary(options.boundary_prefix, rng);
    let entity = crlf(
        &[
            concat(&parts.content),
            CRLF.as_bytes().to_vec(),
            parts.body.to_vec(),
        ]
        .concat(),
    );
    let signature = detached(&entity, signer, now, rng)?;
    Ok(signed(&parts.outer, &entity, &signature, &boundary))
}

/// `message` as PGP/MIME `multipart/encrypted` (RFC 3156 section 4), encrypted to every key in
/// `recipients` — every recipient *and the sender*, so the sent copy can be read.
///
/// Fails with [`ErrorKind::NoRecipients`] for none, and [`ErrorKind::CannotEncryptTo`] naming a
/// key none of whose parts can be encrypted to at `now`.
///
/// Encrypted with AES-256, in SEIPD version 2 (AEAD, OCB, RFC 9580 section 5.13.2) when every
/// recipient's key is version 6 or says it reads it in its Features, and otherwise SEIPD version 1,
/// which every version 4 key's owner can read. A recipient who reads only a version the others do
/// not (a version 6 key that does not list version 1, among keys that read nothing newer) is a
/// [`ErrorKind::CannotEncryptTo`] error naming it, rather than a message one of them cannot read.
/// `Subject` and the other
/// [`Options::protected_headers`] are carried inside, the outer `Subject` becomes `...`, and
/// [`Options::gossip`] keys are added (see [`manual::defaults`](crate::manual::defaults)).
///
/// # Errors
///
/// [`ErrorKind::NoRecipients`], [`ErrorKind::CannotEncryptTo`], or
/// [`ErrorKind::Malformed`] with [`Format::OpenPgp`](crate::Format) as for [`sign`].
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::openpgp::{self, Options};
/// use email_crypto::rand::rngs::OsRng;
/// use std::time::SystemTime;
///
/// let now = SystemTime::now();
/// let bob = openpgp::generate("Bob <bob@example.org>", now, &mut OsRng)?;
/// let message = b"From: ada@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n\
///                 MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
/// let sealed = openpgp::encrypt(message, &[bob.public()], now, &Options::default(), &mut OsRng)?;
/// let text = String::from_utf8_lossy(&sealed);
/// assert!(text.contains("multipart/encrypted") && !text.contains("Hello"));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
pub fn encrypt(
    message: &[u8],
    recipients: &[PublicKey],
    now: SystemTime,
    options: &Options<'_>,
    rng: &mut impl Rng,
) -> Result<Vec<u8>> {
    seal(message, None, recipients, now, options, rng)
}

/// `message` signed by `signer` and encrypted to `recipients`, in one OpenPGP message (RFC 3156
/// section 6.2): the signature is inside the encryption, so it is not visible to anyone who
/// cannot decrypt.
///
/// # Errors
///
/// Those of [`sign`] and of [`encrypt`].
pub fn sign_and_encrypt(
    message: &[u8],
    signer: &Unlocking,
    recipients: &[PublicKey],
    now: SystemTime,
    options: &Options<'_>,
    rng: &mut impl Rng,
) -> Result<Vec<u8>> {
    seal(message, Some(signer), recipients, now, options, rng)
}

fn seal(
    message: &[u8],
    signer: Option<&Unlocking>,
    recipients: &[PublicKey],
    now: SystemTime,
    options: &Options<'_>,
    rng: &mut impl Rng,
) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(Error::new(ErrorKind::NoRecipients));
    }
    let parts = split(message)?;
    let boundary = boundary(options.boundary_prefix, rng);
    let inner = protected(
        &parts.outer,
        &parts.content,
        parts.body,
        options.gossip,
        options.protected_headers,
    )?;
    let armored = encrypt_armored(&inner, recipients, signer, now, rng)?;
    // The outer subject is hidden only when the real one went inside.
    let hides_subject = options
        .protected_headers
        .iter()
        .any(|name| name.eq_ignore_ascii_case(HeaderName::Subject.as_str()));
    Ok(encrypted(&parts.outer, &armored, &boundary, hides_subject))
}

/// A boundary no content will contain: 128 random bits, hex.
fn boundary(prefix: &str, rng: &mut impl Rng) -> String {
    let bytes: [u8; 16] = random_bytes(rng);
    if prefix.is_empty() {
        format!("pgp-{}", hex::encode(bytes))
    } else {
        format!("{prefix}-pgp-{}", hex::encode(bytes))
    }
}

/// The multipart/signed message: the outer fields, the entity as it was signed, the signature.
fn signed(outer: &[Field<'_>], entity: &[u8], signature: &str, boundary: &str) -> Vec<u8> {
    let opening = wire::pgp_signed_opening(boundary);
    let signature_part = wire::pgp_signature_head(boundary);
    [
        &concat(outer)[..],
        opening.as_bytes(),
        entity,
        signature_part.as_bytes(),
        &crlf(signature.as_bytes())[..],
        wire::pgp_closing(boundary).as_bytes(),
    ]
    .concat()
}

/// The multipart/encrypted message: the outer fields — with the subject hidden when
/// `hides_subject`, because it travels inside — the version part, the OpenPGP message.
fn encrypted(outer: &[Field<'_>], armored: &str, boundary: &str, hides_subject: bool) -> Vec<u8> {
    let hidden = format!("{}: ...{CRLF}", HeaderName::Subject.as_str());
    let fields = outer.iter().map(|field| {
        if hides_subject && field.is_named(&HeaderName::Subject) {
            hidden.as_bytes()
        } else {
            field.bytes
        }
    });
    let opening = wire::pgp_encrypted_opening(boundary);
    let armored = crlf(armored.as_bytes());
    let closing = wire::pgp_closing(boundary);
    fields
        .chain([opening.as_bytes(), &armored[..], closing.as_bytes()])
        .collect::<Vec<&[u8]>>()
        .concat()
}

/// The entity that is encrypted: protected copies of the message's own fields, gossip, then
/// the content with `protected-headers="v1"` on its type.
fn protected(
    outer: &[Field<'_>],
    content: &[Field<'_>],
    body: &[u8],
    gossip: &[Header],
    protected_headers: &[&str],
) -> Result<Vec<u8>> {
    let kept = outer
        .iter()
        .filter(|field| protected_headers.iter().any(|name| field.is_called(name)))
        .map(|field| Cow::Borrowed(field.bytes));
    let gossiped = gossip
        .iter()
        .map(|header| header.to_gossip_field().map(Cow::Owned))
        .collect::<Result<Vec<Cow<'_, [u8]>>>>()?;
    let typed = content
        .iter()
        .any(|field| field.is_named(&HeaderName::ContentType));
    let carried = content.iter().map(|field| {
        if field.is_named(&HeaderName::ContentType) {
            let bare = field
                .bytes
                .strip_suffix(CRLF.as_bytes())
                .or_else(|| field.bytes.strip_suffix(b"\n"))
                .unwrap_or(field.bytes);
            Cow::Owned([bare, wire::PROTECTED_HEADERS_PARAMETER.as_bytes()].concat())
        } else {
            Cow::Borrowed(field.bytes)
        }
    });
    let untyped = (!typed).then_some(Cow::Borrowed(wire::PROTECTED_CONTENT_TYPE.as_bytes()));
    let inner = kept
        .chain(gossiped)
        .chain(carried)
        .chain(untyped)
        .chain([Cow::Borrowed(CRLF.as_bytes()), Cow::Borrowed(body)])
        .collect::<Vec<_>>()
        .concat();
    Ok(crlf(&inner))
}

/// The signature subpackets, with the creation time we were given rather than the clock's.
fn subpackets(key: &dyn SigningKey, now: SystemTime) -> Result<SubpacketConfig> {
    let hashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))
            .map_err(pgp_error)?,
        Subpacket::regular(SubpacketData::SignatureCreationTime(timestamp(now)))
            .map_err(pgp_error)?,
    ];
    let unhashed = vec![
        Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id())).map_err(pgp_error)?,
    ];
    Ok(SubpacketConfig::UserDefined { hashed, unhashed })
}

/// A detached signature over `data`, armored.
fn detached(
    data: &[u8],
    signer: &Unlocking,
    now: SystemTime,
    rng: &mut impl Rng,
) -> Result<String> {
    unlocked(signer)?;
    let key = signing_key(signer, now)?;
    let password = Password::from(signer.passphrase().expose());
    let signature = DetachedSignature::sign_binary_data_with_subpackets(
        &mut *rng,
        &Box::new(key),
        &password,
        HashAlgorithm::Sha256,
        data,
        subpackets(key, now)?,
    )
    .map_err(pgp_error)?;
    signature
        .to_armored_string(ArmorOptions::default())
        .map_err(pgp_error)
}

/// Which encrypted-data packet a message to some recipients is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seipd {
    /// Version 1: CFB with a modification detection code. Every version 4 key's owner reads it.
    V1,
    /// Version 2: AEAD. Only version 6 keys and keys that say so in their Features read it.
    V2,
}

/// The newest packet version every one of `recipients` reads, or the recipient that reads
/// neither of those this crate writes.
fn seipd_for(recipients: &[PublicKey]) -> Result<Seipd> {
    let reads: Vec<(&PublicKey, standing::Reads)> = recipients
        .iter()
        .map(|cert| (cert, standing::reads(&cert.inner)))
        .collect();
    if reads.iter().all(|(_, reads)| reads.v2) {
        return Ok(Seipd::V2);
    }
    match reads.iter().find(|(_, reads)| !reads.v1) {
        None => Ok(Seipd::V1),
        Some((cert, _)) => Err(Error::new(ErrorKind::CannotEncryptTo {
            recipient: Recipient::OpenPgp(cert.fingerprint()),
        })),
    }
}

/// `plaintext` as an armored OpenPGP message encrypted to every recipient, signed first when
/// `signer` is given.
///
/// SEIPD version 1 with AES-256, what every version 4 key's owner can read, unless every
/// recipient reads version 2 (see [`seipd_for`]), when it is AES-256 with OCB.
fn encrypt_armored(
    plaintext: &[u8],
    recipients: &[PublicKey],
    signer: Option<&Unlocking>,
    now: SystemTime,
    rng: &mut impl Rng,
) -> Result<String> {
    let version = seipd_for(recipients)?;
    // Every part of every key to encrypt to, before anything is built: a key that cannot be
    // encrypted to is the answer, whatever the packet version.
    let targets = recipients
        .iter()
        .map(|cert| {
            let targets = encryption_keys(cert, now);
            if targets.is_empty() {
                Err(Error::new(ErrorKind::CannotEncryptTo {
                    recipient: Recipient::OpenPgp(cert.fingerprint()),
                }))
            } else {
                Ok(targets)
            }
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<Target<'_>>>();
    let plaintext = plaintext.to_vec();
    // The message builder is rPGP's, and its two versions are two types: each step is a `&mut
    // self` call on one of them.
    match version {
        Seipd::V1 => {
            let mut builder = MessageBuilder::from_bytes("", plaintext)
                .seipd_v1(&mut *rng, SymmetricKeyAlgorithm::AES256);
            targets.iter().try_for_each(|target| {
                match target {
                    Target::Sub(sub) => builder.encrypt_to_key(&mut *rng, *sub),
                    Target::Primary(primary) => builder.encrypt_to_key(&mut *rng, *primary),
                }
                .map(|_| ())
                .map_err(pgp_error)
            })?;
            finish(builder, signer, now, rng)
        }
        Seipd::V2 => {
            let mut builder = MessageBuilder::from_bytes("", plaintext).seipd_v2(
                &mut *rng,
                SymmetricKeyAlgorithm::AES256,
                AeadAlgorithm::Ocb,
                ChunkSize::default(),
            );
            targets.iter().try_for_each(|target| {
                match target {
                    Target::Sub(sub) => builder.encrypt_to_key(&mut *rng, *sub),
                    Target::Primary(primary) => builder.encrypt_to_key(&mut *rng, *primary),
                }
                .map(|_| ())
                .map_err(pgp_error)
            })?;
            finish(builder, signer, now, rng)
        }
    }
}

/// `builder`, signed by `signer` when there is one, written out armored.
fn finish<'a, E: Encryption>(
    mut builder: MessageBuilder<'a, DummyReader, E>,
    signer: Option<&'a Unlocking>,
    now: SystemTime,
    rng: &mut impl Rng,
) -> Result<String> {
    if let Some(signer) = signer {
        unlocked(signer)?;
        let key = signing_key(signer, now)?;
        builder.sign_with_subpackets(
            key,
            Password::from(signer.passphrase().expose()),
            HashAlgorithm::Sha256,
            subpackets(key, now)?,
        );
    }
    builder
        .to_armored_string(&mut *rng, ArmorOptions::default())
        .map_err(pgp_error)
}

/// The signer's key, refused up front when its passphrase does not open it: rPGP's own error
/// for that says only that something failed.
fn unlocked(signer: &Unlocking) -> Result<()> {
    if signer.key().is_locked() && !signer.key().unlocks_with(signer.passphrase()) {
        return Err(Error::new(ErrorKind::KeyLocked {
            fingerprint: signer.key().fingerprint(),
        }));
    }
    Ok(())
}

/// The part of a secret key that signs at `now`: the primary key when its flags let it (or it
/// carries none and its algorithm can), otherwise the newest subkey that is for signing, whose
/// binding carries a valid back-signature, and that is neither expired nor revoked.
///
/// Refused as [`ErrorKind::CannotSign`] when the primary key itself is expired, revoked or not yet
/// made at `now` (its subkeys are bound by it and go with it), and when no part qualifies.
fn signing_key(signer: &Unlocking, now: SystemTime) -> Result<&dyn SigningKey> {
    let cannot_sign = || {
        Error::new(ErrorKind::CannotSign {
            fingerprint: signer.key().fingerprint(),
        })
    };
    let secret: &SignedSecretKey = &signer.key().inner;
    let public = signer.key().public();
    let at = unix_secs(now);
    if public.standing().problem_when_signed(at).is_some() {
        return Err(cannot_sign());
    }
    if standing::primary_signs(&secret.details, secret.primary_key.algorithm().can_sign()) {
        return Ok(&secret.primary_key);
    }
    secret
        .secret_subkeys
        .iter()
        .filter(|sub| {
            let bound = sub.signed_public_key();
            standing::subkey_signs(&bound)
                && standing::backsigned(&public.inner, &bound)
                && standing::subkey(&bound, std::iter::empty())
                    .problem_when_signed(at)
                    .is_none()
        })
        .max_by_key(|sub| sub.key.created_at().as_secs())
        .map(|sub| &sub.key as &dyn SigningKey)
        .ok_or_else(cannot_sign)
}

/// Where to encrypt to in one certificate.
pub(super) enum Target<'a> {
    Sub(&'a SignedPublicSubKey),
    Primary(&'a SignedPublicKey),
}

/// The part of `cert` to encrypt to at `now`: its newest subkey flagged for encryption that is
/// neither expired nor revoked, or the primary key when it is flagged for encryption itself and
/// no subkey is. Empty when nothing in it can be encrypted to, which includes a primary key that
/// is itself expired or revoked: its subkeys are bound by it and go with it.
pub(super) fn encryption_keys(cert: &PublicKey, now: SystemTime) -> Vec<Target<'_>> {
    let key = &cert.inner;
    let now = unix_secs(now);
    // A revocation by a designated revoker nobody checked is as good as revoked: the key is not
    // known to be one its owner still reads mail with.
    if cert.primary_unverified() || cert.standing().problem_when_encrypting(now).is_some() {
        return Vec::new();
    }
    let newest_sub = key
        .public_subkeys
        .iter()
        .filter(|sub| {
            !cert.subkey_unverified(sub)
                && cert
                    .subkey_standing(sub)
                    .problem_when_encrypting(now)
                    .is_none()
        })
        .filter(|sub| {
            let flags = standing::subkey_flags(sub);
            if flags == KeyFlags::default() {
                sub.key.algorithm().can_encrypt()
            } else {
                flags.encrypt_comms() || flags.encrypt_storage()
            }
        })
        .max_by_key(|sub| sub.key.created_at().as_secs());
    if let Some(sub) = newest_sub {
        return vec![Target::Sub(sub)];
    }
    let flags = standing::primary_flags(&key.details);
    let primary_encrypts = flags.encrypt_comms() || flags.encrypt_storage();
    if primary_encrypts && key.primary_key.algorithm().can_encrypt() {
        vec![Target::Primary(key)]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default protected fields are spelled as `mail-parser` spells those names.
    #[test]
    fn protected_headers_are_canonical_names() {
        assert!(PROTECTED_HEADERS.iter().all(|name| {
            HeaderName::parse(*name)
                .is_some_and(|known| !known.is_other() && known.as_str() == *name)
        }));
    }
}

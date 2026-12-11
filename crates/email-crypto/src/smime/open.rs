//! Reading: a received message decrypted and its signature checked, on demand.
//!
//! Handles `multipart/signed` with a `application/pkcs7-signature` part (RFC 8551 §3.5.3) at the
//! top or nested inside something else, and `application/pkcs7-mime` (§3.3, §3.5.2) holding
//! signed-data, enveloped-data or authEnveloped-data — the `x-` spellings of both included, and
//! the CMS read whether it arrives as DER or as the BER streaming encoders write. The message is
//! read as the caller's own `mail-parser` read it: [`open`] and [`recipients`] take its
//! [`MessageRef`](mail_parser::MessageRef). What comes back is a whole message again, ready for a
//! message parser: the decrypted or signed content under the original header.
//!
//! A signature is judged at the caller's clock, [`Keys::now`]: the certificate chain, its dates
//! and its purpose are checked for that instant, and the `signingTime` the signer wrote is
//! reported as the claim it is. Algorithms refused when reading (RFC 8551 §2.7, RFC 8550 §6):
//! MD5 anywhere, RC2 and single DES always, and, once the caller's clock is past 2020 and 2023,
//! SHA-1 signatures and triple DES, unless [`Keys::allow_deprecated`] says to read old mail.

use super::asn1;
use super::ber::{self, Implicit};
use super::cert::Certificate;
use super::decrypt::{Stop, decrypt};
use super::keys::Identity;
use super::verify::signed_data;
use super::{
    BadSignature, Encryption, MalformedSignature, ObjectIdentifier, UnreadableReason, Verification,
};
use crate::entity::{
    MAX_DEPTH, check_parts, check_single_from, check_unambiguous, crlf, from_addresses,
    has_protocol, has_two_parts, is_type, parser, shown, signed_pair,
};
use crate::wire;
use crate::{Coverage, Error, Format, Limits, Result};
use cms::content_info::ContentInfo;
use cms::enveloped_data::{EnvelopedData, RecipientIdentifier, RecipientInfo, RecipientInfos};
use der::{Decode, Encode};
use mail_parser::{MessagePart, MessageRef};
use std::time::SystemTime;

/// What [`open`] may use.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Keys<'a> {
    /// The user's identities the message may be encrypted to — those [`recipients`] names.
    pub identities: &'a [Identity],
    /// Certificates the caller holds: a signer's the message does not carry, and issuers.
    pub certs: &'a [Certificate],
    /// Trust anchors: the operating system's, and certificates the user trusts.
    pub anchors: &'a [Certificate],
    /// Now, as the caller's clock says: the instant a signer's certificate chain is validated at
    /// (RFC 5280 section 6.1.1) and the instant the algorithm cutoffs are compared with. Never
    /// replaced by a date from the message, which its sender writes.
    pub now: SystemTime,
    /// Whether to read what the algorithm cutoffs refuse: SHA-1 signatures once `now` is past
    /// 2020 and triple DES once it is past 2023. Off by default; a caller that opens an archive
    /// of old mail turns it on, knowing a forger can then choose those algorithms. MD5, RC2 and
    /// single DES stay refused.
    pub allow_deprecated: bool,
}

impl<'a> Keys<'a> {
    /// These `identities` to decrypt with, `certs` to find signers and issuers among, `anchors`
    /// to trust, and `now`. Deprecated algorithms are refused; see
    /// [`Keys::with_allow_deprecated`].
    #[must_use]
    pub fn new(
        identities: &'a [Identity],
        certs: &'a [Certificate],
        anchors: &'a [Certificate],
        now: SystemTime,
    ) -> Keys<'a> {
        Keys {
            identities,
            certs,
            anchors,
            now,
            allow_deprecated: false,
        }
    }

    /// With [`allow_deprecated`](Keys::allow_deprecated) set.
    #[must_use]
    pub fn with_allow_deprecated(mut self, allow: bool) -> Keys<'a> {
        self.allow_deprecated = allow;
        self
    }
}

/// The certificate a signature was made with, and the issuers the message carried beside it:
/// what a reader keeps of a correspondent's signed mail.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Signer {
    /// The signer's certificate.
    pub cert: Certificate,
    /// The issuers' certificates the message carried beside it.
    pub chain: Vec<Certificate>,
}

/// A message opened for reading.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Opened {
    /// The message as the reader should show it: decrypted, or with the signature taken off,
    /// under the original header. Parse it with a message parser such as `mail-parser`.
    /// Plaintext: not to be stored.
    pub message: Vec<u8>,
    /// Whether and how the message was encrypted.
    pub encryption: Encryption,
    /// What checking its signature found.
    pub verification: Verification,
    /// The header fields the decrypted or signed content carried itself (protected headers), as
    /// name and unfolded value, whether or not the message above shows them. They replace the
    /// outer ones in [`message`](Opened::message) only under a good signature that covers them,
    /// and those that name people (`From`, `Sender`, `Reply-To`, `To`, `Cc`) only when the
    /// signer's certificate names the content's `From`: see
    /// [`manual::security`](crate::manual::security).
    pub protected_headers: Vec<(String, String)>,
    /// The certificate that made the signature, whatever the verdict on it — `None` when there
    /// was no signature or no certificate for it.
    pub signer: Option<Signer>,
}

/// How an encrypted message names one of the certificates it is encrypted to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecipientId {
    /// By the issuer's distinguished name and the certificate's serial number (RFC 5652 section
    /// 6.2.1, `IssuerAndSerialNumber`).
    IssuerSerial {
        /// The issuer's distinguished name, RFC 4514.
        issuer: String,
        /// The serial number's bytes.
        serial: Vec<u8>,
    },
    /// By the certificate's subject key identifier.
    KeyId(Vec<u8>),
    /// A key-agreement recipient: an elliptic-curve certificate, which this crate does not
    /// decrypt for.
    KeyAgreement,
}

impl RecipientId {
    /// Whether this identifies `cert`.
    #[must_use]
    pub fn identifies(&self, cert: &Certificate) -> bool {
        let tbs = &cert.inner.tbs_certificate;
        match self {
            RecipientId::IssuerSerial { issuer, serial } => {
                tbs.issuer.to_string() == *issuer
                    && tbs.serial_number.as_bytes() == serial.as_slice()
            }
            RecipientId::KeyId(id) => cert.subject_key_id().as_deref() == Some(id.as_slice()),
            RecipientId::KeyAgreement => false,
        }
    }

    fn of(rid: &RecipientIdentifier) -> RecipientId {
        match rid {
            RecipientIdentifier::IssuerAndSerialNumber(ias) => RecipientId::IssuerSerial {
                issuer: ias.issuer.to_string(),
                serial: ias.serial_number.as_bytes().to_vec(),
            },
            RecipientIdentifier::SubjectKeyIdentifier(ski) => {
                RecipientId::KeyId(ski.0.as_bytes().to_vec())
            }
        }
    }
}

impl std::fmt::Display for RecipientId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecipientId::IssuerSerial { issuer, serial } => {
                write!(f, "serial {} from {issuer}", hex::encode_upper(serial))
            }
            RecipientId::KeyId(id) => write!(f, "key id {}", hex::encode_upper(id)),
            RecipientId::KeyAgreement => f.write_str("an elliptic-curve (key agreement) recipient"),
        }
    }
}

/// The `protocol` values of a `multipart/signed` that holds an S/MIME signature.
const SIGNATURE_TYPES: [&str; 2] = [wire::PKCS7_SIGNATURE, wire::X_PKCS7_SIGNATURE];
/// The subtypes of `application` that hold a CMS object as a whole message part.
const MIME_SUBTYPES: [&str; 2] = [wire::PKCS7_MIME, wire::X_PKCS7_MIME];

fn is_signed(part: MessagePart<'_>) -> bool {
    is_type(part, wire::MULTIPART, wire::SIGNED)
        && SIGNATURE_TYPES
            .iter()
            .any(|protocol| has_protocol(part, protocol))
}

fn is_pkcs7(part: MessagePart<'_>) -> bool {
    MIME_SUBTYPES
        .iter()
        .any(|subtype| is_type(part, wire::APPLICATION, subtype))
}

/// The certificates an encrypted message is encrypted to, so the caller can fetch only those
/// private keys. `None` when the message is not S/MIME encrypted.
///
/// `message` is the message the caller parsed. A message larger than [`Limits::max_input`], or
/// with more than [`Limits::max_parts`] MIME parts, or that its parser cut short, is an
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind) error, not a message with nobody in it.
///
/// # Errors
///
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind) with [`Limit::Input`](crate::Limit),
/// [`Limit::Parts`](crate::Limit) or, for a CMS structure of more than [`Limits::max_nodes`]
/// elements, [`Limit::Nodes`](crate::Limit); [`ErrorKind::Malformed`](crate::ErrorKind) with
/// [`Format::Smime`] for a `application/pkcs7-mime` part with more than one `Content-Type` or
/// `Content-Transfer-Encoding` field.
///
/// # Examples
///
/// ```
/// # #[cfg(all(feature = "smime", feature = "testing"))]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use email_crypto::mail_parser::MessageParser;
/// use email_crypto::smime::{self, Options};
/// use email_crypto::testing::smime::{DATE, Person, identity, message, now, pki, rng};
/// use email_crypto::Limits;
///
/// let bob = identity(pki(), &Person::new("Bob", &["bob@example.test"], 11, 1002));
/// let raw = message("alice@example.test", "bob@example.test", DATE);
/// let sealed = smime::encrypt(&raw, &[bob.cert().clone()], now(), &Options::default(), &mut rng(2))?;
///
/// let parsed = MessageParser::new().parse(&sealed).ok_or("not a message")?;
/// let to = smime::recipients(parsed.root(), &Limits::default())?.ok_or("not encrypted")?;
/// assert!(to.iter().any(|id| id.identifies(bob.cert())));
/// # Ok(())
/// # }
/// # #[cfg(not(all(feature = "smime", feature = "testing")))]
/// # fn main() {}
/// ```
pub fn recipients(message: MessageRef<'_>, limits: &Limits) -> Result<Option<Vec<RecipientId>>> {
    limits.check_input(message.raw().len())?;
    check_parts(message, limits)?;
    let top = message.root_part();
    if !is_pkcs7(top) {
        return Ok(None);
    }
    check_unambiguous(top, Format::Smime)?;
    let Some(info) = content_info(top, limits)? else {
        return Ok(None);
    };
    let infos = match info.content_type {
        asn1::ENVELOPED_DATA => enveloped(&info, limits)?.map(|data| data.recip_infos),
        asn1::AUTH_ENVELOPED_DATA => auth_enveloped(&info, limits)?.map(|data| data.recip_infos),
        _ => None,
    };
    Ok(infos.map(|infos| ids(&infos)))
}

pub(super) fn ids(infos: &RecipientInfos) -> Vec<RecipientId> {
    infos
        .0
        .iter()
        .map(|info| match info {
            RecipientInfo::Ktri(ktri) => RecipientId::of(&ktri.rid),
            _ => RecipientId::KeyAgreement,
        })
        .collect()
}

/// `message` opened with `keys`: decrypted if it is encrypted to one of `keys.identities`, its
/// signature checked at `keys.now`. `None` when it carries no S/MIME at all.
///
/// `message` is the message the caller parsed, the root of a `mail_parser::Message` or a message
/// nested in one; the header forms the caller's parser was given do not matter. A message larger
/// than [`Limits::max_input`], with more than [`Limits::max_parts`] MIME parts (or that its
/// parser cut short at its own limit), or decrypting to more than [`Limits::max_output`] bytes is
/// an [`ErrorKind::LimitExceeded`](crate::ErrorKind) error rather than a message with nothing in
/// it. The decrypted content is read with the same limits as the message it came out of.
///
/// A message that is encrypted to no identity given, or whose content cannot be read, is still
/// `Ok(Some(..))` with the reason in [`Opened::encryption`]: a verdict, not an error.
///
/// # Errors
///
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind) with [`Limit::Input`](crate::Limit),
/// [`Limit::Parts`](crate::Limit), [`Limit::Output`](crate::Limit) or, for a CMS structure of
/// more than [`Limits::max_nodes`] elements, [`Limit::Nodes`](crate::Limit);
/// [`Limit::Signatures`](crate::Limit) for more signers than [`Limits::max_signatures`], and
/// [`Limit::Items`](crate::Limit) for a signature carrying more than [`Limits::max_items`]
/// certificates;
/// [`ErrorKind::Malformed`](crate::ErrorKind) with [`Format::Smime`] for ambiguous structure
/// (more than one `Content-Type` or `Content-Transfer-Encoding` field on a signed or enveloped
/// part, or one of a `multipart/signed`'s two parts; a `multipart/signed` that does not have
/// exactly two parts; more than one `From` field, when a signature is to be judged against it).
///
/// A signature's certificate must name every address in the message's `From`. With several
/// signers, the best verdict is the message's (see [`manual::security`](crate::manual::security)).
///
/// # Examples
///
/// ```
/// # #[cfg(all(feature = "smime", feature = "testing"))]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use email_crypto::mail_parser::MessageParser;
/// use email_crypto::smime::{self, Encryption, Keys, Options, Verification};
/// use email_crypto::testing::smime::{DATE, Person, identity, message, now, pki, rng};
/// use email_crypto::Limits;
///
/// let alice = identity(pki(), &Person::new("Alice", &["alice@example.test"], 10, 1001));
/// let bob = identity(pki(), &Person::new("Bob", &["bob@example.test"], 11, 1002));
/// let raw = message("alice@example.test", "bob@example.test", DATE);
/// let sealed = smime::sign_and_encrypt(
///     &raw,
///     &alice,
///     &[bob.cert().clone()],
///     now(),
///     &Options::default(),
///     &mut rng(3),
/// )?;
///
/// let anchors = [pki().root.cert.clone()];
/// let me = [bob];
/// let keys = Keys::new(&me, &[], &anchors, now());
/// let parsed = MessageParser::new().parse(&sealed).ok_or("not a message")?;
/// let opened = smime::open(parsed.root(), &keys, &Limits::default())?.ok_or("no S/MIME")?;
/// assert_eq!(opened.encryption, Encryption::Decrypted);
/// assert!(matches!(opened.verification, Verification::Good { .. }));
/// # Ok(())
/// # }
/// # #[cfg(not(all(feature = "smime", feature = "testing")))]
/// # fn main() {}
/// ```
pub fn open(message: MessageRef<'_>, keys: &Keys<'_>, limits: &Limits) -> Result<Option<Opened>> {
    limits.check_input(message.raw().len())?;
    check_parts(message, limits)?;
    let top = message.root_part();
    if !is_signed(top) && !is_pkcs7(top) && !top.is_multipart() {
        return Ok(None);
    }
    if is_signed(top) || is_pkcs7(top) {
        check_unambiguous(top, Format::Smime)?;
    }
    let from = Sender::of(message);
    if is_signed(top) {
        let Some(checked) = detached(top, keys, Coverage::Whole, from.addresses()?, limits)? else {
            return Ok(None);
        };
        return Ok(Some(opened(
            message,
            checked,
            Encryption::NotEncrypted,
            limits,
        )));
    }
    if is_pkcs7(top) {
        return opaque(message, keys, &from, limits).map(Some);
    }
    // A signed part inside something larger — a mailing list's footer beside it — covers only
    // part of what the reader shows.
    let Some(checked) = nested(top, keys, &from, 0, limits)? else {
        return Ok(None);
    };
    Ok(Some(Opened {
        message: message.raw().to_vec(),
        encryption: Encryption::NotEncrypted,
        verification: checked.verification,
        protected_headers: Vec::new(),
        signer: checked.signer,
    }))
}

/// A message to show from a signature checked: the content under the outer header, with the
/// content's own header fields replacing the outer ones only under a good signature, and those
/// that name people only when the signer's certificate names the content's `From`.
fn opened(
    outer: MessageRef<'_>,
    checked: Checked,
    encryption: Encryption,
    limits: &Limits,
) -> Opened {
    let named = match (&checked.verification, &checked.signer) {
        (Verification::Good { .. }, Some(signer)) => Some(signer.cert.emails()),
        _ => None,
    };
    let view = shown(outer, &checked.content, named.as_deref(), limits);
    Opened {
        message: view.message,
        encryption,
        verification: checked.verification,
        protected_headers: view.protected,
        signer: checked.signer,
    }
}

/// The addresses of the message's `From` field: what a signer's certificate must name. A message
/// with more than one `From` field has no answer, and is refused when a signature is about to be
/// judged against it (not before: a message with no S/MIME in it is nobody's business).
struct Sender(Option<Vec<String>>);

impl Sender {
    fn of(message: MessageRef<'_>) -> Sender {
        Sender(
            check_single_from(message, Format::Smime)
                .ok()
                .map(|()| from_addresses(message)),
        )
    }

    /// Every address of the `From` field; empty when there is none.
    fn addresses(&self) -> Result<&[String]> {
        self.0.as_deref().ok_or_else(|| {
            Error::malformed(Format::Smime, "a message with more than one From field")
        })
    }
}

/// A signature checked: the content it covers, as the reader should show it, and the verdict.
pub(super) struct Checked {
    pub content: Vec<u8>,
    pub verification: Verification,
    pub signer: Option<Signer>,
}

/// The CMS object in an `application/pkcs7-mime` or `-signature` part, its transfer encoding
/// removed.
///
/// `Ok(None)` when it is not one; an error when it is more than [`Limits::max_nodes`] elements.
fn content_info(part: MessagePart<'_>, limits: &Limits) -> Result<Option<ContentInfo>> {
    ber::decode::<ContentInfo>(&part.decoded(), Implicit::Keep, limits)
}

/// The `T` that `info`'s content holds, read as `implicit` says: `Ok(None)` when it holds none,
/// an error when it is more than [`Limits::max_nodes`] elements.
pub(super) fn inner<T: for<'a> Decode<'a>>(
    info: &ContentInfo,
    implicit: Implicit,
    limits: &Limits,
) -> Result<Option<T>> {
    info.content
        .to_der()
        .ok()
        .map_or(Ok(None), |der| ber::decode::<T>(&der, implicit, limits))
}

pub(super) fn enveloped(info: &ContentInfo, limits: &Limits) -> Result<Option<EnvelopedData>> {
    either(info, limits)
}

pub(super) fn auth_enveloped(
    info: &ContentInfo,
    limits: &Limits,
) -> Result<Option<asn1::AuthEnvelopedData>> {
    either(info, limits)
}

/// The encrypted-content structure `T` of `info`, with its constructed OCTET STRING left as it
/// is and, failing that, joined into one.
fn either<T: for<'a> Decode<'a>>(info: &ContentInfo, limits: &Limits) -> Result<Option<T>> {
    inner(info, Implicit::Keep, limits)?.map_or_else(
        || inner(info, Implicit::Join, limits),
        |found| Ok(Some(found)),
    )
}

/// An `application/pkcs7-mime` part: signed-data opened and checked, or enveloped data
/// decrypted and whatever is inside it read in turn.
fn opaque(
    message: MessageRef<'_>,
    keys: &Keys<'_>,
    from: &Sender,
    limits: &Limits,
) -> Result<Opened> {
    let top = message.root_part();
    let unreadable = |why: UnreadableReason| Opened {
        message: message.raw().to_vec(),
        encryption: Encryption::Unreadable { why },
        verification: Verification::NoSignature,
        protected_headers: Vec::new(),
        signer: None,
    };
    let Some(info) = content_info(top, limits)? else {
        return Ok(unreadable(UnreadableReason::Part));
    };
    match info.content_type {
        asn1::SIGNED_DATA => {
            let checked = signed_data(
                &info,
                None,
                keys,
                Coverage::Whole,
                from.addresses()?,
                limits,
            )?;
            Ok(opened(message, checked, Encryption::NotEncrypted, limits))
        }
        asn1::ENVELOPED_DATA | asn1::AUTH_ENVELOPED_DATA => {
            match decrypt(&info, keys, limits) {
                Err(Stop::Limit(error)) => Err(error),
                Err(Stop::Unreadable(encryption)) => Ok(Opened {
                    message: message.raw().to_vec(),
                    encryption,
                    verification: Verification::NoSignature,
                    protected_headers: Vec::new(),
                    signer: None,
                }),
                Ok(plain) => {
                    // Signed, then encrypted (RFC 8551 §3.6): the signature is on what is inside.
                    let checked = within(&plain, keys, from, 0, limits)?;
                    let encryption = if info.content_type == asn1::AUTH_ENVELOPED_DATA {
                        Encryption::DecryptedAuthenticated
                    } else {
                        Encryption::Decrypted
                    };
                    Ok(opened(message, checked, encryption, limits))
                }
            }
        }
        other => Ok(unreadable(UnreadableReason::ContentType {
            content_type: ObjectIdentifier::of(&other),
        })),
    }
}

/// The decrypted content of an encrypted message, read for a signature inside it, with the
/// caller's limits as the message it came out of was.
fn within(
    plain: &[u8],
    keys: &Keys<'_>,
    from: &Sender,
    depth: usize,
    limits: &Limits,
) -> Result<Checked> {
    let unsigned = || Checked {
        content: plain.to_vec(),
        verification: Verification::NoSignature,
        signer: None,
    };
    let Some(parsed) = parser(limits).parse(plain) else {
        return Ok(unsigned());
    };
    check_parts(parsed.root(), limits)?;
    let entity = parsed.root().root_part();
    if depth > MAX_DEPTH {
        return Ok(unsigned());
    }
    if is_signed(entity) || is_pkcs7(entity) {
        check_unambiguous(entity, Format::Smime)?;
    }
    if is_signed(entity) {
        return Ok(
            detached(entity, keys, Coverage::Whole, from.addresses()?, limits)?
                .unwrap_or_else(unsigned),
        );
    }
    if is_pkcs7(entity) {
        let Some(info) = content_info(entity, limits)? else {
            return Ok(unsigned());
        };
        if info.content_type == asn1::SIGNED_DATA {
            return signed_data(
                &info,
                None,
                keys,
                Coverage::Whole,
                from.addresses()?,
                limits,
            );
        }
        // Encrypted twice over: opened again, for the same recipient.
        if matches!(
            info.content_type,
            asn1::ENVELOPED_DATA | asn1::AUTH_ENVELOPED_DATA
        ) {
            match decrypt(&info, keys, limits) {
                Err(Stop::Limit(error)) => return Err(error),
                Err(Stop::Unreadable(_)) => {}
                Ok(again) => return within(&again, keys, from, depth + 1, limits),
            }
        }
    }
    Ok(unsigned())
}

/// A `multipart/signed` part checked: its first part against the signature in its second.
fn detached(
    entity: MessagePart<'_>,
    keys: &Keys<'_>,
    coverage: Coverage,
    from: &[String],
    limits: &Limits,
) -> Result<Option<Checked>> {
    let Some((signed, signature)) = signed_pair(entity) else {
        // A `multipart/signed` has exactly two parts (RFC 1847 section 2.1): with another number
        // the bytes a signature covers are a guess, and readers guess differently.
        return if entity.is_multipart() && !has_two_parts(entity) {
            Err(Error::malformed(
                Format::Smime,
                "a multipart/signed that does not have exactly two parts",
            ))
        } else {
            Ok(None)
        };
    };
    // RFC 8551 §3.1.1: the signature is over the canonical form, CRLF line ends and nothing else
    // changed — trailing whitespace included.
    let data = crlf(signed.raw());
    let Some(info) =
        content_info(signature, limits)?.filter(|i| i.content_type == asn1::SIGNED_DATA)
    else {
        return Ok(Some(Checked {
            content: signed.raw().to_vec(),
            verification: Verification::Bad {
                why: BadSignature::Malformed {
                    why: MalformedSignature::NoSignature,
                },
                coverage,
            },
            signer: None,
        }));
    };
    Ok(Some(Checked {
        content: signed.raw().to_vec(),
        ..signed_data(&info, Some(&data), keys, coverage, from, limits)?
    }))
}

/// The first S/MIME-signed part anywhere below `entity`, checked, as [`Coverage::Part`].
fn nested(
    entity: MessagePart<'_>,
    keys: &Keys<'_>,
    from: &Sender,
    depth: usize,
    limits: &Limits,
) -> Result<Option<Checked>> {
    if depth > MAX_DEPTH {
        return Ok(None);
    }
    // The first child that has a signed part below it, or the first error, whichever comes first;
    // the children after it are not read.
    entity
        .children()
        .map(|child| -> Result<Option<Checked>> {
            Ok(if is_signed(child) {
                check_unambiguous(child, Format::Smime)?;
                detached(child, keys, Coverage::Part, from.addresses()?, limits)?
            } else if is_pkcs7(child) {
                check_unambiguous(child, Format::Smime)?;
                content_info(child, limits)?
                    .filter(|info| info.content_type == asn1::SIGNED_DATA)
                    .map(|info| {
                        signed_data(&info, None, keys, Coverage::Part, from.addresses()?, limits)
                    })
                    .transpose()?
            } else {
                nested(child, keys, from, depth + 1, limits)?
            })
        })
        .find_map(Result::transpose)
        .transpose()
}

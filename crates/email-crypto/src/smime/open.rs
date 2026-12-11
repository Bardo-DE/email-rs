//! Reading: a received message decrypted and its signature checked, on demand.
//!
//! Handles `multipart/signed` with a `application/pkcs7-signature` part (RFC 8551 §3.5.3) at the
//! top or nested inside something else, and `application/pkcs7-mime` (§3.3, §3.5.2) holding
//! signed-data, enveloped-data or authEnveloped-data — the `x-` spellings of both included, and
//! the CMS read whether it arrives as DER or as the BER streaming encoders write. What comes back
//! is a whole message again, ready for a message parser such as `mail-parser`: the decrypted or signed content under
//! the original header.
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
use crate::entity::{ContentType, Entity, MAX_DEPTH, crlf, shown};
use crate::transfer;
use crate::{Coverage, Limits, Result};
use cms::content_info::ContentInfo;
use cms::enveloped_data::{EnvelopedData, RecipientIdentifier, RecipientInfo, RecipientInfos};
use der::{Decode, Encode};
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
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signer {
    /// The signer's certificate.
    pub cert: Certificate,
    /// The issuers' certificates the message carried beside it.
    pub chain: Vec<Certificate>,
}

/// A message opened for reading.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Opened {
    /// The message as the reader should show it: decrypted, or with the signature taken off,
    /// under the original header. Parse it with a message parser such as `mail-parser`. Plaintext: not to be
    /// stored.
    pub message: Vec<u8>,
    /// Whether and how the message was encrypted.
    pub encryption: Encryption,
    /// What checking its signature found.
    pub verification: Verification,
    /// The header fields the decrypted or signed content carried itself (protected headers), as
    /// name and unfolded value, whether or not the message above shows them. They replace the
    /// outer ones in [`message`](Opened::message) only under a good signature that covers
    /// them; see the OpenPGP counterpart for why.
    pub protected_headers: Vec<(String, String)>,
    /// The certificate that made the signature, whatever the verdict on it — `None` when there
    /// was no signature or no certificate for it.
    pub signer: Option<Signer>,
}

/// How an encrypted message names one of the certificates it is encrypted to.
#[derive(Debug, Clone, PartialEq, Eq)]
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

const SIGNATURE_TYPES: [&str; 2] = [
    "application/pkcs7-signature",
    "application/x-pkcs7-signature",
];
const MIME_TYPES: [&str; 2] = ["application/pkcs7-mime", "application/x-pkcs7-mime"];

fn is_signed(kind: &ContentType) -> bool {
    kind.mime == "multipart/signed"
        && kind
            .param("protocol")
            .is_some_and(|p| SIGNATURE_TYPES.iter().any(|t| p.eq_ignore_ascii_case(t)))
}

fn is_pkcs7(kind: &ContentType) -> bool {
    MIME_TYPES.contains(&kind.mime.as_str())
}

/// The certificates an encrypted message is encrypted to, so the caller can fetch only those
/// private keys. `None` when the message is not S/MIME encrypted, or is past
/// [`Limits::default`]: see [`recipients_with`] to tell the two apart.
#[must_use]
pub fn recipients(raw: &[u8]) -> Option<Vec<RecipientId>> {
    recipients_with(raw, &Limits::default()).ok().flatten()
}

/// As [`recipients`], within `limits`: a message larger than [`Limits::max_input`], with more
/// than [`Limits::max_parts`] MIME parts is an [`ErrorKind::LimitExceeded`](crate::ErrorKind)
/// error, not a message with nobody in it. A CMS structure of more than [`Limits::max_nodes`]
/// elements is read as no S/MIME at all.
pub fn recipients_with(raw: &[u8], limits: &Limits) -> Result<Option<Vec<RecipientId>>> {
    limits.check_input(raw.len())?;
    let top = Entity::bounded(raw, limits.max_parts);
    top.check_parts()?;
    if !is_pkcs7(&top.content_type()) {
        return Ok(None);
    }
    let Some(info) = content_info(top, limits) else {
        return Ok(None);
    };
    let infos = match info.content_type {
        asn1::ENVELOPED_DATA => enveloped(&info, limits).map(|data| data.recip_infos),
        asn1::AUTH_ENVELOPED_DATA => auth_enveloped(&info, limits).map(|data| data.recip_infos),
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

/// `raw` opened with `keys`: decrypted if it is encrypted to one of `keys.identities`, its
/// signature checked at `keys.now`. `None` when it carries no S/MIME at all, or when it is past
/// [`Limits::default`]: see [`open_with`] to tell the two apart.
#[must_use]
pub fn open(raw: &[u8], keys: &Keys<'_>) -> Option<Opened> {
    open_with(raw, keys, &Limits::default()).ok().flatten()
}

/// As [`open`], within `limits`: a message larger than [`Limits::max_input`], with more than
/// [`Limits::max_parts`] MIME parts, or decrypting to more than [`Limits::max_output`] bytes is
/// an [`ErrorKind::LimitExceeded`](crate::ErrorKind) error rather than a message with nothing in
/// it. The decrypted content is read with the same limits as the message it came out of.
pub fn open_with(raw: &[u8], keys: &Keys<'_>, limits: &Limits) -> Result<Option<Opened>> {
    limits.check_input(raw.len())?;
    let top = Entity::bounded(raw, limits.max_parts);
    top.check_parts()?;
    open_checked(raw, top, keys, limits)
}

fn open_checked(
    raw: &[u8],
    top: Entity<'_>,
    keys: &Keys<'_>,
    limits: &Limits,
) -> Result<Option<Opened>> {
    let kind = top.content_type();
    if !is_signed(&kind) && !is_pkcs7(&kind) && !kind.mime.starts_with("multipart/") {
        return Ok(None);
    }
    let from = sender(top.head);
    let from = from.as_deref();
    if is_signed(&kind) {
        let Some(checked) = detached(top, keys, Coverage::Whole, from, limits) else {
            return Ok(None);
        };
        return Ok(Some(opened(top.head, checked, Encryption::NotEncrypted)));
    }
    if is_pkcs7(&kind) {
        return opaque(top, keys, from, limits).map(Some);
    }
    // A signed part inside something larger — a mailing list's footer beside it — covers only
    // part of what the reader shows.
    let Some(checked) = nested(top, keys, from, 0, limits) else {
        return Ok(None);
    };
    Ok(Some(Opened {
        message: raw.to_vec(),
        encryption: Encryption::NotEncrypted,
        verification: checked.verification,
        protected_headers: Vec::new(),
        signer: checked.signer,
    }))
}

/// A message to show from a signature checked: the content under the outer header, with the
/// content's own header fields replacing the outer ones only under a good signature.
fn opened(outer_head: &[u8], checked: Checked, encryption: Encryption) -> Opened {
    let view = shown(
        outer_head,
        &checked.content,
        matches!(checked.verification, Verification::Good { .. }),
    );
    Opened {
        message: view.message,
        encryption,
        verification: checked.verification,
        protected_headers: view.protected,
        signer: checked.signer,
    }
}

/// The sender's address, from the `From` field of its header.
fn sender(head: &[u8]) -> Option<String> {
    let mut block = head.to_vec();
    block.extend_from_slice(b"\r\n");
    let parsed = mail_parser::MessageParser::default().parse_headers(&block)?;
    parsed
        .from()
        .and_then(|list| list.first())
        .and_then(|mailbox| mailbox.address())
        .map(|address| address.trim().to_ascii_lowercase())
}

/// A signature checked: the content it covers, as the reader should show it, and the verdict.
pub(super) struct Checked {
    pub content: Vec<u8>,
    pub verification: Verification,
    pub signer: Option<Signer>,
}

/// The CMS object in an `application/pkcs7-mime` or `-signature` part, its transfer encoding
/// removed.
fn content_info(entity: Entity<'_>, limits: &Limits) -> Option<ContentInfo> {
    let bytes = transfer::decoded(entity);
    ber::decode::<ContentInfo>(&bytes, Implicit::Keep, limits)
}

pub(super) fn inner<T: for<'a> Decode<'a>>(
    info: &ContentInfo,
    implicit: Implicit,
    limits: &Limits,
) -> Option<T> {
    ber::decode::<T>(&info.content.to_der().ok()?, implicit, limits)
}

pub(super) fn enveloped(info: &ContentInfo, limits: &Limits) -> Option<EnvelopedData> {
    inner(info, Implicit::Keep, limits).or_else(|| inner(info, Implicit::Join, limits))
}

pub(super) fn auth_enveloped(
    info: &ContentInfo,
    limits: &Limits,
) -> Option<asn1::AuthEnvelopedData> {
    inner(info, Implicit::Keep, limits).or_else(|| inner(info, Implicit::Join, limits))
}

/// An `application/pkcs7-mime` part: signed-data opened and checked, or enveloped data
/// decrypted and whatever is inside it read in turn.
fn opaque(top: Entity<'_>, keys: &Keys<'_>, from: Option<&str>, limits: &Limits) -> Result<Opened> {
    let unreadable = |why: UnreadableReason| Opened {
        message: top.raw.to_vec(),
        encryption: Encryption::Unreadable { why },
        verification: Verification::NoSignature,
        protected_headers: Vec::new(),
        signer: None,
    };
    let Some(info) = content_info(top, limits) else {
        return Ok(unreadable(UnreadableReason::Part));
    };
    match info.content_type {
        asn1::SIGNED_DATA => {
            let checked = signed_data(&info, None, keys, Coverage::Whole, from, limits);
            Ok(opened(top.head, checked, Encryption::NotEncrypted))
        }
        asn1::ENVELOPED_DATA | asn1::AUTH_ENVELOPED_DATA => {
            match decrypt(&info, keys, limits) {
                Err(Stop::Limit(error)) => Err(error),
                Err(Stop::Unreadable(encryption)) => Ok(Opened {
                    message: top.raw.to_vec(),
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
                    Ok(opened(top.head, checked, encryption))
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
    from: Option<&str>,
    depth: usize,
    limits: &Limits,
) -> Result<Checked> {
    let entity = Entity::bounded(plain, limits.max_parts);
    entity.check_parts()?;
    let kind = entity.content_type();
    let unsigned = || Checked {
        content: plain.to_vec(),
        verification: Verification::NoSignature,
        signer: None,
    };
    if depth > MAX_DEPTH {
        return Ok(unsigned());
    }
    if is_signed(&kind) {
        return Ok(detached(entity, keys, Coverage::Whole, from, limits).unwrap_or_else(unsigned));
    }
    if is_pkcs7(&kind) {
        let Some(info) = content_info(entity, limits) else {
            return Ok(unsigned());
        };
        if info.content_type == asn1::SIGNED_DATA {
            return Ok(signed_data(
                &info,
                None,
                keys,
                Coverage::Whole,
                from,
                limits,
            ));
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

/// A `multipart/signed` entity checked: its first part against the signature in its second.
fn detached(
    entity: Entity<'_>,
    keys: &Keys<'_>,
    coverage: Coverage,
    from: Option<&str>,
    limits: &Limits,
) -> Option<Checked> {
    let children = entity.children();
    let (signed, signature) = (children.first()?, children.get(1)?);
    // RFC 8551 §3.1.1: the signature is over the canonical form, CRLF line ends and nothing else
    // changed — trailing whitespace included.
    let data = crlf(signed.raw);
    let Some(info) =
        content_info(*signature, limits).filter(|i| i.content_type == asn1::SIGNED_DATA)
    else {
        return Some(Checked {
            content: signed.raw.to_vec(),
            verification: Verification::Bad {
                why: BadSignature::Malformed {
                    why: MalformedSignature::NoSignature,
                },
                coverage,
            },
            signer: None,
        });
    };
    let mut checked = signed_data(&info, Some(&data), keys, coverage, from, limits);
    checked.content = signed.raw.to_vec();
    Some(checked)
}

/// The first S/MIME-signed part anywhere below `entity`, checked, as [`Coverage::Part`].
fn nested(
    entity: Entity<'_>,
    keys: &Keys<'_>,
    from: Option<&str>,
    depth: usize,
    limits: &Limits,
) -> Option<Checked> {
    if depth > MAX_DEPTH {
        return None;
    }
    entity.children().into_iter().find_map(|child| {
        let kind = child.content_type();
        if is_signed(&kind) {
            detached(child, keys, Coverage::Part, from, limits)
        } else if is_pkcs7(&kind) {
            let info = content_info(child, limits)?;
            (info.content_type == asn1::SIGNED_DATA)
                .then(|| signed_data(&info, None, keys, Coverage::Part, from, limits))
        } else {
            nested(child, keys, from, depth + 1, limits)
        }
    })
}

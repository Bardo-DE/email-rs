//! What reading an S/MIME message found: whether its signature holds, why a certificate is not
//! believed, and what its encryption was.

use super::{Fingerprint, RecipientId};
use crate::Coverage;
use crate::common::comma_separated;
use crate::coverage::covering;
use crate::time::rfc3339;
use std::fmt;
use std::time::SystemTime;

/// An ASN.1 object identifier (RFC 5280 section 4.1.1.2) naming an algorithm or a content type,
/// as a message states it.
///
/// Printed by the name this crate knows it by (`SHA-1`, `triple DES`), or in dotted form when it
/// knows none.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectIdentifier {
    dotted: String,
    name: Option<&'static str>,
}

impl ObjectIdentifier {
    pub(crate) fn of(id: &const_oid::ObjectIdentifier) -> ObjectIdentifier {
        ObjectIdentifier {
            dotted: id.to_string(),
            name: super::asn1::known_name(id),
        }
    }

    /// The identifier in dotted-decimal form, such as `1.3.14.3.2.26`.
    #[must_use]
    pub fn as_dotted(&self) -> &str {
        &self.dotted
    }

    /// The name this crate knows it by, when it knows one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name
    }
}

impl fmt::Display for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name.unwrap_or(&self.dotted))
    }
}

/// One reason a signature that matches its bytes is still not believed: something wrong with
/// the certificate that made it (RFC 8550 section 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateProblem {
    /// No chain of issuers leads from it to a trust anchor.
    Untrusted,
    /// It, or an issuer in its chain, had expired at the moment the caller checked it at
    /// ([`Keys::now`](crate::smime::Keys::now)): never at the signing time the message states,
    /// which the signer chose.
    Expired {
        /// When it expired.
        not_after: SystemTime,
    },
    /// It, or an issuer in its chain, was not yet valid at that moment.
    NotYetValid {
        /// When it becomes valid.
        not_before: SystemTime,
    },
    /// Its key usage or extended key usage does not allow signing mail (RFC 8550 section 4.4).
    NotForEmail,
    /// It does not name the address the message is from: with several mailboxes in `From`, the
    /// first one it does not name.
    NotFrom {
        /// The address the message is from.
        from: String,
    },
    /// It, or an issuer in its chain, has an extension marked critical that this crate does not
    /// process (RFC 5280 section 4.2: a certificate with one must be rejected). Name and policy
    /// constraints are among them: they are not enforced, so a certificate that makes them
    /// critical is not believed.
    CriticalExtension {
        /// The extension's object identifier.
        extension: ObjectIdentifier,
    },
}

impl fmt::Display for CertificateProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertificateProblem::Untrusted => {
                f.write_str("no chain of issuers leads to a trust anchor")
            }
            CertificateProblem::Expired { not_after } => {
                write!(f, "expired on {}", rfc3339(*not_after))
            }
            CertificateProblem::NotYetValid { not_before } => {
                write!(f, "not valid before {}", rfc3339(*not_before))
            }
            CertificateProblem::NotForEmail => f.write_str("not for signing mail"),
            CertificateProblem::NotFrom { from } => write!(f, "does not name {from}"),
            CertificateProblem::CriticalExtension { extension } => {
                write!(
                    f,
                    "has a critical extension, {extension}, that is not processed"
                )
            }
        }
    }
}

/// Why a signature does not hold at all.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BadSignature {
    /// The content's digest is not the one the signature covers: the message was changed after
    /// it was signed.
    Altered,
    /// The signature does not verify with the key of the certificate it names: forged, or
    /// damaged.
    Forged,
    /// Made with an algorithm too weak to mean anything now: MD5, or SHA-1 once the caller's
    /// clock is past 2020 (unless [`Keys::allow_deprecated`](crate::smime::Keys::allow_deprecated)).
    Weak {
        /// The algorithm.
        algorithm: ObjectIdentifier,
    },
    /// Made with an algorithm this library does not check.
    Unsupported {
        /// The algorithm.
        algorithm: ObjectIdentifier,
    },
    /// The signature could not be read.
    Malformed {
        /// What was wrong with it.
        why: MalformedSignature,
    },
}

impl fmt::Display for BadSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BadSignature::Altered => f.write_str("the content was changed after it was signed"),
            BadSignature::Forged => f.write_str("the signature does not verify"),
            BadSignature::Weak { algorithm } => {
                write!(
                    f,
                    "made with {algorithm}, which is too weak to mean anything"
                )
            }
            BadSignature::Unsupported { algorithm } => {
                write!(f, "made with {algorithm}, which is not checked here")
            }
            BadSignature::Malformed { why } => write!(f, "{why}"),
        }
    }
}

/// What was wrong with a signature that could not be read (RFC 5652 section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MalformedSignature {
    /// The signed-data structure does not parse.
    Unreadable,
    /// The signature part of a `multipart/signed` holds no signed-data.
    NoSignature,
    /// The signature covers no content: it is not detached and encapsulates none.
    NoContent,
    /// The signed attributes carry no message digest (RFC 5652 section 5.3).
    NoMessageDigest,
    /// The content type in the signed attributes is not the content's.
    ContentTypeMismatch,
    /// The signed attributes could not be encoded to check the signature over them.
    SignedAttributes,
    /// The signer's public key could not be encoded to check the signature with it.
    PublicKey,
}

impl fmt::Display for MalformedSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MalformedSignature::Unreadable => "the signature could not be read",
            MalformedSignature::NoSignature => "the signature part holds no signature",
            MalformedSignature::NoContent => "the signature covers no content",
            MalformedSignature::NoMessageDigest => "the signature states no message digest",
            MalformedSignature::ContentTypeMismatch => {
                "the signature's content type is not the content's"
            }
            MalformedSignature::SignedAttributes => "the signed attributes could not be encoded",
            MalformedSignature::PublicKey => "the signer's public key could not be encoded",
        })
    }
}

/// What checking a message's S/MIME signature found.
///
/// With several signers this is the best of their verdicts, in the order [`Good`], then
/// [`InvalidCertificate`], [`Bad`], [`UnknownSigner`]: the signers are not alternatives to each
/// other, one that is good for the sender is enough, and another that is not (a gateway, a list,
/// an attacker's addition) does not undo it. Each signer's certificate is held to the same
/// sender, so a good verdict is always one whose certificate names every address in `From`.
///
/// [`Good`]: Verification::Good
/// [`InvalidCertificate`]: Verification::InvalidCertificate
/// [`Bad`]: Verification::Bad
/// [`UnknownSigner`]: Verification::UnknownSigner
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Verification {
    /// The message carries no S/MIME signature.
    NoSignature,
    /// Signed by the certificate named, the signed bytes are the bytes here, and the certificate
    /// chains to a trust anchor, was valid at the caller's `now`, is for mail, and names the
    /// sender (every address of the `From`). A good signature proves who signed, not that
    /// the headers inside the signed content are theirs; see
    /// [`manual::security`](crate::manual::security) for what it does with those.
    Good {
        /// The fingerprint of the signer's certificate.
        signer: Fingerprint,
        /// How much of the message the signature covers.
        coverage: Coverage,
        /// When the signer says it signed (the `signingTime` attribute, RFC 5652 section
        /// 11.3), if it says. An unauthenticated claim: the signer chose it, and nothing was
        /// checked against it. To show, never to trust.
        claimed_signing_time: Option<SystemTime>,
    },
    /// The signed bytes are the bytes here, and the certificate falls short of certificate path
    /// validation (RFC 5280 section 6) for mail: each problem named.
    InvalidCertificate {
        /// The fingerprint of the signer's certificate.
        signer: Fingerprint,
        /// Each thing wrong with the certificate.
        problems: Vec<CertificateProblem>,
        /// How much of the message the signature covers.
        coverage: Coverage,
        /// As in [`Verification::Good`]: the signer's unauthenticated claim.
        claimed_signing_time: Option<SystemTime>,
    },
    /// A signature is there and does not hold.
    Bad {
        /// Why it does not hold.
        why: BadSignature,
        /// How much of the message it claims to cover.
        coverage: Coverage,
    },
    /// Signed by a certificate neither the message nor the caller holds, so nothing can be said
    /// either way.
    UnknownSigner {
        /// How much of the message the signature covers.
        coverage: Coverage,
    },
}

impl fmt::Display for Verification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verification::NoSignature => f.write_str("no signature"),
            Verification::Good {
                signer, coverage, ..
            } => {
                write!(f, "good signature from {signer}{}", covering(*coverage))
            }
            Verification::InvalidCertificate {
                signer,
                problems,
                coverage,
                ..
            } => {
                write!(f, "signature from {signer} has an invalid certificate: ")?;
                comma_separated(f, problems)?;
                f.write_str(covering(*coverage))
            }
            Verification::Bad { why, coverage } => {
                write!(f, "bad signature: {why}{}", covering(*coverage))
            }
            Verification::UnknownSigner { coverage } => {
                write!(f, "signed by an unknown certificate{}", covering(*coverage))
            }
        }
    }
}

/// What opening a message's S/MIME encryption found.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Encryption {
    /// Not encrypted.
    NotEncrypted,
    /// Encrypted, and opened with a key given; what comes back is the decrypted content.
    ///
    /// The encryption did not prove the content unchanged (CBC, which is most S/MIME mail): a
    /// changed ciphertext decrypts to changed text, and remote content in it could carry the rest
    /// of the message away (EFAIL, 2018).
    Decrypted,
    /// As [`Encryption::Decrypted`], by encryption that also proved the content unchanged
    /// (AES-GCM in authenticated enveloped data, RFC 5083).
    DecryptedAuthenticated,
    /// Encrypted to certificates none of which is one of the identities given, each named as the
    /// message names it: its issuer and serial number, or its subject key identifier.
    CannotDecrypt {
        /// The certificates it is encrypted to, as the message names them.
        to: Vec<RecipientId>,
    },
    /// Encrypted to an identity given, and the content could not be read: damaged, tampered
    /// with, or with an algorithm this library refuses or does not read.
    Unreadable {
        /// What went wrong.
        why: UnreadableReason,
    },
}

impl fmt::Display for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Encryption::NotEncrypted => f.write_str("not encrypted"),
            Encryption::Decrypted => f.write_str("encrypted"),
            Encryption::DecryptedAuthenticated => f.write_str("encrypted and authenticated"),
            Encryption::CannotDecrypt { to } => {
                f.write_str("encrypted to certificates none of which is held: ")?;
                comma_separated(f, to)
            }
            Encryption::Unreadable { why } => write!(f, "encrypted, and unreadable: {why}"),
        }
    }
}

/// Why encrypted content could not be read (RFC 5652 section 6, RFC 5083, RFC 8551).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnreadableReason {
    /// The `application/pkcs7-mime` part does not parse as CMS.
    Part,
    /// The enveloped-data structure does not parse.
    Envelope,
    /// The authenticated attributes of authenticated-enveloped data do not encode.
    AuthAttributes,
    /// The encrypted content is not in the message.
    NoContent,
    /// The part holds a CMS content type this crate does not read.
    ContentType {
        /// The content type.
        content_type: ObjectIdentifier,
    },
    /// The key is not an RSA key, so it cannot decrypt a key-transport recipient.
    NotKeyTransport,
    /// The message key is wrapped with an algorithm this crate does not read.
    KeyTransport {
        /// The key transport algorithm.
        algorithm: ObjectIdentifier,
    },
    /// The RSAES-OAEP parameters do not parse (RFC 4055 section 4.1).
    OaepParameters,
    /// RSAES-OAEP names a hash this crate does not read.
    OaepDigest {
        /// The hash algorithm.
        algorithm: ObjectIdentifier,
    },
    /// RSAES-OAEP names a mask generation function other than MGF1.
    OaepMaskGeneration {
        /// The mask generation algorithm.
        algorithm: ObjectIdentifier,
    },
    /// RSAES-OAEP names a pair of hashes this crate does not read.
    OaepCombination,
    /// The content encryption states no initialisation vector.
    NoInitialisationVector,
    /// The content could not be decrypted: the message key could not be unwrapped, was the wrong
    /// size, the padding did not decode or the authentication tag did not hold. One reason for
    /// all of them, on purpose: telling a stranger which step failed makes the RSA key transport
    /// an oracle (Bleichenbacher).
    Damaged,
    /// Encrypted with triple DES, which is refused once the caller's clock is past 2023 (unless
    /// [`Keys::allow_deprecated`](crate::smime::Keys::allow_deprecated)).
    TripleDes,
    /// AES-GCM outside authenticated-enveloped data.
    GcmOutsideAuthenticatedData,
    /// CBC (AES or triple DES) inside authenticated-enveloped data: RFC 5083 allows only
    /// authenticated encryption there, and CBC proves nothing, so it would be labelled
    /// authenticated without a tag.
    CbcInAuthenticatedData,
    /// The content is encrypted with an algorithm refused as too weak or not read here.
    ContentAlgorithm {
        /// The content encryption algorithm.
        algorithm: ObjectIdentifier,
    },
    /// The AES-GCM parameters do not parse (RFC 5084 section 3.2).
    GcmParameters,
    /// The AES-GCM nonce is not 12 bytes.
    GcmNonce,
    /// The AES-GCM tag is not the length its parameters state.
    GcmTagMismatch,
    /// The AES-GCM tag has a length this crate does not read.
    GcmTagLength,
}

impl fmt::Display for UnreadableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnreadableReason::Part => f.write_str("the S/MIME part could not be read"),
            UnreadableReason::Envelope => f.write_str("unreadable encryption"),
            UnreadableReason::AuthAttributes => f.write_str("unreadable authenticated attributes"),
            UnreadableReason::NoContent => {
                f.write_str("the encrypted content is not in the message")
            }
            UnreadableReason::ContentType { content_type } => {
                write!(f, "an S/MIME part holding {content_type} is not read here")
            }
            UnreadableReason::NotKeyTransport => {
                f.write_str("that key cannot decrypt a key-transport recipient")
            }
            UnreadableReason::KeyTransport { algorithm } => {
                write!(f, "keys wrapped with {algorithm} are not read here")
            }
            UnreadableReason::OaepParameters => f.write_str("unreadable RSAES-OAEP parameters"),
            UnreadableReason::OaepDigest { algorithm } => {
                write!(f, "the RSAES-OAEP hash {algorithm} is not read here")
            }
            UnreadableReason::OaepMaskGeneration { algorithm } => {
                write!(f, "mask generation {algorithm} is not read here")
            }
            UnreadableReason::OaepCombination => {
                f.write_str("that RSAES-OAEP combination is not read here")
            }
            UnreadableReason::NoInitialisationVector => {
                f.write_str("the encryption states no initialisation vector")
            }
            UnreadableReason::Damaged => f.write_str(
                "the content could not be decrypted: damaged, tampered with or not for this key",
            ),
            UnreadableReason::TripleDes => {
                f.write_str("encrypted with triple DES, which is no longer read")
            }
            UnreadableReason::GcmOutsideAuthenticatedData => {
                f.write_str("AES-GCM outside authenticated enveloped data")
            }
            UnreadableReason::CbcInAuthenticatedData => {
                f.write_str("CBC inside authenticated enveloped data, which proves nothing")
            }
            UnreadableReason::ContentAlgorithm { algorithm } => write!(
                f,
                "encrypted with {algorithm}, which is refused as too weak or not read here"
            ),
            UnreadableReason::GcmParameters => f.write_str("unreadable AES-GCM parameters"),
            UnreadableReason::GcmNonce => {
                f.write_str("an AES-GCM nonce of other than 12 bytes is not read here")
            }
            UnreadableReason::GcmTagMismatch => {
                f.write_str("the AES-GCM tag is not the length its parameters state")
            }
            UnreadableReason::GcmTagLength => {
                f.write_str("that AES-GCM tag length is not read here")
            }
        }
    }
}

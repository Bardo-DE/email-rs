//! Why a key, a certificate or a message could not be read or made.
//!
//! Every error is a fact about the bytes or the keys, never the network: asking again re-runs
//! the same failure on the same input. Branch on [`Error::kind`]; the text of [`Display`] and of
//! [`source`](std::error::Error::source) is for people and may change. `Display` says what kind
//! of failure it was and nothing more; what was wrong in particular is the `source`, for a
//! reporter that walks the chain.
//!
//! [`Display`]: std::fmt::Display

use crate::openpgp::Fingerprint;
use std::fmt;

/// The result of an operation in this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A key, a certificate or a message did not hold together, or could not be made.
///
/// Never a panic: every byte reaching this crate came off a network a stranger controls.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    /// Why it failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub(crate) fn new(kind: ErrorKind) -> Error {
        Error { kind, source: None }
    }

    pub(crate) fn with_source(
        kind: ErrorKind,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Error {
        Error {
            kind,
            source: Some(source.into()),
        }
    }

    /// Data of `format` that does not hold together, with what was wrong with it.
    pub(crate) fn malformed(
        format: Format,
        why: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Error {
        Error::with_source(ErrorKind::Malformed(format), why)
    }

    /// A valid structure of `format` that this crate does not handle, with what it was.
    #[cfg(feature = "smime")]
    pub(crate) fn unsupported(
        format: Format,
        what: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Error {
        Error::with_source(ErrorKind::Unsupported(format), what)
    }

    /// An input that goes past `limit`.
    pub(crate) fn limit(limit: Limit) -> Error {
        Error::new(ErrorKind::LimitExceeded(limit))
    }

    /// OpenPGP data that does not hold together.
    pub(crate) fn openpgp(why: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        Error::malformed(Format::OpenPgp, why)
    }

    /// S/MIME data that does not hold together.
    pub(crate) fn smime(why: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        Error::malformed(Format::Smime, why)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Error {
        Error::new(kind)
    }
}

/// What went wrong, for a caller that decides what to do about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Data that is not a well-formed key, certificate, message or file of this format.
    #[error("malformed {0} data")]
    Malformed(Format),
    /// Well-formed data using something this crate does not handle or will not accept: an
    /// algorithm, a recipient kind or a file feature (a PKCS#12 file with no integrity check is
    /// refused as one).
    #[error("unsupported {0} feature")]
    Unsupported(Format),
    /// An OpenPGP secret key needs its passphrase, and none was given or the one given is wrong.
    #[error("the OpenPGP key {fingerprint} needs its passphrase")]
    KeyLocked {
        /// The key's fingerprint.
        fingerprint: Fingerprint,
    },
    /// A key has no part that can sign (RFC 9580 section 5.2.3.29, key flags).
    #[error("the key {fingerprint} cannot sign")]
    CannotSign {
        /// The key's fingerprint.
        fingerprint: Fingerprint,
    },
    /// Encryption was asked for with no key or certificate to encrypt to.
    #[error("there is nobody to encrypt to")]
    NoRecipients,
    /// A recipient's key or certificate cannot be encrypted to: revoked (an OpenPGP key by
    /// any revocation, soft or hard), expired, sign-only, or of a kind this crate does not
    /// encrypt with.
    #[error("{recipient} cannot be encrypted to")]
    CannotEncryptTo {
        /// The key or certificate, by its fingerprint.
        recipient: Recipient,
    },
    /// A PKCS#12 file's password is wrong.
    #[error("that password does not open the PKCS#12 file")]
    WrongPassword,
    /// A private key is not the one a certificate certifies.
    #[error("that private key does not belong to that certificate")]
    KeyCertMismatch,
    /// The input is larger or deeper than a [`Limits`](crate::Limits) allows.
    #[error("the input is past a limit: {0}")]
    LimitExceeded(Limit),
    /// A BIMI Verified Mark Certificate does not vouch for a logo.
    #[cfg(feature = "vmc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "vmc")))]
    #[error("the mark certificate does not vouch for the logo: {0}")]
    MarkCertificate(crate::vmc::MarkProblem),
}

/// A recipient's key or certificate, by the fingerprint its format gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Recipient {
    /// An OpenPGP key (RFC 9580).
    OpenPgp(Fingerprint),
    /// An S/MIME certificate.
    Smime(crate::smime::Fingerprint),
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Recipient::OpenPgp(fingerprint) => write!(f, "the OpenPGP key {fingerprint}"),
            Recipient::Smime(fingerprint) => write!(f, "the S/MIME certificate {fingerprint}"),
        }
    }
}

/// Which format an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// OpenPGP (RFC 9580) and PGP/MIME (RFC 3156).
    OpenPgp,
    /// S/MIME (RFC 8551), CMS (RFC 5652) and X.509 (RFC 5280).
    Smime,
    /// PKCS#12 (RFC 7292).
    Pkcs12,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Format::OpenPgp => "OpenPGP",
            Format::Smime => "S/MIME",
            Format::Pkcs12 => "PKCS#12",
        })
    }
}

/// Which of a [`Limits`](crate::Limits)'s bounds an input went past.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limit {
    /// [`Limits::max_input`](crate::Limits::max_input).
    Input,
    /// [`Limits::max_output`](crate::Limits::max_output).
    Output,
    /// [`Limits::max_parts`](crate::Limits::max_parts).
    Parts,
    /// [`Limits::max_items`](crate::Limits::max_items): keys, certificates (also those a
    /// signature carries) or PKCS#12 bags.
    Items,
    /// [`Limits::max_nodes`](crate::Limits::max_nodes): a BER structure of more elements than
    /// that, in a CMS message or a PKCS#12 file.
    Nodes,
    /// [`Limits::rsa_bits`](crate::Limits::rsa_bits): an RSA key of an S/MIME certificate or
    /// private key, or of an OpenPGP key or subkey, outside the allowed sizes.
    RsaBits,
    /// [`Limits::max_kdf_iterations`](crate::Limits::max_kdf_iterations).
    KdfIterations,
    /// [`Limits::max_signatures`](crate::Limits::max_signatures): more signatures on one message
    /// than are checked.
    Signatures,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Limit::Input => "input size",
            Limit::Output => "decrypted or decompressed size",
            Limit::Parts => "number of MIME parts",
            Limit::Items => "number of keys or certificates",
            Limit::Nodes => "number of ASN.1 elements",
            Limit::RsaBits => "RSA key size",
            Limit::KdfIterations => "key derivation iterations",
            Limit::Signatures => "number of signatures",
        })
    }
}

//! Why a TXT string is not a record this crate will use.
//!
//! No error carries text from the record: the strings came out of DNS, from whoever publishes
//! them, and an error is logged and shown.

use crate::wire::{
    EVIDENCE_TAG, LOCATION_TAG, PERCENT_TAG, POLICY_TAG, SUBDOMAIN_POLICY_TAG, VERSION_TAG,
};
use std::fmt;

/// The result of an operation in this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A TXT string was refused.
///
/// Never a panic: every byte reaching this crate came out of DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Why it failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub(crate) fn new(kind: ErrorKind) -> Error {
        Error { kind }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl std::error::Error for Error {}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Error {
        Error::new(kind)
    }
}

/// A tag of a record this crate reads, for an error to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Tag {
    /// `v`, the version, which opens every record.
    Version,
    /// BIMI's `l`: the logo.
    Location,
    /// BIMI's `a`: the evidence document.
    Evidence,
    /// DMARC's `p`: the domain's policy.
    Policy,
    /// DMARC's `sp`: its subdomains' policy.
    SubdomainPolicy,
    /// DMARC's `pct`: the share of mail the policy applies to.
    Percent,
}

impl Tag {
    /// The tag's name as the record writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Tag::Version => VERSION_TAG,
            Tag::Location => LOCATION_TAG,
            Tag::Evidence => EVIDENCE_TAG,
            Tag::Policy => POLICY_TAG,
            Tag::SubdomainPolicy => SUBDOMAIN_POLICY_TAG,
            Tag::Percent => PERCENT_TAG,
        }
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What went wrong, for a caller that decides what to do about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// It does not open with `v=BIMI1`.
    #[error("not a BIMI record")]
    NotBimi,
    /// It does not open with `v=DMARC1`.
    #[error("not a DMARC record")]
    NotDmarc,
    /// A DMARC record whose `p` is missing or not `none`, `quarantine` or `reject`.
    #[error("the DMARC record has no usable policy")]
    NoPolicy,
    /// A part of the tag list is not `name=value`.
    #[error("the record is not a list of name=value tags")]
    Malformed,
    /// A tag appears twice.
    #[error("the tag {0} appears twice")]
    Repeated(Tag),
    /// `l=` or `a=` is not a single `https:` URL with a host and without credentials.
    #[error("not a single https URL")]
    NotHttps,
    /// The record is longer than [`Limits::max_record_len`](crate::Limits::max_record_len), or an
    /// `l=` or `a=` URL is longer than [`Limits::max_url_len`](crate::Limits::max_url_len).
    #[error("the record or a URL in it is too long")]
    TooLong,
}

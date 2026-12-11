//! The wire text of the two records, named once.
//!
//! Private. The tag names and versions of the BIMI assertion record (the BIMI draft's "BIMI
//! Assertion Record Definition") and of the DMARC record (RFC 7489 §6.3): `record.rs` reads them
//! and `error.rs` names them in a [`Tag`](crate::Tag). Tag names compare without regard to case;
//! versions are exact.

/// The `v` tag, which opens every record.
pub(crate) const VERSION_TAG: &str = "v";
/// The version of a BIMI assertion record.
pub(crate) const BIMI_VERSION: &str = "BIMI1";
/// The version of a DMARC record (RFC 7489 §6.3).
pub(crate) const DMARC_VERSION: &str = "DMARC1";
/// BIMI's `l` tag: where the logo is.
pub(crate) const LOCATION_TAG: &str = "l";
/// BIMI's `a` tag: where the evidence document is.
pub(crate) const EVIDENCE_TAG: &str = "a";
/// DMARC's `p` tag: the domain's policy (RFC 7489 §6.3).
pub(crate) const POLICY_TAG: &str = "p";
/// DMARC's `sp` tag: its subdomains' policy (RFC 7489 §6.3).
pub(crate) const SUBDOMAIN_POLICY_TAG: &str = "sp";
/// DMARC's `pct` tag: the share of failing mail the policy applies to (RFC 7489 §6.3).
pub(crate) const PERCENT_TAG: &str = "pct";

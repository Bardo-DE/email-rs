//! Whether a signer's certificate is believed: a chain to a trust anchor, dates, purpose, name.
//!
//! RFC 5280 §6's path validation, cut to what mail needs and what can be known offline: each
//! link's signature and dates, each issuer a CA allowed to issue (`cA` set, and `keyCertSign` when
//! it states a key usage) within the `pathLenConstraint` of every CA above it (§4.2.1.9), the end
//! a trust anchor. No revocation — nothing here fetches a CRL or asks an OCSP responder, so a
//! revoked certificate whose chain is otherwise sound is believed. No name or policy
//! constraints.

use super::CertificateProblem;
use super::cert::Certificate;
use super::sign::issued;
use crate::common::distinct;
use std::ops::ControlFlow;
use std::time::SystemTime;

/// The longest chain followed. Real ones are three or four long.
const MAX_CHAIN: usize = 8;

/// What is wrong with `signer` as the certificate behind a signature checked at `at`, from the
/// address `from`: empty when nothing is. `at` is the caller's clock: a date the signature or the
/// message states for itself is the signer's to choose, and checks nothing.
///
/// Issuers are looked for among `anchors` first, then in `pool` — the certificates the message
/// carried and those the caller holds. A certificate that is itself an anchor needs no issuer.
pub(crate) fn problems(
    signer: &Certificate,
    pool: &[Certificate],
    anchors: &[Certificate],
    at: SystemTime,
    from: Option<&str>,
) -> Vec<CertificateProblem> {
    let address = match from {
        Some(from) if signer.is_for(from) => None,
        Some(from) => Some(CertificateProblem::NotFrom {
            from: from.trim().to_owned(),
        }),
        None => Some(CertificateProblem::NotFrom {
            from: String::new(),
        }),
    };
    let issuers: Vec<CertificateProblem> = match chain(signer, pool, anchors) {
        Some(issuers) => issuers
            .into_iter()
            .filter_map(|issuer| dated(issuer, at))
            .collect(),
        None => vec![CertificateProblem::Untrusted],
    };
    // In the order found, each once.
    distinct(
        dated(signer, at)
            .into_iter()
            .chain((!signer.may_sign_mail()).then_some(CertificateProblem::NotForEmail))
            .chain(address)
            .chain(issuers),
    )
}

/// The certificate's dates against `at`.
fn dated(cert: &Certificate, at: SystemTime) -> Option<CertificateProblem> {
    if at > cert.not_after() {
        Some(CertificateProblem::Expired {
            not_after: cert.not_after(),
        })
    } else if at < cert.not_before() {
        Some(CertificateProblem::NotYetValid {
            not_before: cert.not_before(),
        })
    } else {
        None
    }
}

/// [`chain`], for another kind of certificate than a mail signer's: a mark certificate's
/// (`vmc`), whose purpose and names are checked there.
#[cfg(feature = "vmc")]
pub(crate) fn chain_to_anchor<'a>(
    leaf: &'a Certificate,
    pool: &'a [Certificate],
    anchors: &'a [Certificate],
) -> Option<Vec<&'a Certificate>> {
    chain(leaf, pool, anchors)
}

/// The intermediate issuers from `leaf` up to a trust anchor, the anchor itself not included
/// (an anchor is trusted as given, dates and all, as RFC 5280 §6.1.1 treats one). `None` when no
/// chain reaches an anchor.
fn chain<'a>(
    leaf: &'a Certificate,
    pool: &'a [Certificate],
    anchors: &'a [Certificate],
) -> Option<Vec<&'a Certificate>> {
    let is_anchor = |cert: &Certificate| anchors.iter().any(|a| a.as_der() == cert.as_der());
    if is_anchor(leaf) {
        return Some(Vec::new());
    }
    // One link per step, at most `MAX_CHAIN` of them, from the leaf up.
    match (0..MAX_CHAIN).try_fold((Vec::new(), leaf), |(path, current), _| {
        match link(current, &path, pool, anchors) {
            Link::Anchored => ControlFlow::Break(Some(path)),
            Link::Broken => ControlFlow::Break(None),
            Link::Issuer(next) => ControlFlow::Continue((
                path.into_iter().chain(std::iter::once(next)).collect(),
                next,
            )),
        }
    }) {
        ControlFlow::Break(found) => found,
        ControlFlow::Continue(_) => None,
    }
}

/// What stands above a certificate in a chain.
enum Link<'a> {
    /// A trust anchor issued it.
    Anchored,
    /// An intermediate certificate from the pool did.
    Issuer(&'a Certificate),
    /// Nothing that may issue it.
    Broken,
}

/// What issued `current`, the certificates of `path` below it not to be used again.
///
/// An issuer is a CA that may sign certificates, and whose path length constraint allows the
/// intermediate certificates already in `path` beneath it (RFC 5280 section 4.2.1.9): at most
/// that many, the self-issued ones not counted.
fn link<'a>(
    current: &Certificate,
    path: &[&Certificate],
    pool: &'a [Certificate],
    anchors: &[Certificate],
) -> Link<'a> {
    let issuer_name = &current.inner.tbs_certificate.issuer;
    let named = |candidate: &&Certificate| candidate.inner.tbs_certificate.subject == *issuer_name;
    let below = path.iter().filter(|cert| !cert.is_self_issued()).count();
    if anchors.iter().filter(named).any(|anchor| {
        anchor.may_issue_as_anchor() && anchor.allows_path_below(below) && issued(current, anchor)
    }) {
        return Link::Anchored;
    }
    pool.iter()
        .filter(named)
        .find(|candidate| {
            candidate.as_der() != current.as_der()
                && !path.iter().any(|p| p.as_der() == candidate.as_der())
                && candidate.may_issue()
                && candidate.allows_path_below(below)
                && issued(current, candidate)
        })
        .map_or(Link::Broken, Link::Issuer)
}

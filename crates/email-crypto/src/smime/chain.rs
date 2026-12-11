//! Whether a signer's certificate is believed: a chain to a trust anchor, dates, purpose, name.
//!
//! RFC 5280 §6's path validation, cut to what mail needs and what can be known offline: each
//! link's signature and dates, each issuer a CA allowed to issue, the end a trust anchor. No
//! revocation — nothing here fetches a CRL or asks an OCSP responder, so a revoked certificate
//! whose chain is otherwise sound is believed. No name or policy constraints.

use super::CertificateProblem;
use super::cert::Certificate;
use super::sign::issued;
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
    let mut out = Vec::new();
    let mut note = |problem: CertificateProblem| {
        if !out.contains(&problem) {
            out.push(problem);
        }
    };
    if let Some(problem) = dated(signer, at) {
        note(problem);
    }
    if !signer.may_sign_mail() {
        note(CertificateProblem::NotForEmail);
    }
    match from {
        Some(from) if signer.is_for(from) => {}
        Some(from) => note(CertificateProblem::NotFrom {
            from: from.trim().to_owned(),
        }),
        None => note(CertificateProblem::NotFrom {
            from: String::new(),
        }),
    }
    match chain(signer, pool, anchors) {
        Some(issuers) => {
            for issuer in issuers {
                if let Some(problem) = dated(issuer, at) {
                    note(problem);
                }
            }
        }
        None => note(CertificateProblem::Untrusted),
    }
    out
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
    let mut path: Vec<&Certificate> = Vec::new();
    let mut current = leaf;
    for _ in 0..MAX_CHAIN {
        let issuer_name = &current.inner.tbs_certificate.issuer;
        let named =
            |candidate: &&Certificate| candidate.inner.tbs_certificate.subject == *issuer_name;
        if anchors
            .iter()
            .filter(named)
            .any(|anchor| anchor.may_issue_as_anchor() && issued(current, anchor))
        {
            return Some(path);
        }
        let next = pool.iter().filter(named).find(|candidate| {
            candidate.as_der() != current.as_der()
                && !path.iter().any(|p| p.as_der() == candidate.as_der())
                && candidate.may_issue()
                && issued(current, candidate)
        })?;
        path.push(next);
        current = next;
    }
    None
}

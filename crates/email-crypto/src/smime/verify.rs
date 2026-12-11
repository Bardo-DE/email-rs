//! Signatures checked: SignedData's signers against the content, and each signer's certificate
//! against the trust anchors (`chain`).

use super::asn1;
use super::ber::Implicit;
use super::cert::Certificate;
use super::chain::{self, Issuance};
use super::open::{Checked, Keys, Signer, inner};
use super::sign::{DigestAlg, signature_digest, verifies};
use super::{BadSignature, MalformedSignature, ObjectIdentifier, Verification};
use crate::common::distinct;
use crate::time::unix_secs;
use crate::{Coverage, Limits, Result};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::OctetString;
use der::{Decode, Encode};
use std::collections::HashSet;
use std::time::SystemTime;

/// SignedData checked. `detached` is the content for a detached signature; otherwise the content
/// is the one the SignedData encapsulates. `from` is every address of the message's `From`: the
/// signer's certificate must name all of them.
///
/// The work is bounded by what `limits` allows the message to carry: at most
/// [`Limits::max_signatures`] signers (more is [`Limit::Signatures`](crate::Limit::Signatures))
/// and [`Limits::max_items`] certificates (more is [`Limit::Items`](crate::Limit::Items)). The
/// content is hashed once per digest algorithm the signers use, whatever their number, and which
/// certificate issued which is checked once per pair.
///
/// With several signers the best verdict wins, as [`Verification`] says.
pub(super) fn signed_data(
    info: &ContentInfo,
    detached: Option<&[u8]>,
    keys: &Keys<'_>,
    coverage: Coverage,
    from: &[String],
    limits: &Limits,
) -> Result<Checked> {
    let bad = |why: BadSignature| Checked {
        content: detached.map(<[u8]>::to_vec).unwrap_or_default(),
        verification: Verification::Bad { why, coverage },
        signer: None,
    };
    let Some(data) = inner::<SignedData>(info, Implicit::Keep, limits)? else {
        return Ok(bad(BadSignature::Malformed {
            why: MalformedSignature::Unreadable,
        }));
    };
    let encapsulated = data
        .encap_content_info
        .econtent
        .as_ref()
        .map(|any| any.value().to_vec());
    let content = match (detached, &encapsulated) {
        (Some(bytes), _) => bytes.to_vec(),
        (None, Some(bytes)) => bytes.clone(),
        (None, None) => {
            return Ok(bad(BadSignature::Malformed {
                why: MalformedSignature::NoContent,
            }));
        }
    };
    limits.check_signatures(data.signer_infos.0.len())?;
    limits.check_items(data.certificates.as_ref().map_or(0, |set| set.0.len()))?;
    let carried: Vec<Certificate> = data
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Certificate::from_parsed(cert.clone()),
            CertificateChoices::Other(_) => None,
        })
        .fold(
            (HashSet::new(), Vec::new()),
            |(mut seen, mut kept), cert| {
                if seen.insert(cert.fingerprint()) {
                    kept.push(cert);
                }
                (seen, kept)
            },
        )
        .1;
    // The issuers any signer's certificate may chain through: what the message carried, those of
    // an acceptable key size, and what the caller holds. Built once.
    let pool: Vec<Certificate> = carried
        .iter()
        .filter(|cert| {
            cert.rsa_modulus_bits()
                .is_none_or(|bits| limits.check_rsa_bits(bits).is_ok())
        })
        .chain(keys.certs)
        .cloned()
        .collect();
    let hashes = digests(data.signer_infos.0.iter(), &content);
    let issuance = Issuance::default();
    let verdicts: Vec<(Verification, Option<Signer>)> = data
        .signer_infos
        .0
        .iter()
        .map(|si| {
            one_signer(
                si,
                &data.encap_content_info.econtent_type,
                &Material {
                    content: &content,
                    hashes: &hashes,
                    carried: &carried,
                    pool: &pool,
                    issuance: &issuance,
                },
                keys,
                coverage,
                from,
                limits,
            )
        })
        .collect();
    // The best verdict among the signers: a good one, then one whose certificate falls short,
    // then a bad one, then one nobody knows. A message is as good as its best signer: the
    // signers are not alternatives to each other, one that is good for the sender is enough, and
    // another signer (a list, a gateway, a second certificate) that falls short does not undo it.
    // What a good verdict names is the signer who earned it.
    let rank = |v: &Verification| match v {
        Verification::Good { .. } => 0,
        Verification::InvalidCertificate { .. } => 1,
        Verification::Bad { .. } => 2,
        Verification::UnknownSigner { .. } => 3,
        Verification::NoSignature => 4,
    };
    let (verification, signer) = verdicts
        .into_iter()
        .min_by_key(|(v, _)| rank(v))
        .unwrap_or((Verification::NoSignature, None));
    Ok(Checked {
        content,
        verification,
        signer,
    })
}

/// When a SHA-1 signature stops being believed, as seconds after the epoch: 2021-01-01T00:00:00Z
/// (RFC 8551 section 2.2 calls SHA-1 historic; this crate takes 2020 as when collisions became
/// practical).
///
/// Compared with the caller's clock and never with a date in the message: a signing time is the
/// signer's to choose, so a forger would choose one before the cutoff. A caller that must read
/// old mail says so in [`Keys::allow_deprecated`].
const SHA1_CUTOFF: u64 = 1_609_459_200;

/// What every signer of one SignedData is checked against, prepared once.
struct Material<'a> {
    content: &'a [u8],
    /// The content hashed with each digest algorithm the signers use.
    hashes: &'a [(DigestAlg, Vec<u8>)],
    /// The certificates the message carried, each once.
    carried: &'a [Certificate],
    /// Where issuers are looked for: see [`signed_data`].
    pool: &'a [Certificate],
    issuance: &'a Issuance,
}

/// The content hashed with each digest algorithm any of `signers` names, directly or through its
/// signature algorithm, each once.
fn digests<'a>(
    signers: impl Iterator<Item = &'a SignerInfo>,
    content: &[u8],
) -> Vec<(DigestAlg, Vec<u8>)> {
    distinct(signers.flat_map(|si| {
        let digest = DigestAlg::of(&si.digest_alg.oid).ok();
        let signature = digest.and_then(|d| signature_digest(&si.signature_algorithm, d).ok());
        digest.into_iter().chain(signature)
    }))
    .into_iter()
    .map(|alg| (alg, alg.hash(content)))
    .collect()
}

fn one_signer(
    si: &SignerInfo,
    content_type: &const_oid::ObjectIdentifier,
    material: &Material<'_>,
    keys: &Keys<'_>,
    coverage: Coverage,
    from: &[String],
    limits: &Limits,
) -> (Verification, Option<Signer>) {
    let Material {
        content,
        hashes,
        carried,
        pool,
        issuance,
    } = *material;
    let bad = |why: BadSignature| (Verification::Bad { why, coverage }, None);
    let Some(cert) = carried
        .iter()
        .chain(keys.certs)
        .find(|c| identifies(&si.sid, c))
        .cloned()
    else {
        return (Verification::UnknownSigner { coverage }, None);
    };
    let signer = Signer {
        chain: carried
            .iter()
            .filter(|c| c.fingerprint() != cert.fingerprint())
            .cloned()
            .collect(),
        cert: cert.clone(),
    };
    // A key past the sizes allowed is not checked at all: a signature with it costs more than the
    // message may ask for, and the RSA implementation cannot read the largest anyway.
    if cert
        .rsa_modulus_bits()
        .is_some_and(|bits| limits.check_rsa_bits(bits).is_err())
    {
        return bad(BadSignature::Unsupported {
            algorithm: ObjectIdentifier::of(&asn1::RSA_ENCRYPTION),
        });
    }
    let digest = match DigestAlg::of(&si.digest_alg.oid) {
        Ok(digest) => digest,
        Err(name) if si.digest_alg.oid == asn1::MD5 => {
            return bad(BadSignature::Weak { algorithm: name });
        }
        Err(name) => return bad(BadSignature::Unsupported { algorithm: name }),
    };
    let sig_digest = match signature_digest(&si.signature_algorithm, digest) {
        Ok(d) => d,
        Err(why) => return bad(why),
    };
    let claimed_signing_time = si.signed_attrs.as_ref().and_then(signing_time);
    if (digest == DigestAlg::Sha1 || sig_digest == DigestAlg::Sha1)
        && !keys.allow_deprecated
        && unix_secs(keys.now) >= SHA1_CUTOFF
    {
        return bad(BadSignature::Weak {
            algorithm: ObjectIdentifier::of(&asn1::SHA1),
        });
    }
    let hashed = |alg: DigestAlg| {
        hashes
            .iter()
            .find(|(known, _)| *known == alg)
            .map_or_else(|| alg.hash(content), |(_, hash)| hash.clone())
    };
    let content_hash = hashed(digest);
    let hash = match &si.signed_attrs {
        Some(attrs) => {
            let stated = attribute(attrs, &asn1::MESSAGE_DIGEST)
                .and_then(|any| any.decode_as::<OctetString>().ok());
            match stated {
                Some(stated) if stated.as_bytes() == content_hash.as_slice() => {}
                Some(_) => return bad(BadSignature::Altered),
                None => {
                    return bad(BadSignature::Malformed {
                        why: MalformedSignature::NoMessageDigest,
                    });
                }
            }
            let stated_type = attribute(attrs, &asn1::CONTENT_TYPE)
                .and_then(|any| any.decode_as::<const_oid::ObjectIdentifier>().ok());
            if stated_type.as_ref() != Some(content_type) {
                return bad(BadSignature::Malformed {
                    why: MalformedSignature::ContentTypeMismatch,
                });
            }
            // The signature is over the attributes' DER encoding with the SET tag (RFC 5652
            // §5.4), not the IMPLICIT [0] they travel under.
            let Ok(der) = attrs.to_der() else {
                return bad(BadSignature::Malformed {
                    why: MalformedSignature::SignedAttributes,
                });
            };
            sig_digest.hash(&der)
        }
        None if sig_digest == digest => content_hash,
        None => hashed(sig_digest),
    };
    match verifies(
        &cert.inner.tbs_certificate.subject_public_key_info,
        &si.signature_algorithm,
        sig_digest,
        &hash,
        si.signature.as_bytes(),
    ) {
        Ok(true) => {}
        Ok(false) => return bad(BadSignature::Forged),
        Err(why) => return bad(why),
    }
    // The certificate is judged at the caller's now. The signing time is the signer's own
    // statement, so a backdated one must not make an expired or compromised certificate good: it
    // is reported, as a claim, and checked against nothing.
    let problems = chain::problems(&cert, pool, keys.anchors, keys.now, from, issuance);
    let signer_fp = cert.fingerprint();
    let verification = if problems.is_empty() {
        Verification::Good {
            signer: signer_fp,
            coverage,
            claimed_signing_time,
        }
    } else {
        Verification::InvalidCertificate {
            signer: signer_fp,
            problems,
            coverage,
            claimed_signing_time,
        }
    };
    (verification, Some(signer))
}

/// Whether `sid` names `cert`.
fn identifies(sid: &SignerIdentifier, cert: &Certificate) -> bool {
    let tbs = &cert.inner.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            tbs.issuer == ias.issuer && tbs.serial_number == ias.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => {
            cert.subject_key_id().as_deref() == Some(ski.0.as_bytes())
        }
    }
}

fn attribute<'a>(
    attrs: &'a x509_cert::attr::Attributes,
    oid: &const_oid::ObjectIdentifier,
) -> Option<&'a der::Any> {
    attrs
        .iter()
        .find(|a| a.oid == *oid)
        .and_then(|a| a.values.iter().next())
}

/// The `signingTime` attribute (RFC 5652 section 11.3), as the signer wrote it.
fn signing_time(attrs: &x509_cert::attr::Attributes) -> Option<SystemTime> {
    let time =
        x509_cert::time::Time::from_der(&attribute(attrs, &asn1::SIGNING_TIME)?.to_der().ok()?)
            .ok()?;
    Some(time.to_system_time())
}

//! The evidence behind a brand logo: a Verified Mark Certificate, and the logo it carries.
//!
//! A BIMI record's `a=` names a PEM file: the mark certificate first, then the issuers it chains
//! through. What makes the logo believable is a certification authority that checked the mark
//! and put it in the certificate, so all of this must hold before a logo is shown:
//!
//! - the chain reaches one of the given trust anchors, every link signed by the next and within
//!   its dates at the instant the caller gives, every issuer a CA allowed to sign certificates
//!   and within the path length constraint of those above it (the S/MIME path check,
//!   `smime::chain`; no revocation is asked);
//! - the certificate is for marks: its extended key usage names
//!   `id-kp-BrandIndicatorforMessageIdentification` (1.3.6.1.5.5.7.3.31);
//! - it names the domain: a subject alternative name `dNSName` equal to it, whole;
//! - it carries the logo (RFC 3709 logotype extension, the subject logo), as a `data:` URL of
//!   `image/svg+xml` or `image/svg+xml+gzip` (see below), and one of the hashes the certificate
//!   states for it, SHA-256 or wider, matches the bytes;
//! - neither it nor an issuer has a critical extension this crate does not process (RFC 5280
//!   section 4.2), and an issuer's extended key usage, if it states one, allows the BIMI purpose.
//!
//! # The logo's media type, and gzip
//!
//! The BIMI mark certificate guidelines have the certificate carry the logo as SVG Tiny PS
//! compressed with gzip: the logotype's media type is `image/svg+xml+gzip` and its URI a
//! `data:image/svg+xml+gzip;base64,` URL holding the gzip stream (RFC 3709 itself says nothing
//! of either; the guidelines were not consulted online while this was written, so a certificate
//! that spells it otherwise is a bug report). Both spellings are read, each of plain
//! `image/svg+xml` and of `image/svg+xml+gzip`, and what the base64 holds decides whether it is
//! decompressed (the gzip magic, `1f 8b`), not the name, so a certificate that names one and
//! carries the other is still read. The hash the certificate states is over the bytes as
//! carried (the gzip stream when it is gzipped), which is what RFC 3709 hashes: the object the
//! URI names. Decompression is bounded: no more than [`MAX_SVG`] bytes come out of a stream,
//! however small it is (the gzip bomb bound of [`svg_bytes`]).
//!
//! The logo returned is the certificate's. The caller also fetched the record's `l=`, and shows
//! nothing unless the two are the same image ([`same_logo`]).

use crate::smime::Certificate;
use crate::smime::chain_to_anchor;
use crate::{Error, ErrorKind, Limits, Result};
use base64::Engine as _;
use const_oid::ObjectIdentifier as Oid;
use const_oid::db::rfc5912::{ID_SHA_256, ID_SHA_384, ID_SHA_512};
use sha2::Digest as _;
use std::fmt;
use std::io::Read as _;
use std::time::SystemTime;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};

/// `id-kp-BrandIndicatorforMessageIdentification` (the BIMI draft, "Mark Verifying Entities"
/// section; not in `const_oid`'s database).
pub(crate) const ID_KP_BRAND_INDICATOR_FOR_MESSAGE_IDENTIFICATION: Oid =
    Oid::new_unwrap("1.3.6.1.5.5.7.3.31");
/// `id-pe-logotype` (RFC 3709 §4.1; not in `const_oid`'s database).
pub(crate) const ID_PE_LOGOTYPE: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.1.12");

/// The media types a certificate holds its SVG logo under: plain, and gzipped (`.svgz`), which is
/// how the BIMI guidelines have it.
const SVG_MEDIA_TYPES: [&str; 2] = ["image/svg+xml", "image/svg+xml+gzip"];

/// Whether `media` names an SVG logo, compared whole and without regard to case.
fn is_svg_media(media: &str) -> bool {
    SVG_MEDIA_TYPES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(media.trim()))
}

/// The largest SVG this reads, compressed or not. The draft asks for logos of at most 32 KiB.
pub const MAX_SVG: usize = 32 * 1024;

/// The most bytes of PEM read: a mark certificate carries its logo (at most [`MAX_SVG`]) as
/// base64, and its issuers beside it. The file comes from the domain of a stranger, so this is far
/// smaller than [`Limits::default`]'s input size.
pub const MAX_PEM: usize = 256 * 1024;

/// The most certificates read from the PEM: the mark certificate and the issuers it chains
/// through, which is three or four in practice.
pub const MAX_CERTIFICATES: usize = 8;

/// Why a mark certificate does not vouch for a logo: the reason in an
/// [`ErrorKind::MarkCertificate`](crate::ErrorKind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MarkProblem {
    /// Not a PEM certificate, no certificate in it, or past [`MAX_PEM`] or [`MAX_CERTIFICATES`].
    Unreadable,
    /// It, or an issuer, had expired at the time checked.
    Expired,
    /// It, or an issuer, was not yet valid at the time checked.
    NotYetValid,
    /// It has an extension marked critical that this crate does not process (RFC 5280 section
    /// 4.2).
    CriticalExtension,
    /// Its extended key usage does not name marks.
    NotForMarks,
    /// No subject alternative name is the domain.
    NotForDomain,
    /// No chain from it reaches a trust anchor.
    Untrusted,
    /// It carries no SVG logo this reader can find.
    NoLogo,
    /// No hash it states for the logo is one this reader accepts, or none matches.
    LogoHash,
}

impl fmt::Display for MarkProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MarkProblem::Unreadable => "not a readable mark certificate",
            MarkProblem::Expired => "the certificate has expired",
            MarkProblem::NotYetValid => "the certificate is not yet valid",
            MarkProblem::CriticalExtension => {
                "the certificate has a critical extension that is not processed"
            }
            MarkProblem::NotForMarks => "the certificate is not for marks",
            MarkProblem::NotForDomain => "the certificate is not for the domain",
            MarkProblem::Untrusted => "the certificate does not chain to a trust anchor",
            MarkProblem::NoLogo => "the certificate carries no logo",
            MarkProblem::LogoHash => "no hash the certificate states matches its logo",
        })
    }
}

impl From<MarkProblem> for Error {
    fn from(problem: MarkProblem) -> Error {
        Error::new(ErrorKind::MarkCertificate(problem))
    }
}

/// Whether `cert` is within its dates at `at`: the error that says how it is not.
fn dating(cert: &Certificate, at: SystemTime) -> Result<()> {
    if at > cert.not_after() {
        Err(MarkProblem::Expired.into())
    } else if at < cert.not_before() {
        Err(MarkProblem::NotYetValid.into())
    } else {
        Ok(())
    }
}

/// The SVG `pem`'s mark certificate vouches for, for mail from `domain` at `at`, decompressed.
///
/// `pem` is the BIMI record's `a=` file: the mark certificate first, then the issuers it chains
/// through. `anchors` are the trust anchors. The file is read within [`MAX_PEM`] bytes and
/// [`MAX_CERTIFICATES`] certificates; the failure is an [`ErrorKind::MarkCertificate`].
///
/// The checks run in this order, and the first to fail names the [`MarkProblem`]: the PEM reads
/// ([`MarkProblem::Unreadable`]); the mark certificate's dates at `at`
/// ([`Expired`](MarkProblem::Expired), [`NotYetValid`](MarkProblem::NotYetValid)); its extended
/// key usage names marks ([`NotForMarks`](MarkProblem::NotForMarks)); no critical extension
/// besides the logotype that the chain check does not process
/// ([`CriticalExtension`](MarkProblem::CriticalExtension)); a `dNSName` of its subject
/// alternative name equals `domain` whole, ignoring case and a trailing dot
/// ([`NotForDomain`](MarkProblem::NotForDomain), so a parent domain does not match); a chain of
/// at most 8 reaches one of `anchors` ([`Untrusted`](MarkProblem::Untrusted)) with every issuer in
/// its dates ([`Expired`](MarkProblem::Expired)) and an extended key usage, where it states one,
/// that allows marks; the logotype extension holds an `image/svg+xml` or `image/svg+xml+gzip`
/// `data:` URL ([`NoLogo`](MarkProblem::NoLogo)); and a SHA-256, SHA-384 or
/// SHA-512 hash the certificate states matches the bytes ([`LogoHash`](MarkProblem::LogoHash)).
/// The SVG is returned gunzipped when the certificate holds it gzipped.
///
/// No revocation is asked (see [`manual::security`](crate::manual::security)), the logo is not
/// checked to be a safe SVG, and a trust anchor's own dates are not checked.
///
/// # Errors
///
/// [`ErrorKind::MarkCertificate`] with the [`MarkProblem`] above.
///
/// # Examples
///
/// ```
/// # #[cfg(all(feature = "vmc", feature = "testing"))]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use email_crypto::testing::bimi::{LOGO, Mark, authority, now, pem};
/// use email_crypto::vmc;
///
/// let authority = authority("Example", 10);
/// let file = pem(&authority, &Mark::new(&["brand.example"], LOGO.as_bytes()));
/// let anchors = [authority.root.clone()];
///
/// let svg = vmc::verify(&file, "brand.example", &anchors, now())?;
/// assert_eq!(svg, LOGO.as_bytes());
/// assert!(vmc::same_logo(LOGO.as_bytes(), &svg));
/// # Ok(())
/// # }
/// # #[cfg(not(all(feature = "vmc", feature = "testing")))]
/// # fn main() {}
/// ```
pub fn verify(
    pem: &[u8],
    domain: &str,
    anchors: &[Certificate],
    at: SystemTime,
) -> Result<Vec<u8>> {
    let limits = Limits::default()
        .with_max_input(MAX_PEM)
        .with_max_items(MAX_CERTIFICATES);
    let certs = crate::smime::read_certs(pem, &limits).map_err(|source| {
        Error::with_source(ErrorKind::MarkCertificate(MarkProblem::Unreadable), source)
    })?;
    let (leaf, pool) = certs.split_first().ok_or(MarkProblem::Unreadable)?;
    dating(leaf, at)?;
    if !for_marks(leaf) {
        return Err(MarkProblem::NotForMarks.into());
    }
    if leaf.unknown_critical_extension(&[ID_PE_LOGOTYPE]).is_some() {
        return Err(MarkProblem::CriticalExtension.into());
    }
    if !names(leaf, domain) {
        return Err(MarkProblem::NotForDomain.into());
    }
    let issuers = chain_to_anchor(
        leaf,
        pool,
        anchors,
        ID_KP_BRAND_INDICATOR_FOR_MESSAGE_IDENTIFICATION,
    )
    .ok_or(MarkProblem::Untrusted)?;
    issuers
        .into_iter()
        .try_for_each(|issuer| dating(issuer, at))?;
    let extension = leaf
        .inner
        .tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|ext| ext.extn_id == ID_PE_LOGOTYPE)
        .ok_or(MarkProblem::NoLogo)?;
    let logo = subject_logo(extension.extn_value.as_bytes()).ok_or(MarkProblem::NoLogo)?;
    let data = svg_data_url(&logo.uri).ok_or(MarkProblem::NoLogo)?;
    let matched = logo.hashes.iter().any(|(alg, value)| {
        let computed: Vec<u8> = if *alg == ID_SHA_256 {
            sha2::Sha256::digest(&data).to_vec()
        } else if *alg == ID_SHA_384 {
            sha2::Sha384::digest(&data).to_vec()
        } else if *alg == ID_SHA_512 {
            sha2::Sha512::digest(&data).to_vec()
        } else {
            return false;
        };
        computed == *value
    });
    if !matched {
        return Err(MarkProblem::LogoHash.into());
    }
    svg_bytes(&data).ok_or_else(|| MarkProblem::NoLogo.into())
}

/// Whether the logo fetched from the record's `l=` is the certificate's: the same SVG once
/// either is decompressed.
#[must_use]
pub fn same_logo(fetched: &[u8], certified: &[u8]) -> bool {
    svg_bytes(fetched).is_some_and(|svg| svg == certified)
}

/// `bytes` as SVG text: gunzipped when gzipped (`.svgz`, which is how a certificate usually
/// holds it), at most [`MAX_SVG`] either way.
#[must_use]
pub fn svg_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > MAX_SVG {
        return None;
    }
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return Some(bytes.to_vec());
    }
    // `read_to_end` fills a buffer it is given: the reader's API takes `&mut`.
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .take(MAX_SVG as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= MAX_SVG).then_some(out)
}

fn for_marks(cert: &Certificate) -> bool {
    matches!(
        cert.inner.tbs_certificate.get::<ExtendedKeyUsage>(),
        Ok(Some((_, eku))) if eku.0.contains(&ID_KP_BRAND_INDICATOR_FOR_MESSAGE_IDENTIFICATION)
    )
}

fn names(cert: &Certificate, domain: &str) -> bool {
    let domain = domain.trim_end_matches('.');
    match cert.inner.tbs_certificate.get::<SubjectAltName>() {
        Ok(Some((_, san))) => san.0.iter().any(|name| {
            matches!(name, GeneralName::DnsName(dns)
                if dns.as_str().trim_end_matches('.').eq_ignore_ascii_case(domain))
        }),
        _ => false,
    }
}

/// The bytes of a `data:image/svg+xml;base64,…` or `data:image/svg+xml+gzip;base64,…` URL (the
/// gzip stream, as carried: [`svg_bytes`] unzips it). Any other URL is not followed: a
/// certificate pointing elsewhere for its logo is not carrying it.
fn svg_data_url(uri: &str) -> Option<Vec<u8>> {
    let rest = uri.strip_prefix("data:")?;
    let (head, body) = rest.split_once(',')?;
    let (media, params) = head.split_once(';')?;
    if !is_svg_media(media)
        || !params
            .split(';')
            .any(|p| p.trim().eq_ignore_ascii_case("base64"))
    {
        return None;
    }
    // Four characters of base64 carry three bytes; a larger body cannot hold an allowed SVG.
    if body.len() > MAX_SVG / 3 * 4 + 8 {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .ok()
}

/// The subject logo's first image: its URL and its stated hashes.
#[derive(Debug, PartialEq, Eq)]
struct Logo {
    uri: String,
    hashes: Vec<(Oid, Vec<u8>)>,
}

/// RFC 3709 §4.1, read as far as the subject logo's first image:
///
/// ```text
/// LogotypeExtn ::= SEQUENCE { communityLogos [0] EXPLICIT …, issuerLogo [1] EXPLICIT …,
///                             subjectLogo [2] EXPLICIT LogotypeInfo OPTIONAL, … }
/// LogotypeInfo ::= CHOICE { direct [0] LogotypeData, indirect [1] LogotypeReference }
/// LogotypeData ::= SEQUENCE { image SEQUENCE OF LogotypeImage OPTIONAL, … }
/// LogotypeImage ::= SEQUENCE { imageDetails LogotypeDetails, imageInfo … OPTIONAL }
/// LogotypeDetails ::= SEQUENCE { mediaType IA5String,
///                                logotypeHash SEQUENCE OF HashAlgAndValue,
///                                logotypeURI SEQUENCE OF IA5String }
/// HashAlgAndValue ::= SEQUENCE { hashAlg AlgorithmIdentifier, hashValue OCTET STRING }
/// ```
///
/// The tags are implicit in RFC 3709's module, so `direct` is `[0]` constructed around
/// LogotypeData's fields.
fn subject_logo(value: &[u8]) -> Option<Logo> {
    let (tag, extn, _) = tlv(value)?;
    if tag != SEQUENCE {
        return None;
    }
    let subject = children(extn)?.into_iter().find(|(tag, _)| *tag == 0xa2)?.1;
    let (tag, data, _) = tlv(subject)?;
    if tag != 0xa0 {
        return None;
    }
    let (tag, images, _) = tlv(data)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, image, _) = tlv(images)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, details, _) = tlv(image)?;
    if tag != SEQUENCE {
        return None;
    }
    let parts = children(details)?;
    let [(IA5, media), (SEQUENCE, hashes), (SEQUENCE, uris)] = parts.as_slice() else {
        return None;
    };
    if !is_svg_media(std::str::from_utf8(media).ok()?) {
        return None;
    }
    let hashes = children(hashes)?
        .into_iter()
        .filter(|(tag, _)| *tag == SEQUENCE)
        .filter_map(|(_, pair)| {
            let fields = children(pair)?;
            let [(SEQUENCE, alg), (OCTET_STRING, value)] = fields.as_slice() else {
                return None;
            };
            let (tag, oid, _) = tlv(alg)?;
            (tag == OID).then_some(())?;
            Some((Oid::from_bytes(oid).ok()?, value.to_vec()))
        })
        .collect();
    let uri = children(uris)?
        .into_iter()
        .find(|(tag, _)| *tag == IA5)
        .and_then(|(_, uri)| std::str::from_utf8(uri).ok())?
        .to_owned();
    Some(Logo { uri, hashes })
}

const SEQUENCE: u8 = 0x30;
const IA5: u8 = 0x16;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;

/// One DER element: its tag, its contents, and what follows it. Definite lengths only (DER),
/// single-byte tags only (all RFC 3709 uses).
fn tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (digits, rest) = rest.split_at(count);
        let len = digits
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, rest)
    };
    if rest.len() < len {
        return None;
    }
    let (content, rest) = rest.split_at(len);
    Some((tag, content, rest))
}

/// The elements inside a constructed one's contents, each as its tag and contents.
fn children(bytes: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    // Each step is the element at the start of what the last left, or `None` where one does not
    // read, which ends the walk and the whole read.
    std::iter::successors((!bytes.is_empty()).then(|| tlv(bytes)), |step| match step {
        Some((_, _, rest)) if !rest.is_empty() => Some(tlv(rest)),
        _ => None,
    })
    .map(|step| step.map(|(tag, content, _)| (tag, content)))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_url_is_the_only_logo_location_read() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>";
        let b64 = base64::engine::general_purpose::STANDARD.encode(svg);
        let cases: Vec<(String, Option<Vec<u8>>)> = vec![
            (
                format!("data:image/svg+xml;base64,{b64}"),
                Some(svg.to_vec()),
            ),
            (format!("DATA:Image/SVG+XML ; BASE64,{b64}"), None),
            (
                format!("data:Image/SVG+XML;BASE64,{b64}"),
                Some(svg.to_vec()),
            ),
            (format!("data:image/png;base64,{b64}"), None),
            ("data:image/svg+xml,<svg/>".to_owned(), None),
            ("https://brand.example/logo.svg".to_owned(), None),
            // The gzipped spelling the BIMI guidelines use: the stream as carried comes back.
            (
                format!("data:image/svg+xml+gzip;base64,{b64}"),
                Some(svg.to_vec()),
            ),
            (format!("data:image/svg+gzip;base64,{b64}"), None),
        ];
        for (uri, want) in cases {
            assert_eq!(svg_data_url(&uri), want, "{uri}");
        }
    }

    #[test]
    fn a_gzipped_logo_is_read_and_a_large_one_is_not() {
        use flate2::write::GzEncoder;
        use std::io::Write as _;
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" baseProfile=\"tiny-ps\"/>".to_vec();
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&svg).unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(svg_bytes(&gz), Some(svg.clone()));
        assert!(same_logo(&gz, &svg), "the same logo, one of them gzipped");
        assert!(!same_logo(b"<svg/>", &svg));

        let bomb = vec![b' '; MAX_SVG * 4];
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&bomb).unwrap();
        let gz = gz.finish().unwrap();
        assert!(gz.len() < MAX_SVG, "small compressed");
        assert_eq!(svg_bytes(&gz), None, "large once inflated");
        assert_eq!(svg_bytes(&bomb), None, "large as it is");
    }

    #[test]
    fn truncated_der_is_refused() {
        assert_eq!(tlv(&[0x30, 0x05, 0x01]), None);
        assert_eq!(tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(tlv(&[0x1f, 0x01, 0x00]), None, "multi-byte tags");
        assert_eq!(subject_logo(&[0x30, 0x00]), None);
    }
}

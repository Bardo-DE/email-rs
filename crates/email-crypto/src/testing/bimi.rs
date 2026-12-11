//! Throwaway Verified Mark Certificates for BIMI tests: a root, an intermediate under it, and
//! mark certificates they issue, made here from seeded generators. No real certificate or key
//! is involved, and nothing is read from disk.
//!
//! The logotype extension is written by hand from RFC 3709 §4.1's module (implicit tags), the
//! shape a mark certificate carries its logo in. Behind the `testing` feature, for the tests of a
//! crate built over this one.

use crate::smime::Certificate;
use der::asn1::Ia5String;
use der::{Encode, Length, Writer};
use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::Digest;
use spki::SubjectPublicKeyInfoOwned;
use std::str::FromStr;
use std::time::{Duration, SystemTime};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::AsExtension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

pub const MARK_PURPOSE: const_oid::ObjectIdentifier =
    crate::vmc::ID_KP_BRAND_INDICATOR_FOR_MESSAGE_IDENTIFICATION;
pub const SERVER_AUTH: const_oid::ObjectIdentifier = const_oid::db::rfc5280::ID_KP_SERVER_AUTH;

/// A small SVG Tiny PS logo: a filled square and a circle, no text, nothing external.
pub const LOGO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 64 64"><title>Brand</title><rect width="64" height="64" fill="#1a73e8"/><circle cx="32" cy="32" r="16" fill="#ffffff"/></svg>"##;

/// Noon UTC on that date.
pub fn at(y: i16, m: i8, d: i8) -> SystemTime {
    crate::time::from_civil(i64::from(y), i64::from(m), i64::from(d), 12)
}

/// The instant the tests check certificates at.
pub fn now() -> SystemTime {
    at(2026, 9, 27)
}

fn time(when: SystemTime) -> Time {
    Time::UtcTime(
        der::asn1::UtcTime::from_unix_duration(Duration::from_secs(
            when.duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ))
        .unwrap(),
    )
}

fn validity(from: SystemTime, to: SystemTime) -> Validity {
    Validity {
        not_before: time(from),
        not_after: time(to),
    }
}

fn key(seed: u64) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::random(&mut StdRng::seed_from_u64(seed))
}

fn cert_of(built: &x509_cert::Certificate) -> Certificate {
    Certificate::try_from(built.to_der().unwrap().as_slice()).unwrap()
}

/// A mark verifying authority: a root, and the intermediate that issues marks.
#[derive(Debug)]
pub struct Authority {
    pub root: Certificate,
    pub intermediate: Certificate,
    intermediate_key: p256::ecdsa::SigningKey,
    intermediate_name: Name,
}

/// An authority under the label `label`, its keys from `seed`.
pub fn authority(label: &str, seed: u64) -> Authority {
    let root_key = key(seed);
    let root_name = Name::from_str(&format!("CN={label} Mark Root,O=Example")).unwrap();
    let root_spki = SubjectPublicKeyInfoOwned::from_key(*root_key.verifying_key()).unwrap();
    let root = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        validity(at(2020, 1, 1), at(2040, 1, 1)),
        root_name.clone(),
        root_spki,
        &root_key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    let inter_key = key(seed + 1);
    let inter_name = Name::from_str(&format!("CN={label} Mark CA,O=Example")).unwrap();
    let inter_spki = SubjectPublicKeyInfoOwned::from_key(*inter_key.verifying_key()).unwrap();
    let intermediate = CertificateBuilder::new(
        Profile::SubCA {
            issuer: root_name,
            path_len_constraint: Some(0),
        },
        SerialNumber::from(2u32),
        validity(at(2020, 1, 1), at(2040, 1, 1)),
        inter_name.clone(),
        inter_spki,
        &root_key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    Authority {
        root: cert_of(&root),
        intermediate: cert_of(&intermediate),
        intermediate_key: inter_key,
        intermediate_name: inter_name,
    }
}

/// What a mark certificate says.
#[derive(Debug)]
pub struct Mark<'a> {
    /// Its subject alternative names.
    pub domains: &'a [&'a str],
    /// The logo it carries, as the `data:` URL holds it (before it is gzipped, if
    /// [`gzipped`](Mark::gzipped) says so).
    pub logo: &'a [u8],
    /// Whether the certificate carries the logo gzipped, as `image/svg+xml+gzip`, the way the
    /// BIMI guidelines have it; the stated hash is then over the gzip stream.
    pub gzipped: bool,
    /// Whether the certificate carries a critical name constraints extension, which is not
    /// processed.
    pub critical_name_constraints: bool,
    /// The SHA-256 it states for the logo; `None` for the true one.
    pub stated_hash: Option<Vec<u8>>,
    pub purposes: Vec<const_oid::ObjectIdentifier>,
    pub valid: (SystemTime, SystemTime),
}

impl<'a> Mark<'a> {
    /// A mark for `domains` carrying `logo`, valid 2026–2027.
    pub fn new(domains: &'a [&'a str], logo: &'a [u8]) -> Mark<'a> {
        Mark {
            domains,
            logo,
            gzipped: false,
            critical_name_constraints: false,
            stated_hash: None,
            purposes: vec![MARK_PURPOSE],
            valid: (at(2026, 1, 1), at(2027, 6, 1)),
        }
    }
}

/// The PEM file a BIMI record's `a=` names: the mark certificate, then the intermediate.
pub fn pem(by: &Authority, mark: &Mark<'_>) -> Vec<u8> {
    let subject_key = key(900);
    let spki = SubjectPublicKeyInfoOwned::from_key(*subject_key.verifying_key()).unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: by.intermediate_name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(77u32),
        validity(mark.valid.0, mark.valid.1),
        Name::from_str("CN=Brand,O=Brand Example").unwrap(),
        spki,
        &by.intermediate_key,
    )
    .unwrap();
    let names = mark
        .domains
        .iter()
        .map(|d| GeneralName::DnsName(Ia5String::new(d).unwrap()))
        .collect();
    builder.add_extension(&SubjectAltName(names)).unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(mark.purposes.clone()))
        .unwrap();
    let carried = if mark.gzipped {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(mark.logo).unwrap();
        gz.finish().unwrap()
    } else {
        mark.logo.to_vec()
    };
    let hash = mark
        .stated_hash
        .clone()
        .unwrap_or_else(|| sha2::Sha256::digest(&carried).to_vec());
    let media = if mark.gzipped {
        "image/svg+xml+gzip"
    } else {
        "image/svg+xml"
    };
    builder
        .add_extension(&Logotype(logotype(&carried, &hash, media)))
        .unwrap();
    if mark.critical_name_constraints {
        builder
            .add_extension(&super::smime::CriticalNameConstraints)
            .unwrap();
    }
    let leaf = cert_of(&builder.build::<p256::ecdsa::DerSignature>().unwrap());
    format!(
        "{}{}",
        leaf.to_pem().unwrap(),
        by.intermediate.to_pem().unwrap()
    )
    .into_bytes()
}

/// The logotype extension's value, DER, already encoded.
struct Logotype(Vec<u8>);

impl const_oid::AssociatedOid for Logotype {
    const OID: const_oid::ObjectIdentifier = crate::vmc::ID_PE_LOGOTYPE;
}

impl Encode for Logotype {
    fn encoded_len(&self) -> der::Result<Length> {
        Length::try_from(self.0.len())
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(&self.0)
    }
}

impl AsExtension for Logotype {
    fn critical(&self, _: &Name, _: &[x509_cert::ext::Extension]) -> bool {
        false
    }
}

fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let length: Vec<u8> = if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    };
    [&[tag][..], &length[..], content].concat()
}

/// RFC 3709's LogotypeExtn with one subject logo: `logo` as a base64 `data:` URL of media type
/// `media`, stated with `sha256`.
fn logotype(logo: &[u8], sha256: &[u8], media: &str) -> Vec<u8> {
    use base64::Engine as _;
    let uri = format!(
        "data:{media};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(logo)
    );
    let sha256_oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let alg = element(
        0x30,
        &[element(0x06, &sha256_oid), vec![0x05, 0x00]].concat(),
    );
    let hash = element(0x30, &[alg, element(0x04, sha256)].concat());
    let details = element(
        0x30,
        &[
            element(0x16, media.as_bytes()),
            element(0x30, &hash),
            element(0x30, &element(0x16, uri.as_bytes())),
        ]
        .concat(),
    );
    let image = element(0x30, &details);
    let images = element(0x30, &image);
    let direct = element(0xa0, &images);
    let subject = element(0xa2, &direct);
    element(0x30, &subject)
}

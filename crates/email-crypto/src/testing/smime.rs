//! A throwaway public key infrastructure for S/MIME tests: a root, an intermediate, and people
//! with certificates issued under them, all made here from seeded generators. No real
//! certificate or key is involved, and nothing is read from disk.
//!
//! Behind the `testing` feature, so a crate built over this one can make its test fixtures the
//! same way.

use crate::smime::{Certificate, Identity, PrivateKey};
use der::asn1::{Ia5String, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use rand::SeedableRng;
use rand::rngs::StdRng;
use spki::SubjectPublicKeyInfoOwned;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

pub const EMAIL_PROTECTION: const_oid::ObjectIdentifier =
    const_oid::db::rfc5280::ID_KP_EMAIL_PROTECTION;
pub const SERVER_AUTH: const_oid::ObjectIdentifier = const_oid::db::rfc5280::ID_KP_SERVER_AUTH;

/// Noon UTC on that date.
pub fn at(y: i16, m: i8, d: i8) -> SystemTime {
    crate::time::from_civil(i64::from(y), i64::from(m), i64::from(d), 12)
}

/// The instant tests read and send mail at.
pub fn now() -> SystemTime {
    at(2026, 9, 24)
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

fn cert_of(built: &x509_cert::Certificate) -> Certificate {
    Certificate::try_from(built.to_der().unwrap().as_slice()).unwrap()
}

/// A certification authority: its certificate and its signing key.
#[derive(Debug)]
pub struct Authority {
    pub cert: Certificate,
    pub key: p256::ecdsa::SigningKey,
    pub name: Name,
}

/// The root and the intermediate under it that issues people's certificates.
#[derive(Debug)]
pub struct Pki {
    pub root: Authority,
    pub intermediate: Authority,
}

fn ec_key(seed: u64) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::random(&mut StdRng::seed_from_u64(seed))
}

/// A root and intermediate, made once per test binary.
pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| authorities("Example Test", 1))
}

/// Another root and intermediate, which nothing trusts.
pub fn stranger_pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| authorities("Unknown Test", 50))
}

fn authorities(label: &str, seed: u64) -> Pki {
    let root_key = ec_key(seed);
    let root_name = Name::from_str(&format!("CN={label} Root,O=Example")).unwrap();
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

    let inter_key = ec_key(seed + 1);
    let inter_name = Name::from_str(&format!("CN={label} Mail CA,O=Example")).unwrap();
    let inter_spki = SubjectPublicKeyInfoOwned::from_key(*inter_key.verifying_key()).unwrap();
    let intermediate = CertificateBuilder::new(
        Profile::SubCA {
            issuer: root_name.clone(),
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

    Pki {
        root: Authority {
            cert: cert_of(&root),
            key: root_key,
            name: root_name,
        },
        intermediate: Authority {
            cert: cert_of(&intermediate),
            key: inter_key,
            name: inter_name,
        },
    }
}

/// A certification authority issued by `parent`, valid 2020–2040, named `label`, with `path_len`
/// as the path length constraint of its basic constraints (`None` states none): how many
/// certification authorities may follow it below.
pub fn sub_authority(
    parent: &Authority,
    label: &str,
    serial: u32,
    seed: u64,
    path_len: Option<u8>,
) -> Authority {
    let key = ec_key(seed);
    let name = Name::from_str(&format!("CN={label},O=Example")).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
    let built = CertificateBuilder::new(
        Profile::SubCA {
            issuer: parent.name.clone(),
            path_len_constraint: path_len,
        },
        SerialNumber::from(serial),
        validity(at(2020, 1, 1), at(2040, 1, 1)),
        name.clone(),
        spki,
        &parent.key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    Authority {
        cert: cert_of(&built),
        key,
        name,
    }
}

/// A certification authority issued by `parent`, valid 2020–2040, with no path length constraint,
/// that something is wrong with: `critical_name_constraints` gives it a name constraints extension
/// marked critical (which is not processed, so nothing may be believed through it), and `purposes`
/// an extended key usage (`None` states none).
pub fn limited_authority(
    parent: &Authority,
    label: &str,
    serial: u32,
    seed: u64,
    critical_name_constraints: bool,
    purposes: Option<Vec<const_oid::ObjectIdentifier>>,
) -> Authority {
    let key = ec_key(seed);
    let name = Name::from_str(&format!("CN={label},O=Example")).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::SubCA {
            issuer: parent.name.clone(),
            path_len_constraint: None,
        },
        SerialNumber::from(serial),
        validity(at(2020, 1, 1), at(2040, 1, 1)),
        name.clone(),
        spki,
        &parent.key,
    )
    .unwrap();
    if critical_name_constraints {
        builder.add_extension(&CriticalNameConstraints).unwrap();
    }
    if let Some(purposes) = purposes {
        builder.add_extension(&ExtendedKeyUsage(purposes)).unwrap();
    }
    Authority {
        cert: cert_of(&builder.build::<p256::ecdsa::DerSignature>().unwrap()),
        key,
        name,
    }
}

/// An empty name constraints extension (2.5.29.30), marked critical: one this crate does not
/// process.
pub(crate) struct CriticalNameConstraints;

impl const_oid::AssociatedOid for CriticalNameConstraints {
    const OID: const_oid::ObjectIdentifier = const_oid::ObjectIdentifier::new_unwrap("2.5.29.30");
}

impl Encode for CriticalNameConstraints {
    fn encoded_len(&self) -> der::Result<der::Length> {
        der::Length::try_from(2usize)
    }

    fn encode(&self, writer: &mut impl der::Writer) -> der::Result<()> {
        writer.write(&[0x30, 0x00])
    }
}

impl x509_cert::ext::AsExtension for CriticalNameConstraints {
    fn critical(&self, _: &Name, _: &[x509_cert::ext::Extension]) -> bool {
        true
    }
}

/// An "authority" that is no certification authority: an end-entity certificate (basic
/// constraints `cA` false) issued by `parent`, whose key is nevertheless there to sign with.
pub fn end_entity_authority(parent: &Authority, label: &str, serial: u32, seed: u64) -> Authority {
    let key = ec_key(seed);
    let name = Name::from_str(&format!("CN={label},O=Example")).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
    let built = CertificateBuilder::new(
        Profile::Leaf {
            issuer: parent.name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(serial),
        validity(at(2020, 1, 1), at(2040, 1, 1)),
        name.clone(),
        spki,
        &parent.key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    Authority {
        cert: cert_of(&built),
        key,
        name,
    }
}

/// An RSA key, made once per `seed` per test binary.
pub fn rsa_key(seed: u64) -> rsa::RsaPrivateKey {
    static KEYS: OnceLock<std::sync::Mutex<Vec<(u64, rsa::RsaPrivateKey)>>> = OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    // A cache shared by the tests of a binary: the one place that is filled in place.
    let mut keys = keys.lock().unwrap();
    if let Some((_, key)) = keys.iter().find(|(s, _)| *s == seed) {
        return key.clone();
    }
    let key = rsa::RsaPrivateKey::new(&mut StdRng::seed_from_u64(seed), 2048).unwrap();
    keys.push((seed, key.clone()));
    key
}

/// What a person's certificate says.
#[derive(Debug)]
pub struct Person<'a> {
    pub name: &'a str,
    /// The addresses in its subject alternative name.
    pub emails: &'a [&'a str],
    pub valid: (SystemTime, SystemTime),
    /// Its extended key usage; `None` for none stated.
    pub purposes: Option<Vec<const_oid::ObjectIdentifier>>,
    pub serial: u32,
    pub key_seed: u64,
}

impl<'a> Person<'a> {
    /// A person with a certificate for `email` valid 2026–2028, for mail.
    pub fn new(name: &'a str, emails: &'a [&'a str], serial: u32, key_seed: u64) -> Person<'a> {
        Person {
            name,
            emails,
            valid: (at(2026, 1, 1), at(2028, 1, 1)),
            purposes: Some(vec![EMAIL_PROTECTION]),
            serial,
            key_seed,
        }
    }
}

/// `person`'s identity: an RSA key and a certificate issued by `pki`'s intermediate, with the
/// intermediate and root as its chain.
pub fn identity(pki: &Pki, person: &Person<'_>) -> Identity {
    identity_under(
        &pki.intermediate,
        vec![pki.intermediate.cert.clone(), pki.root.cert.clone()],
        person,
    )
}

/// `person`'s identity: an RSA key and a certificate issued by `issuer`, with `chain` as the
/// certificates that come with it, from the issuer up.
pub fn identity_under(
    issuer: &Authority,
    chain: Vec<Certificate>,
    person: &Person<'_>,
) -> Identity {
    let key = rsa_key(person.key_seed);
    let spki = SubjectPublicKeyInfoOwned::from_key(key.to_public_key()).unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: issuer.name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: true,
        },
        SerialNumber::from(person.serial),
        validity(person.valid.0, person.valid.1),
        Name::from_str(&format!("CN={}", person.name)).unwrap(),
        spki,
        &issuer.key,
    )
    .unwrap();
    let names: Vec<GeneralName> = person
        .emails
        .iter()
        .map(|e| GeneralName::Rfc822Name(Ia5String::new(e).unwrap()))
        .collect();
    if !names.is_empty() {
        builder.add_extension(&SubjectAltName(names)).unwrap();
    }
    if let Some(purposes) = &person.purposes {
        builder
            .add_extension(&ExtendedKeyUsage(purposes.clone()))
            .unwrap();
    }
    let cert = cert_of(&builder.build::<p256::ecdsa::DerSignature>().unwrap());
    Identity::new(PrivateKey::from_rsa(key).unwrap(), cert, chain).unwrap()
}

/// A plain message from `from` to `to`, dated `date`, whose body ends its lines with trailing
/// spaces — which a signature must survive unchanged.
pub fn message(from: &str, to: &str, date: &str) -> Vec<u8> {
    format!(
        "From: Sender <{from}>\r\nTo: {to}\r\nSubject: The plan\r\nDate: {date}\r\n\
         Message-ID: <plan@example.test>\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n\
         Meet at noon.  \r\nBring the map. \r\n"
    )
    .into_bytes()
}

pub const DATE: &str = "Thu, 24 Sep 2026 10:00:00 +0000";

/// A seeded generator, so a failure reproduces.
pub fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

/// `der` re-encoded the way streaming BER encoders write it: every constructed value with an
/// indefinite length, every OCTET STRING longer than 16 bytes cut into a constructed string of
/// 16-byte pieces, and `[0] IMPLICIT` encrypted content as constructed pieces too.
pub fn as_streaming_ber(der: &[u8]) -> Vec<u8> {
    walk(der).0
}

/// The element at the start of `bytes` as streaming BER, and how many bytes of `bytes` it took.
fn walk(bytes: &[u8]) -> (Vec<u8>, usize) {
    let tag = bytes[0];
    let (len, header) = if bytes[1] < 0x80 {
        (bytes[1] as usize, 2)
    } else {
        let n = (bytes[1] & 0x7F) as usize;
        let len = bytes[2..2 + n]
            .iter()
            .fold(0usize, |len, b| (len << 8) | *b as usize);
        (len, 2 + n)
    };
    let content = &bytes[header..header + len];
    let encoded = if tag == 0x04 && len > 16 {
        pieces(0x04, content)
    } else if tag == 0x80 && len > 16 {
        // [0] IMPLICIT OCTET STRING: EncryptedContentInfo's encryptedContent.
        pieces(0x80, content)
    } else if tag & 0x20 != 0 {
        [vec![tag, 0x80], walk_all(content), vec![0, 0]].concat()
    } else {
        bytes[..header + len].to_vec()
    };
    (encoded, header + len)
}

/// Every element in `content`, one after the other, as streaming BER.
fn walk_all(content: &[u8]) -> Vec<u8> {
    /// The first element of `bytes` as streaming BER, and what follows it.
    fn step(bytes: &[u8]) -> (Vec<u8>, &[u8]) {
        let (encoded, used) = walk(bytes);
        (encoded, &bytes[used..])
    }
    std::iter::successors(
        (!content.is_empty()).then(|| step(content)),
        |&(_, rest)| (!rest.is_empty()).then(|| step(rest)),
    )
    .flat_map(|(encoded, _)| encoded)
    .collect()
}

/// `content` as a constructed string of 16-byte OCTET STRING pieces, of indefinite length.
fn pieces(tag: u8, content: &[u8]) -> Vec<u8> {
    let each = content.chunks(16).flat_map(|chunk| {
        [0x04, chunk.len() as u8]
            .into_iter()
            .chain(chunk.iter().copied())
    });
    [tag | 0x20, 0x80]
        .into_iter()
        .chain(each)
        .chain([0, 0])
        .collect()
}

/// The base64 body of a message's single S/MIME part, decoded: its CMS object.
pub fn cms_of(sealed: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let text = String::from_utf8_lossy(sealed);
    let body = text.split("\r\n\r\n").nth(1).unwrap();
    let joined: String = body.split_whitespace().collect();
    base64::engine::general_purpose::STANDARD
        .decode(joined)
        .unwrap()
}

/// `head` (the outer header, ending in the blank line's first CRLF) with an
/// `application/pkcs7-mime` part holding `der`.
pub fn pkcs7_message(head: &str, smime_type: &str, der: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let opening = format!(
        "{head}MIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; \
         smime-type={smime_type}; name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    );
    std::iter::once(opening.as_bytes())
        .chain(
            encoded
                .as_bytes()
                .chunks(76)
                .flat_map(|line| [line, &b"\r\n"[..]]),
        )
        .collect::<Vec<&[u8]>>()
        .concat()
}

/// A CMS attribute with one value.
pub fn attribute(oid: &str, value: &impl Encode) -> x509_cert::attr::Attribute {
    x509_cert::attr::Attribute {
        oid: const_oid::ObjectIdentifier::new_unwrap(oid),
        values: SetOfVec::try_from([Any::from_der(&value.to_der().unwrap()).unwrap()]).unwrap(),
    }
}

/// An OCTET STRING.
pub fn octets(bytes: &[u8]) -> OctetString {
    OctetString::new(bytes.to_vec()).unwrap()
}

/// The issuer and serial number of `cert`, as CMS names a certificate.
pub fn issuer_and_serial(cert: &Certificate) -> cms::cert::IssuerAndSerialNumber {
    let parsed = x509_cert::Certificate::from_der(cert.as_der()).unwrap();
    cms::cert::IssuerAndSerialNumber {
        issuer: parsed.tbs_certificate.issuer,
        serial_number: parsed.tbs_certificate.serial_number,
    }
}

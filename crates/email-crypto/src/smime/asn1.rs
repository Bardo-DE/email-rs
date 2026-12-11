//! The object identifiers S/MIME names things by, and the few ASN.1 structures the `cms` crate
//! does not define: AuthEnvelopedData (RFC 5083), its AES-GCM parameters (RFC 5084), RSAES-OAEP
//! parameters (RFC 4055), and PKCS#12's safe bags (RFC 7292 §4.2) in a form that encodes and
//! decodes the same way.
//!
//! The identifiers come from `const_oid`'s database, under the short names this crate reads
//! them by; the few the database lacks are spelled out at the end, with where they are defined.

use cms::content_info::CmsVersion;
use cms::enveloped_data::{EncryptedContentInfo, OriginatorInfo, RecipientInfos};
use const_oid::ObjectIdentifier as Oid;
use der::asn1::OctetString;
use der::{Any, Sequence};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::Attributes;

// CMS content types (RFC 5652 §4, §5.1, §6.1; RFC 5083 §1).
pub(crate) use const_oid::db::rfc5911::{
    ID_CT_AUTH_ENVELOPED_DATA as AUTH_ENVELOPED_DATA, ID_DATA as DATA,
    ID_ENCRYPTED_DATA as ENCRYPTED_DATA, ID_ENVELOPED_DATA as ENVELOPED_DATA,
    ID_SIGNED_DATA as SIGNED_DATA,
};

// Signed attributes (RFC 5652 §11; RFC 8551 §2.5.2).
pub(crate) use const_oid::db::rfc5911::{
    ID_CONTENT_TYPE as CONTENT_TYPE, ID_MESSAGE_DIGEST as MESSAGE_DIGEST,
    ID_SIGNING_TIME as SIGNING_TIME, SMIME_CAPABILITIES,
};

// Digests (RFC 5912 §2).
pub(crate) use const_oid::db::rfc5912::{
    ID_MD_5 as MD5, ID_SHA_1 as SHA1, ID_SHA_256 as SHA256, ID_SHA_384 as SHA384,
    ID_SHA_512 as SHA512,
};

// Public keys and signatures (RFC 5912 §3, RFC 4055, RFC 5480, RFC 5758).
pub(crate) use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256 as ECDSA_WITH_SHA256, ECDSA_WITH_SHA_384 as ECDSA_WITH_SHA384,
    ECDSA_WITH_SHA_512 as ECDSA_WITH_SHA512, ID_EC_PUBLIC_KEY as EC_PUBLIC_KEY, ID_MGF_1 as MGF1,
    ID_RSAES_OAEP as RSAES_OAEP, MD_5_WITH_RSA_ENCRYPTION as MD5_WITH_RSA, RSA_ENCRYPTION,
    SECP_256_R_1 as SECP256R1, SECP_384_R_1 as SECP384R1,
    SHA_1_WITH_RSA_ENCRYPTION as SHA1_WITH_RSA, SHA_256_WITH_RSA_ENCRYPTION as SHA256_WITH_RSA,
    SHA_384_WITH_RSA_ENCRYPTION as SHA384_WITH_RSA, SHA_512_WITH_RSA_ENCRYPTION as SHA512_WITH_RSA,
};

// Content encryption (RFC 3565, RFC 5084; RFC 8551 §2.7).
pub(crate) use const_oid::db::rfc5911::{
    DES_EDE_3_CBC as DES_EDE3_CBC, ID_AES_128_CBC as AES128_CBC, ID_AES_128_GCM as AES128_GCM,
    ID_AES_192_CBC as AES192_CBC, ID_AES_192_GCM as AES192_GCM, ID_AES_256_CBC as AES256_CBC,
    ID_AES_256_GCM as AES256_GCM, RC_2_CBC as RC2_CBC,
};

// Certificates (RFC 5280 §4.2.1; RFC 8550 §4.4).
pub(crate) use const_oid::db::rfc3280::EMAIL_ADDRESS;
pub(crate) use const_oid::db::rfc5280::{
    ANY_EXTENDED_KEY_USAGE, ID_KP_EMAIL_PROTECTION as EMAIL_PROTECTION,
};

// PKCS#5 (RFC 8018) and PKCS#12 (RFC 7292).
pub(crate) use const_oid::db::rfc5911::ID_PBKDF_2 as PBKDF2;
pub(crate) use pkcs5::pbes2::PBES2_OID as PBES2;

// What the database lacks, from the standards that define them.
/// `ecdsa-with-SHA1` (RFC 3279 §2.2.3).
pub(crate) const ECDSA_WITH_SHA1: Oid = Oid::new_unwrap("1.2.840.10045.4.1");
/// `desCBC` (OIW, RFC 8018 appendix B.2.1).
pub(crate) const DES_CBC: Oid = Oid::new_unwrap("1.3.14.3.2.7");
/// `id-PBMAC1` (RFC 8018 appendix A.5).
pub(crate) const PBMAC1: Oid = Oid::new_unwrap("1.2.840.113549.1.5.14");
/// `pbeWithSHAAnd3-KeyTripleDES-CBC` (RFC 7292 appendix C).
pub(crate) const PBE_SHA1_3DES: Oid = Oid::new_unwrap("1.2.840.113549.1.12.1.3");
/// `pbeWithSHAAnd128BitRC2-CBC` (RFC 7292 appendix C).
pub(crate) const PBE_SHA1_RC2_128: Oid = Oid::new_unwrap("1.2.840.113549.1.12.1.5");
/// `pbeWithSHAAnd40BitRC2-CBC` (RFC 7292 appendix C).
pub(crate) const PBE_SHA1_RC2_40: Oid = Oid::new_unwrap("1.2.840.113549.1.12.1.6");
/// `keyBag` (RFC 7292 §4.2.1).
pub(crate) const KEY_BAG: Oid = Oid::new_unwrap("1.2.840.113549.1.12.10.1.1");
/// `pkcs8ShroudedKeyBag` (RFC 7292 §4.2.2).
pub(crate) const SHROUDED_KEY_BAG: Oid = Oid::new_unwrap("1.2.840.113549.1.12.10.1.2");
/// `certBag` (RFC 7292 §4.2.3).
pub(crate) const CERT_BAG: Oid = Oid::new_unwrap("1.2.840.113549.1.12.10.1.3");
/// `x509Certificate`, the certBag's type (RFC 7292 §4.2.3).
pub(crate) const X509_CERTIFICATE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.22.1");
/// `localKeyId` (RFC 7292 appendix B.1; PKCS#9).
pub(crate) const LOCAL_KEY_ID: Oid = Oid::new_unwrap("1.2.840.113549.1.9.21");

/// The name this module knows an object identifier by, for messages.
pub(crate) fn known_name(id: &Oid) -> Option<&'static str> {
    const NAMES: &[(Oid, &str)] = &[
        (MD5, "MD5"),
        (SHA1, "SHA-1"),
        (SHA256, "SHA-256"),
        (SHA384, "SHA-384"),
        (SHA512, "SHA-512"),
        (MD5_WITH_RSA, "MD5 with RSA"),
        (SHA1_WITH_RSA, "SHA-1 with RSA"),
        (ECDSA_WITH_SHA1, "ECDSA with SHA-1"),
        (DES_EDE3_CBC, "triple DES"),
        (RC2_CBC, "RC2"),
        (DES_CBC, "DES"),
        (PBE_SHA1_RC2_40, "40-bit RC2"),
        (PBE_SHA1_RC2_128, "128-bit RC2"),
        (PBMAC1, "PBMAC1"),
    ];
    NAMES
        .iter()
        .find(|(known, _)| known == id)
        .map(|(_, name)| *name)
}

/// The extensions this crate processes, or only reads and never enforces, so that a certificate
/// marking one critical is not refused for it (RFC 5280 section 4.2): subject key identifier,
/// key usage, subject and issuer alternative name, basic constraints, certificate policies,
/// authority key identifier, extended key usage. Name constraints, policy constraints, policy
/// mappings and inhibit-any-policy are not here: they are not enforced, so a certificate that
/// makes one critical is refused.
pub(crate) const PROCESSED_EXTENSIONS: [Oid; 8] = [
    Oid::new_unwrap("2.5.29.14"),
    Oid::new_unwrap("2.5.29.15"),
    Oid::new_unwrap("2.5.29.17"),
    Oid::new_unwrap("2.5.29.18"),
    Oid::new_unwrap("2.5.29.19"),
    Oid::new_unwrap("2.5.29.32"),
    Oid::new_unwrap("2.5.29.35"),
    Oid::new_unwrap("2.5.29.37"),
];

/// The length of a big-endian unsigned integer in bits, leading zero bytes not counted.
pub(crate) fn bit_length(bytes: &[u8]) -> usize {
    let skipped = bytes.iter().take_while(|&&b| b == 0).count();
    let rest = bytes.get(skipped..).unwrap_or_default();
    rest.first().map_or(0, |&first| {
        (rest.len() * 8).saturating_sub(usize::try_from(first.leading_zeros()).unwrap_or(0))
    })
}

/// A human name for an object identifier, for messages: its name when this module knows it,
/// its dotted form otherwise.
pub(crate) fn name(id: &Oid) -> String {
    known_name(id).map_or_else(|| id.to_string(), str::to_owned)
}

/// `AuthEnvelopedData` (RFC 5083 §2.1): content encrypted and authenticated in one step.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct AuthEnvelopedData {
    pub version: CmsVersion,
    #[asn1(
        context_specific = "0",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub originator_info: Option<OriginatorInfo>,
    pub recip_infos: RecipientInfos,
    pub auth_encrypted_content_info: EncryptedContentInfo,
    #[asn1(
        context_specific = "1",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub auth_attrs: Option<Attributes>,
    pub mac: OctetString,
    #[asn1(
        context_specific = "2",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub unauth_attrs: Option<Attributes>,
}

/// `GCMParameters` (RFC 5084 §3.2).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct GcmParameters {
    pub nonce: OctetString,
    #[asn1(default = "default_icv_len")]
    pub icv_len: u8,
}

fn default_icv_len() -> u8 {
    12
}

/// `RSAES-OAEP-params` (RFC 4055 §4.1). Every field has a default: SHA-1, MGF1 with SHA-1, and
/// an empty label.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct OaepParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    pub mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    pub label: Option<AlgorithmIdentifierOwned>,
}

/// `PBES2-params` (RFC 8018 appendix A.4): the key derivation function and the cipher, as
/// algorithm identifiers.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct Pbes2Params {
    pub key_derivation: AlgorithmIdentifierOwned,
    pub encryption: AlgorithmIdentifierOwned,
}

/// `PBKDF2-params` (RFC 8018 appendix A.2), as far as the work it asks for: the salt is kept as
/// the ANY it is, and the iteration count is read.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct Pbkdf2Params {
    pub salt: der::Any,
    pub iterations: u32,
    #[asn1(optional = "true")]
    pub key_length: Option<u32>,
    #[asn1(optional = "true")]
    pub prf: Option<AlgorithmIdentifierOwned>,
}

/// `SafeBag` (RFC 7292 §4.2), with the value kept as the ANY it is. The `pkcs12` crate's own
/// `SafeBag` decodes its value with the `[0]` tag and encodes it without, so a bag it read cannot
/// be written back; this one round-trips.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct SafeBag {
    pub bag_id: Oid,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub bag_value: Any,
    pub bag_attributes: Option<Attributes>,
}

/// `CertBag` (RFC 7292 §4.2.3), likewise with an ANY so it round-trips.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct CertBag {
    pub cert_id: Oid,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub cert_value: OctetString,
}

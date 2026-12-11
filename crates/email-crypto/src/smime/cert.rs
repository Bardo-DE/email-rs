//! X.509 certificates as S/MIME uses them: whose they are, when, and for what.

use super::Fingerprint;
use super::asn1;
use super::smime_error;
use crate::common::distinct;
use crate::{Error, Limits, Result};
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use x509_cert::Certificate as X509;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};

/// One X.509 certificate (RFC 5280), parsed, with the exact bytes it was read from — which is
/// what its fingerprint and every signature over it are computed on.
///
/// Equal when the same bytes; hashed by them.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    pub(crate) inner: X509,
    der: Vec<u8>,
    /// The subject public key info, DER, encoded once when the certificate was read: what a
    /// private key is matched to it by.
    spki: Vec<u8>,
    /// The SHA-256 of `der`, taken once: chain building compares and remembers certificates by it.
    fingerprint: Fingerprint,
}

impl std::hash::Hash for Certificate {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.der.hash(state);
    }
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("subject", &self.subject())
            .field("fingerprint", &self.fingerprint().to_string())
            .finish()
    }
}

/// Every certificate in `bytes`: one DER certificate, or any number of PEM blocks.
///
/// Within `limits`: [`Limits::max_input`] bytes, [`Limits::max_items`] certificates,
/// [`Limits::rsa_bits`] for an RSA key (also one the RSA implementation could not read, which is
/// then too large rather than malformed). A PEM block that is cut short is an error, and so is any
/// one that is not a certificate.
///
/// # Errors
///
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind) with [`Limit::Input`](crate::Limit),
/// [`Limit::Items`](crate::Limit) or [`Limit::RsaBits`](crate::Limit);
/// [`ErrorKind::Malformed`](crate::ErrorKind) with [`Format::Smime`](crate::Format) for a
/// certificate that does not parse or a PEM block cut short.
///
/// # Examples
///
/// ```
/// # #[cfg(all(feature = "smime", feature = "testing"))]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::smime::read_certs;
/// use email_crypto::testing::smime::pki;
/// use email_crypto::Limits;
///
/// let root = pki().root.cert.clone();
/// let read = read_certs(root.to_pem()?.as_bytes(), &Limits::default())?;
/// assert_eq!(read, [root]);
/// # Ok(())
/// # }
/// # #[cfg(not(all(feature = "smime", feature = "testing")))]
/// # fn main() {}
/// ```
pub fn read_certs(bytes: &[u8], limits: &Limits) -> Result<Vec<Certificate>> {
    limits.check_input(bytes.len())?;
    let text = String::from_utf8_lossy(bytes);
    if text.contains(PEM_BEGIN) {
        // Each block in turn, until the text holds no more or one is cut short.
        std::iter::successors(next_block(&text), |step| {
            step.as_ref().ok().and_then(|&(_, tail)| next_block(tail))
        })
        .enumerate()
        .map(|(count, step)| {
            limits.check_items(count + 1)?;
            let (block, _) = step?;
            let (_, der) = der::pem::decode_vec(block.as_bytes())
                .map_err(|e| smime_error("a PEM certificate", e))?;
            Certificate::from_der(&der, limits)
        })
        .collect()
    } else {
        Ok(vec![Certificate::from_der(bytes, limits)?])
    }
}

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// The first PEM certificate block in `text`, and the text after it. `None` when there is no
/// block, an error when one is cut short.
fn next_block(text: &str) -> Option<Result<(&str, &str)>> {
    let from_start = text.get(text.find(PEM_BEGIN)?..).unwrap_or_default();
    Some(match from_start.find(PEM_END) {
        None => Err(Error::smime("a PEM certificate is cut short")),
        Some(end) => {
            let block_end = end + PEM_END.len();
            Ok((
                from_start.get(..block_end).unwrap_or_default(),
                from_start.get(block_end..).unwrap_or_default(),
            ))
        }
    })
}

impl TryFrom<&[u8]> for Certificate {
    type Error = Error;

    /// A certificate from its DER encoding, within [`Limits::default`]; see
    /// [`Certificate::from_der`].
    fn try_from(der: &[u8]) -> Result<Certificate> {
        Certificate::from_der(der, &Limits::default())
    }
}

impl Certificate {
    /// A certificate from its DER encoding, within `limits`: [`Limits::max_input`] bytes, and
    /// [`Limits::rsa_bits`] for an RSA key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`](crate::ErrorKind) past a limit;
    /// [`ErrorKind::Malformed`](crate::ErrorKind) with [`Format::Smime`](crate::Format) for bytes
    /// that are not a certificate.
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Certificate> {
        limits.check_input(der.len())?;
        let inner = X509::from_der(der).map_err(|e| smime_error("a certificate", e))?;
        let certificate = Certificate::from_parsed(inner)
            .ok_or_else(|| Error::smime("a certificate that cannot be encoded again"))?;
        if let Some(bits) = certificate.rsa_modulus_bits() {
            limits.check_rsa_bits(bits)?;
        }
        Ok(certificate)
    }

    /// `inner` with the bytes it encodes to, which for a DER certificate are the bytes it was
    /// read from. `None` when it does not encode.
    pub(crate) fn from_parsed(inner: X509) -> Option<Certificate> {
        let der = inner.to_der().ok()?;
        let spki = inner
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .ok()?;
        let digest: [u8; 32] = Sha256::digest(&der).into();
        Some(Certificate {
            inner,
            der,
            spki,
            fingerprint: Fingerprint::from(digest),
        })
    }

    /// The certificate, DER.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The certificate as a PEM block.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`](crate::ErrorKind) if it cannot be encoded.
    pub fn to_pem(&self) -> Result<String> {
        der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &self.der)
            .map_err(|e| smime_error("a certificate", e))
    }

    /// SHA-256 over the DER encoding.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The subject's distinguished name, RFC 4514.
    #[must_use]
    pub fn subject(&self) -> String {
        self.inner.tbs_certificate.subject.to_string()
    }

    /// The issuer's distinguished name, RFC 4514.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.inner.tbs_certificate.issuer.to_string()
    }

    /// The serial number, upper-case hex.
    #[must_use]
    pub fn serial(&self) -> String {
        hex::encode_upper(self.inner.tbs_certificate.serial_number.as_bytes())
    }

    /// The start of its validity.
    #[must_use]
    pub fn not_before(&self) -> SystemTime {
        self.inner
            .tbs_certificate
            .validity
            .not_before
            .to_system_time()
    }

    /// The end of its validity.
    #[must_use]
    pub fn not_after(&self) -> SystemTime {
        self.inner
            .tbs_certificate
            .validity
            .not_after
            .to_system_time()
    }

    /// The addresses it is for, lower-cased: the subject alternative name's `rfc822Name`s, and
    /// only when there are none, the subject's `emailAddress` attributes (RFC 8550 §3).
    #[must_use]
    pub fn emails(&self) -> Vec<String> {
        let tbs = &self.inner.tbs_certificate;
        let named: Vec<String> = tbs
            .get::<SubjectAltName>()
            .ok()
            .flatten()
            .into_iter()
            .flat_map(|(_, san)| san.0)
            .filter_map(|name| match name {
                GeneralName::Rfc822Name(email) => Some(email.as_str().to_owned()),
                _ => None,
            })
            .collect();
        let found: Vec<String> = if named.is_empty() {
            tbs.subject
                .0
                .iter()
                .flat_map(|rdn| rdn.0.iter())
                .filter(|attribute| attribute.oid == asn1::EMAIL_ADDRESS)
                .filter_map(|attribute| attribute.value.decode_as::<der::asn1::Ia5String>().ok())
                .map(|text| text.as_str().to_owned())
                .collect()
        } else {
            named
        };
        distinct(
            found
                .iter()
                .map(|email| email.trim().to_ascii_lowercase())
                .filter(|email| !email.is_empty()),
        )
    }

    /// Whether it names `address`, compared whole and without regard to case.
    #[must_use]
    pub fn is_for(&self, address: &str) -> bool {
        let address = address.trim();
        self.emails()
            .iter()
            .any(|e| e.eq_ignore_ascii_case(address))
    }

    /// Whether it is a certification authority's: basic constraints say so.
    pub(crate) fn is_ca(&self) -> bool {
        matches!(
            self.inner.tbs_certificate.get::<BasicConstraints>(),
            Ok(Some((_, BasicConstraints { ca: true, .. })))
        )
    }

    /// Whether its key may sign certificates: a CA whose key usage, if it states one, includes
    /// `keyCertSign`.
    pub(crate) fn may_issue(&self) -> bool {
        self.is_ca()
            && match self.inner.tbs_certificate.get::<KeyUsage>() {
                Ok(Some((_, usage))) => usage.key_cert_sign(),
                Ok(None) => true,
                Err(_) => false,
            }
    }

    /// Whether, trusted as an anchor, it may vouch for others: unless it says it is not a CA, or
    /// states a key usage without `keyCertSign`. Old root certificates carry no extensions at
    /// all, and the system trusts them to issue; a correspondent's own certificate that the user
    /// trusts says `ca: false`, and vouches only for itself.
    pub(crate) fn may_issue_as_anchor(&self) -> bool {
        let ca = match self.inner.tbs_certificate.get::<BasicConstraints>() {
            Ok(None) => true,
            Ok(Some((_, constraints))) => constraints.ca,
            Err(_) => false,
        };
        ca && match self.inner.tbs_certificate.get::<KeyUsage>() {
            Ok(Some((_, usage))) => usage.key_cert_sign(),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Whether its issuer and subject are the same name (RFC 5280 section 3.3): a certificate
    /// that re-issues a key, which does not count toward a path length.
    pub(crate) fn is_self_issued(&self) -> bool {
        self.inner.tbs_certificate.issuer == self.inner.tbs_certificate.subject
    }

    /// Whether, as a CA with `below` certificates under it in a chain that do not count as
    /// self-issued, its path length constraint (RFC 5280 section 4.2.1.9) allows them: it states
    /// none, or at least `below`. `below` counts the CA certificates between it and the end
    /// certificate, not the end certificate.
    pub(crate) fn allows_path_below(&self, below: usize) -> bool {
        match self.inner.tbs_certificate.get::<BasicConstraints>() {
            Ok(Some((
                _,
                BasicConstraints {
                    path_len_constraint: Some(limit),
                    ..
                },
            ))) => below <= usize::from(limit),
            Ok(_) => true,
            Err(_) => false,
        }
    }

    /// Whether it may sign mail (RFC 8550 §4.4.2, §4.4.4): a key usage, if stated, with
    /// `digitalSignature` or `nonRepudiation`, and an extended key usage, if stated, with
    /// `emailProtection` or `anyExtendedKeyUsage`.
    pub(crate) fn may_sign_mail(&self) -> bool {
        let usage = match self.inner.tbs_certificate.get::<KeyUsage>() {
            Ok(Some((_, usage))) => usage.digital_signature() || usage.non_repudiation(),
            Ok(None) => true,
            Err(_) => false,
        };
        usage && self.email_purpose()
    }

    /// Whether mail may be encrypted to it: an RSA key (the only kind this crate encrypts to),
    /// a key usage, if stated, with `keyEncipherment`, and the mail purpose.
    #[must_use]
    pub fn can_encrypt(&self) -> bool {
        let usage = match self.inner.tbs_certificate.get::<KeyUsage>() {
            Ok(Some((_, usage))) => usage.key_encipherment(),
            Ok(None) => true,
            Err(_) => false,
        };
        usage && self.email_purpose() && self.rsa_public().is_some()
    }

    fn email_purpose(&self) -> bool {
        match self.inner.tbs_certificate.get::<ExtendedKeyUsage>() {
            Ok(Some((_, eku))) => eku
                .0
                .iter()
                .any(|p| *p == asn1::EMAIL_PROTECTION || *p == asn1::ANY_EXTENDED_KEY_USAGE),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// The size in bits of its RSA modulus, when it has an RSA key: read from the key's own
    /// encoding, so it is known for a key the RSA implementation refuses as too large.
    pub(crate) fn rsa_modulus_bits(&self) -> Option<usize> {
        use rsa::pkcs1::RsaPublicKey as Pkcs1;
        let spki = &self.inner.tbs_certificate.subject_public_key_info;
        if spki.algorithm.oid != asn1::RSA_ENCRYPTION {
            return None;
        }
        let key = Pkcs1::from_der(spki.subject_public_key.as_bytes()?).ok()?;
        Some(asn1::bit_length(key.modulus.as_bytes()))
    }

    /// The first extension marked critical that is neither processed by this crate nor in
    /// `allowed`, if there is one (RFC 5280 section 4.2: such a certificate is rejected).
    ///
    /// Processed: basic constraints, key usage, extended key usage, subject alternative name and
    /// the identifiers and policies that are only read, never enforced (subject and authority key
    /// identifier, certificate policies, issuer alternative name). Name constraints and policy
    /// constraints are not processed, so a certificate that makes them critical is not believed.
    pub(crate) fn unknown_critical_extension(
        &self,
        allowed: &[const_oid::ObjectIdentifier],
    ) -> Option<const_oid::ObjectIdentifier> {
        self.inner
            .tbs_certificate
            .extensions
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|ext| ext.critical)
            .map(|ext| ext.extn_id)
            .find(|id| !asn1::PROCESSED_EXTENSIONS.contains(id) && !allowed.contains(id))
    }

    /// Whether the extended key usage, if the certificate states one, allows one of `purposes`
    /// (or `anyExtendedKeyUsage`): on a CA certificate it limits what its certificates may be
    /// for (RFC 5280 section 4.2.1.12). With none stated, anything.
    pub(crate) fn allows_purpose(&self, purposes: &[const_oid::ObjectIdentifier]) -> bool {
        match self.inner.tbs_certificate.get::<ExtendedKeyUsage>() {
            Ok(Some((_, eku))) => eku
                .0
                .iter()
                .any(|p| *p == asn1::ANY_EXTENDED_KEY_USAGE || purposes.contains(p)),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Its RSA public key, when it has one.
    pub(crate) fn rsa_public(&self) -> Option<rsa::RsaPublicKey> {
        use rsa::pkcs8::DecodePublicKey;
        let spki = &self.inner.tbs_certificate.subject_public_key_info;
        if spki.algorithm.oid != asn1::RSA_ENCRYPTION {
            return None;
        }
        rsa::RsaPublicKey::from_public_key_der(&spki.to_der().ok()?).ok()
    }

    /// Its subject public key info, DER: what a private key is matched to it by.
    pub(crate) fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    /// Its subject key identifier, when it states one.
    pub(crate) fn subject_key_id(&self) -> Option<Vec<u8>> {
        self.inner
            .tbs_certificate
            .get::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_, id)| id.0.as_bytes().to_vec())
    }
}

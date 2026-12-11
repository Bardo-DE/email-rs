//! PKCS#12 (RFC 7292) identity files: a private key and its certificate chain under a password,
//! as certificate authorities and other programs export them.
//!
//! Reading takes what current exporters write — PBES2 with PBKDF2 and AES (RFC 8018), an
//! HMAC-SHA-256 or HMAC-SHA-1 integrity check — and the triple-DES key encryption older ones
//! still use. RC2, which some exporters still use for the certificates, is refused with a word on
//! how to export again; so is PBMAC1 (RFC 9579), not yet read here, PBES2 with a key derivation
//! other than PBKDF2 (scrypt costs memory, which the iteration limit does not meter), and a file
//! with no integrity check at all, which nothing vouches for. Writing produces PBES2 with
//! PBKDF2-HMAC-SHA-256 and AES-256-CBC, and an HMAC-SHA-256 check: what OpenSSL 3 writes and
//! every current reader opens.

use super::asn1::{self, CertBag, SafeBag};
use super::ber::{self, Implicit};
use super::cert::Certificate;
use super::keys::{Identity, PrivateKey};
use crate::common::random_bytes;
use crate::{Error, ErrorKind, Format, Limit, Limits, Passphrase, Result, Rng};
use cms::content_info::ContentInfo;
use cms::encrypted_data::EncryptedData;
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use hmac::{Hmac, Mac};
use pkcs12::kdf::{Pkcs12KeyType, derive_key_utf8};
use pkcs12::mac_data::MacData;
use pkcs12::pfx::{Pfx, Version};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::Attribute;
use zeroize::Zeroizing;

/// A failure in a PKCS#12 file, with what it was.
fn pkcs12_error(what: &str, e: impl std::fmt::Display) -> Error {
    Error::malformed(Format::Pkcs12, format!("{what}: {e}"))
}

/// The key-derivation work a file may ask for, all of it together: each derivation takes its
/// iterations out of what [`Limits::max_kdf_iterations`] allows, so a file of many small
/// requests is held to the same total as one large one.
///
/// A meter, drawn on in the order the file asks: the one `&mut` of the read, shared by every
/// derivation it makes.
struct Work {
    remaining: u32,
}

impl Work {
    fn new(limits: &Limits) -> Work {
        Work {
            remaining: limits.max_kdf_iterations(),
        }
    }

    /// Take `derivations` runs of `iterations` iterations out of what is left, or refuse.
    fn spend(&mut self, iterations: u32, derivations: u32) -> Result<()> {
        self.remaining = iterations
            .checked_mul(derivations)
            .and_then(|cost| self.remaining.checked_sub(cost))
            .ok_or_else(|| Error::limit(Limit::KdfIterations))?;
        Ok(())
    }
}

/// The iteration count written: the key derivation's work factor. Well above what exporters
/// use by default, and still a fraction of a second.
const ITERATIONS: u32 = 100_000;

impl Identity {
    /// The identity in a PKCS#12 file (RFC 7292): its private key, the certificate that key
    /// belongs to, and every other certificate in the file as the chain.
    ///
    /// [`ErrorKind::WrongPassword`] when the password does not open it;
    /// [`ErrorKind::Unsupported`] naming the algorithm when it is one this crate does not read, or
    /// when the file has no integrity check (MAC), which is refused whatever its password;
    /// [`ErrorKind::LimitExceeded`] when the file asks for more key-derivation work, all of it
    /// together, than `limits` allows ([`Limits::max_kdf_iterations`]); the file may hold at most
    /// [`Limits::max_input`] bytes and [`Limits::max_items`] bags and certificates.
    ///
    /// # Errors
    ///
    /// Those named above, and [`ErrorKind::Malformed`] with [`Format::Pkcs12`] for a file that is
    /// not PKCS#12 or has no key or certificate, and [`ErrorKind::KeyCertMismatch`] when the key
    /// is not the certificate's. The password is checked through the file's integrity code before
    /// anything is decrypted. A structure of more than [`Limits::max_nodes`] elements is
    /// [`ErrorKind::LimitExceeded`] with [`Limit::Nodes`].
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(all(feature = "smime", feature = "testing"))]
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use email_crypto::smime::Identity;
    /// use email_crypto::testing::smime::{Person, identity, pki, rng};
    /// use email_crypto::{ErrorKind, Limits};
    ///
    /// let alice = identity(pki(), &Person::new("Alice", &["alice@example.test"], 10, 1001));
    /// let file = alice.to_pkcs12("correct horse", &mut rng(4))?;
    ///
    /// let read = Identity::from_pkcs12(&file, "correct horse", &Limits::default())?;
    /// assert_eq!(read.cert(), alice.cert());
    /// let wrong = Identity::from_pkcs12(&file, "wrong", &Limits::default());
    /// assert!(matches!(wrong.map_err(|e| e.kind()), Err(ErrorKind::WrongPassword)));
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "smime", feature = "testing")))]
    /// # fn main() {}
    /// ```
    pub fn from_pkcs12(
        bytes: &[u8],
        password: impl Into<Passphrase>,
        limits: &Limits,
    ) -> Result<Identity> {
        let password = password.into();
        read(bytes, password.expose(), limits)
    }

    /// This identity as a PKCS#12 file under `password`: the key encrypted (PBES2 with
    /// PBKDF2-HMAC-SHA-256 and AES-256-CBC), the certificates in the clear beside it (they are
    /// public), and an integrity check over both.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`] with [`Format::Pkcs12`] if a structure cannot be encoded.
    pub fn to_pkcs12(
        &self,
        password: impl Into<Passphrase>,
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>> {
        let password = password.into();
        write(self, password.expose(), rng)
    }
}

fn read(bytes: &[u8], password: &str, limits: &Limits) -> Result<Identity> {
    limits.check_input(bytes.len())?;
    let mut work = Work::new(limits);
    let pfx = ber::decode::<Pfx>(bytes, Implicit::Keep, limits)?
        .ok_or_else(|| Error::malformed(Format::Pkcs12, "that is not a PKCS#12 file"))?;
    if pfx.auth_safe.content_type != asn1::DATA {
        return Err(Error::unsupported(
            Format::Pkcs12,
            "a PKCS#12 file protected by a public key is not read here",
        ));
    }
    let safe = octets(&pfx.auth_safe.content, limits)?;
    // A file with no integrity check is one nothing vouches for, from its password to its
    // contents, and a password-based file without a MAC is not something to guess about.
    let mac = pfx.mac_data.as_ref().ok_or_else(|| {
        Error::unsupported(
            Format::Pkcs12,
            "the PKCS#12 file has no integrity check (MAC); export it again with one",
        )
    })?;
    check_mac(mac, &safe, password, &mut work)?;
    let contents =
        ber::decode::<Vec<ContentInfo>>(&safe, Implicit::Keep, limits)?.ok_or_else(|| {
            Error::malformed(Format::Pkcs12, "the PKCS#12 contents could not be read")
        })?;
    let kept = contents.iter().try_fold(Vec::new(), |kept, info| {
        read_contents(kept, info, password, limits, &mut work)
    })?;
    identity(kept)
}

/// What a bag of a file holds that an identity is made of.
enum Kept {
    Key(PrivateKey),
    Cert(Box<Certificate>),
}

impl Kept {
    fn key(self) -> Option<PrivateKey> {
        match self {
            Kept::Key(key) => Some(key),
            Kept::Cert(_) => None,
        }
    }

    fn cert(self) -> Option<Certificate> {
        match self {
            Kept::Cert(cert) => Some(*cert),
            Kept::Key(_) => None,
        }
    }
}

/// `kept`, and the keys and certificates in the bags of one of the file's contents.
fn read_contents(
    kept: Vec<Kept>,
    info: &ContentInfo,
    password: &str,
    limits: &Limits,
    work: &mut Work,
) -> Result<Vec<Kept>> {
    // The bags may hold a private key in the clear, or decrypted: wiped when done with.
    let bags = match info.content_type {
        asn1::DATA => octets(&info.content, limits)?,
        asn1::ENCRYPTED_DATA => {
            let der = info
                .content
                .to_der()
                .map_err(|e| pkcs12_error("PKCS#12", e))?;
            let data = ber::decode::<EncryptedData>(&der, Implicit::Keep, limits)?
                .map_or_else(
                    || ber::decode::<EncryptedData>(&der, Implicit::Join, limits),
                    |data| Ok(Some(data)),
                )?
                .ok_or_else(|| Error::malformed(Format::Pkcs12, "unreadable PKCS#12 contents"))?;
            let content = &data.enc_content_info;
            let ciphertext = content
                .encrypted_content
                .as_ref()
                .ok_or_else(|| Error::malformed(Format::Pkcs12, "empty PKCS#12 contents"))?;
            decrypt(
                &content.content_enc_alg,
                ciphertext.as_bytes(),
                password,
                work,
            )?
        }
        other => {
            return Err(Error::unsupported(
                Format::Pkcs12,
                format!("PKCS#12 contents of type {other} are not read here"),
            ));
        }
    };
    ber::decode::<Vec<SafeBag>>(&bags, Implicit::Keep, limits)?
        .ok_or_else(|| Error::malformed(Format::Pkcs12, "unreadable PKCS#12 bags"))?
        .iter()
        .try_fold(kept, |mut kept, bag| {
            limits.check_items(kept.len() + 1)?;
            kept.extend(read_bag(bag, password, limits, work)?);
            Ok(kept)
        })
}

/// An OCTET STRING's contents, from the ANY it is carried as.
fn octets(any: &Any, limits: &Limits) -> Result<Zeroizing<Vec<u8>>> {
    let der = any.to_der().map_err(|e| pkcs12_error("PKCS#12", e))?;
    ber::decode::<OctetString>(&der, Implicit::Keep, limits)?
        .map(|o| Zeroizing::new(o.as_bytes().to_vec()))
        .ok_or_else(|| Error::malformed(Format::Pkcs12, "unreadable PKCS#12 contents"))
}

/// What one bag holds that an identity is made of, if anything.
fn read_bag(
    bag: &SafeBag,
    password: &str,
    limits: &Limits,
    work: &mut Work,
) -> Result<Option<Kept>> {
    // A key bag holds the key in the clear.
    let value = Zeroizing::new(
        bag.bag_value
            .to_der()
            .map_err(|e| pkcs12_error("PKCS#12", e))?,
    );
    match bag.bag_id {
        asn1::SHROUDED_KEY_BAG => {
            let shrouded = pkcs12::pbe_params::EncryptedPrivateKeyInfo::from_der(&value)
                .map_err(|e| pkcs12_error("a PKCS#12 key", e))?;
            let clear = decrypt(
                &shrouded.encryption_algorithm,
                shrouded.encrypted_data.as_bytes(),
                password,
                work,
            )?;
            Ok(Some(Kept::Key(PrivateKey::from_pkcs8_der(&clear, limits)?)))
        }
        asn1::KEY_BAG => Ok(Some(Kept::Key(PrivateKey::from_pkcs8_der(&value, limits)?))),
        asn1::CERT_BAG => {
            let bag = CertBag::from_der(&value).map_err(|e| pkcs12_error("a PKCS#12 bag", e))?;
            (bag.cert_id == asn1::X509_CERTIFICATE)
                .then(|| Certificate::from_der(bag.cert_value.as_bytes(), limits))
                .transpose()
                .map(|cert| cert.map(|cert| Kept::Cert(Box::new(cert))))
        }
        // CRLs, secrets, nested contents: nothing an identity needs.
        _ => Ok(None),
    }
}

/// The key and the certificate it belongs to; the other certificates are its chain, nearest
/// issuer first as far as their names say.
fn identity(kept: Vec<Kept>) -> Result<Identity> {
    let (keys, certs): (Vec<Kept>, Vec<Kept>) = kept
        .into_iter()
        .partition(|kept| matches!(kept, Kept::Key(_)));
    let key = keys
        .into_iter()
        .find_map(Kept::key)
        .ok_or_else(|| Error::malformed(Format::Pkcs12, "the PKCS#12 file holds no private key"))?;
    let certs: Vec<Certificate> = certs.into_iter().filter_map(Kept::cert).collect();
    let (cert, rest) = certs
        .iter()
        .position(|c| c.spki_der() == key.public_spki_der())
        .and_then(|at| take_at(certs, at))
        .ok_or_else(|| {
            Error::malformed(
                Format::Pkcs12,
                "the PKCS#12 file holds no certificate for its key",
            )
        })?;
    // Nearest first: follow issuer names up from the certificate.
    let mut climb = Climb {
        issuer: Some(cert.inner.tbs_certificate.issuer.clone()),
        rest,
    };
    let chain: Vec<Certificate> = climb.by_ref().collect();
    Identity::new(key, cert, chain.into_iter().chain(climb.rest).collect())
}

/// `items` without the one at `at`, and that one. `None` when there is none there.
fn take_at<T>(items: Vec<T>, at: usize) -> Option<(T, Vec<T>)> {
    // A cursor over the vector, as the standard iterator API gives one.
    let mut items = items.into_iter();
    let before: Vec<T> = items.by_ref().take(at).collect();
    let item = items.next()?;
    Some((item, before.into_iter().chain(items).collect()))
}

/// The walk up from a certificate through the issuers its names point to: each step takes the
/// certificate of the issuer named out of `rest`, and the walk ends after a self-signed one, or
/// where no certificate has the name. What it leaves in `rest` is what the walk did not reach.
struct Climb {
    /// The name the next certificate must have as its subject; `None` once the walk is over.
    issuer: Option<x509_cert::name::Name>,
    rest: Vec<Certificate>,
}

impl Iterator for Climb {
    type Item = Certificate;

    fn next(&mut self) -> Option<Certificate> {
        let issuer = self.issuer.take()?;
        let at = self
            .rest
            .iter()
            .position(|c| c.inner.tbs_certificate.subject == issuer)?;
        let found = self.rest.remove(at);
        let tbs = &found.inner.tbs_certificate;
        self.issuer = (tbs.issuer != tbs.subject).then(|| tbs.issuer.clone());
        Some(found)
    }
}

/// The integrity check: an HMAC over the contents, keyed from the password (RFC 7292 App. B).
fn check_mac(mac: &MacData, data: &[u8], password: &str, work: &mut Work) -> Result<()> {
    let oid = mac.mac.algorithm.oid;
    let iterations = mac.iterations;
    work.spend(
        u32::try_from(iterations)
            .map_err(|_| Error::malformed(Format::Pkcs12, "a negative iteration count"))?,
        1,
    )?;
    let salt = mac.mac_salt.as_bytes();
    let expected = mac.mac.digest.as_bytes();
    macro_rules! check {
        ($digest:ty, $len:expr) => {{
            let key = Zeroizing::new(
                derive_key_utf8::<$digest>(password, salt, Pkcs12KeyType::Mac, iterations, $len)
                    .map_err(|e| pkcs12_error("the PKCS#12 password", e))?,
            );
            <Hmac<$digest> as Mac>::new_from_slice(&key)
                .map_err(|e| pkcs12_error("PKCS#12", e))?
                .chain_update(data)
                .verify_slice(expected)
                .map_err(|_| Error::new(ErrorKind::WrongPassword))
        }};
    }
    match oid {
        asn1::SHA1 => check!(sha1::Sha1, 20),
        asn1::SHA256 => check!(sha2::Sha256, 32),
        asn1::SHA384 => check!(sha2::Sha384, 48),
        asn1::SHA512 => check!(sha2::Sha512, 64),
        other => Err(Error::unsupported(
            Format::Pkcs12,
            format!(
                "a PKCS#12 file checked with {} is not read here",
                asn1::name(&other)
            ),
        )),
    }
}

/// Charge a PBES2 scheme's PBKDF2 iterations to `work`: the file chooses them, and the password
/// check runs them before anything else is known. PBKDF2 is the only key derivation function
/// read: another (scrypt, whose cost is memory and not iterations) has no meter here, so a file
/// that asks for it is refused rather than left to run unmetered.
fn charge_pbes2(algorithm: &AlgorithmIdentifierOwned, work: &mut Work) -> Result<()> {
    let unreadable = || Error::malformed(Format::Pkcs12, "unreadable PKCS#12 parameters");
    let params = algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<asn1::Pbes2Params>().ok())
        .ok_or_else(unreadable)?;
    if params.key_derivation.oid != asn1::PBKDF2 {
        return Err(Error::unsupported(
            Format::Pkcs12,
            format!(
                "this PKCS#12 file derives its key with {}, which is not read here; export it \
                 again with PBKDF2 (OpenSSL 3's default)",
                asn1::name(&params.key_derivation.oid)
            ),
        ));
    }
    let pbkdf2 = params
        .key_derivation
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<asn1::Pbkdf2Params>().ok())
        .ok_or_else(unreadable)?;
    work.spend(pbkdf2.iterations, 1)
}

/// Contents encrypted under the password: PBES2, or PKCS#12's own triple-DES scheme.
fn decrypt(
    algorithm: &AlgorithmIdentifierOwned,
    ciphertext: &[u8],
    password: &str,
    work: &mut Work,
) -> Result<Zeroizing<Vec<u8>>> {
    match algorithm.oid {
        asn1::PBES2 => {
            charge_pbes2(algorithm, work)?;
            let der = algorithm
                .to_der()
                .map_err(|e| pkcs12_error("PKCS#12 encryption", e))?;
            let scheme = pkcs5::EncryptionScheme::try_from(der.as_slice())
                .map_err(|e| pkcs12_error("PKCS#12 encryption", e))?;
            scheme
                .decrypt(password.as_bytes(), ciphertext)
                .map(Zeroizing::new)
                .map_err(|_| Error::new(ErrorKind::WrongPassword))
        }
        asn1::PBE_SHA1_3DES => {
            use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
            let params = algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<pkcs12::pbe_params::Pkcs12PbeParams>().ok())
                .ok_or_else(|| Error::malformed(Format::Pkcs12, "unreadable PKCS#12 parameters"))?;
            // The key and the initialisation vector are two derivations.
            work.spend(
                u32::try_from(params.iterations)
                    .map_err(|_| Error::malformed(Format::Pkcs12, "a negative iteration count"))?,
                2,
            )?;
            let derive = |kind, len| {
                derive_key_utf8::<sha1::Sha1>(
                    password,
                    params.salt.as_bytes(),
                    kind,
                    params.iterations,
                    len,
                )
                .map(Zeroizing::new)
                .map_err(|e| pkcs12_error("the PKCS#12 password", e))
            };
            let key = derive(Pkcs12KeyType::EncryptionKey, 24)?;
            let iv = derive(Pkcs12KeyType::Iv, 8)?;
            cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
                .map_err(|e| pkcs12_error("PKCS#12", e))?
                .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map(Zeroizing::new)
                .map_err(|_| Error::new(ErrorKind::WrongPassword))
        }
        other => Err(Error::unsupported(
            Format::Pkcs12,
            format!(
                "this PKCS#12 file is encrypted with {}, which is not read here; export it again \
             with AES (OpenSSL 3's default, or `openssl pkcs12 -export -certpbe AES-256-CBC \
             -keypbe AES-256-CBC`)",
                asn1::name(&other)
            ),
        )),
    }
}

fn write(identity: &Identity, password: &str, rng: &mut impl Rng) -> Result<Vec<u8>> {
    let local_id = attribute_set(identity.cert().fingerprint().as_bytes().to_vec())?;
    let pkcs8 = identity.key().to_pkcs8_der()?;
    let salt: [u8; 16] = random_bytes(rng);
    let iv: [u8; 16] = random_bytes(rng);
    let params = pkcs5::pbes2::Parameters::pbkdf2_sha256_aes256cbc(ITERATIONS, &salt, &iv)
        .map_err(|e| pkcs12_error("PKCS#12", e))?;
    let scheme = pkcs5::EncryptionScheme::from(params);
    let encrypted = scheme
        .encrypt(password.as_bytes(), &pkcs8)
        .map_err(|e| pkcs12_error("PKCS#12", e))?;
    let scheme_der = scheme.to_der().map_err(|e| pkcs12_error("PKCS#12", e))?;
    let shrouded = pkcs12::pbe_params::EncryptedPrivateKeyInfo {
        encryption_algorithm: AlgorithmIdentifierOwned::from_der(&scheme_der)
            .map_err(|e| pkcs12_error("PKCS#12", e))?,
        encrypted_data: OctetString::new(encrypted).map_err(|e| pkcs12_error("PKCS#12", e))?,
    };
    let key_bag = SafeBag {
        bag_id: asn1::SHROUDED_KEY_BAG,
        bag_value: any(&shrouded)?,
        bag_attributes: Some(local_id.clone()),
    };
    let cert_bags = std::iter::once(identity.cert())
        .chain(identity.chain())
        .enumerate()
        .map(|(index, cert)| {
            let bag = CertBag {
                cert_id: asn1::X509_CERTIFICATE,
                cert_value: OctetString::new(cert.as_der().to_vec())
                    .map_err(|e| pkcs12_error("PKCS#12", e))?,
            };
            Ok(SafeBag {
                bag_id: asn1::CERT_BAG,
                bag_value: any(&bag)?,
                bag_attributes: (index == 0).then(|| local_id.clone()),
            })
        })
        .collect::<Result<Vec<SafeBag>>>()?;
    let data = |bags: &Vec<SafeBag>| -> Result<ContentInfo> {
        let der = bags.to_der().map_err(|e| pkcs12_error("PKCS#12", e))?;
        Ok(ContentInfo {
            content_type: asn1::DATA,
            content: any(&OctetString::new(der).map_err(|e| pkcs12_error("PKCS#12", e))?)?,
        })
    };
    let safe = vec![data(&cert_bags)?, data(&vec![key_bag])?]
        .to_der()
        .map_err(|e| pkcs12_error("PKCS#12", e))?;
    let mac_salt: [u8; 16] = random_bytes(rng);
    let iterations = i32::try_from(ITERATIONS).unwrap_or(i32::MAX);
    let key = Zeroizing::new(
        derive_key_utf8::<sha2::Sha256>(password, &mac_salt, Pkcs12KeyType::Mac, iterations, 32)
            .map_err(|e| pkcs12_error("the PKCS#12 password", e))?,
    );
    let digest = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key)
        .map_err(|e| pkcs12_error("PKCS#12", e))?
        .chain_update(&safe)
        .finalize()
        .into_bytes()
        .to_vec();
    let pfx = Pfx {
        version: Version::V3,
        auth_safe: ContentInfo {
            content_type: asn1::DATA,
            content: any(&OctetString::new(safe).map_err(|e| pkcs12_error("PKCS#12", e))?)?,
        },
        mac_data: Some(MacData {
            mac: pkcs12::digest_info::DigestInfo {
                algorithm: AlgorithmIdentifierOwned {
                    oid: asn1::SHA256,
                    parameters: None,
                },
                digest: OctetString::new(digest).map_err(|e| pkcs12_error("PKCS#12", e))?,
            },
            mac_salt: OctetString::new(mac_salt.to_vec())
                .map_err(|e| pkcs12_error("PKCS#12", e))?,
            iterations,
        }),
    };
    pfx.to_der().map_err(|e| pkcs12_error("PKCS#12", e))
}

fn any<T: Encode>(value: &T) -> Result<Any> {
    let der = value.to_der().map_err(|e| pkcs12_error("PKCS#12", e))?;
    Any::from_der(&der).map_err(|e| pkcs12_error("PKCS#12", e))
}

/// The bag attributes naming which key goes with which certificate (`localKeyId`).
fn attribute_set(id: Vec<u8>) -> Result<SetOfVec<Attribute>> {
    let values = SetOfVec::try_from([any(
        &OctetString::new(id).map_err(|e| pkcs12_error("PKCS#12", e))?
    )?])
    .map_err(|e| pkcs12_error("PKCS#12", e))?;
    SetOfVec::try_from([Attribute {
        oid: asn1::LOCAL_KEY_ID,
        values,
    }])
    .map_err(|e| pkcs12_error("PKCS#12", e))
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::testing::smime::{Person, identity, pki, rng};

    /// A file with no integrity check vouches for nothing, so it is refused whatever password it
    /// is opened with, and the same file with its check reads.
    #[test]
    fn a_file_with_no_integrity_check_is_refused() {
        let alice = identity(
            pki(),
            &Person::new("Alice", &["alice@example.test"], 10, 1001),
        );
        let file = alice.to_pkcs12("pw", &mut rng(4)).unwrap();
        let mut pfx = Pfx::from_der(&file).unwrap();
        assert!(pfx.mac_data.is_some());
        assert!(Identity::from_pkcs12(&file, "pw", &Limits::default()).is_ok());

        pfx.mac_data = None;
        let bare = pfx.to_der().unwrap();
        for password in ["pw", "wrong"] {
            let refused = Identity::from_pkcs12(&bare, password, &Limits::default()).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::Unsupported(Format::Pkcs12));
            assert!(
                std::error::Error::source(&refused)
                    .is_some_and(|why| why.to_string().contains("no integrity check")),
                "{refused:?}"
            );
        }
    }

    /// A PBES2 file that derives its key with scrypt is refused before any work is done: scrypt's
    /// cost is memory, which `max_kdf_iterations` does not meter.
    #[test]
    fn a_key_derivation_other_than_pbkdf2_is_refused() {
        let scrypt = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11591.4.11");
        let params = asn1::Pbes2Params {
            key_derivation: AlgorithmIdentifierOwned {
                oid: scrypt,
                parameters: None,
            },
            encryption: AlgorithmIdentifierOwned {
                oid: asn1::AES256_CBC,
                parameters: None,
            },
        };
        let algorithm = AlgorithmIdentifierOwned {
            oid: asn1::PBES2,
            parameters: Some(Any::encode_from(&params).unwrap()),
        };
        let mut work = Work::new(&Limits::default());
        let refused = decrypt(&algorithm, &[0; 16], "pw", &mut work).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Unsupported(Format::Pkcs12));
        assert_eq!(work.remaining, Limits::default().max_kdf_iterations());
    }
}

//! Private keys and the identities they make with their certificates.
//!
//! A private key lives in this process only as long as a call needs it: parsed from the PKCS#8
//! the caller holds, used, dropped. The RustCrypto key types wipe themselves on drop, and the
//! encodings handed out are [`Zeroizing`].

use super::asn1;
use super::cert::Certificate;
use super::sign::DigestAlg;
use super::smime_error;
use super::{ObjectIdentifier, UnreadableReason};
use crate::{Error, ErrorKind, Format, Limits, Result};
use der::{Decode, Encode};
use spki::AlgorithmIdentifierOwned;
use zeroize::Zeroizing;

/// A private key of a kind S/MIME here signs with: RSA, or ECDSA on P-256 or P-384.
///
/// Opaque: made by [`PrivateKey::from_pkcs8_der`] or [`PrivateKey::from_pkcs8_pem`], read back
/// out only as PKCS#8 (`Zeroizing`). `Debug` prints the algorithm and nothing secret. The
/// RustCrypto key types inside wipe themselves on drop.
#[derive(Clone)]
pub struct PrivateKey {
    repr: Repr,
    /// The public half as a subject public key info, DER: what matches it to its certificate.
    /// Encoded once, when the key is made, so reading it cannot fail.
    public: Vec<u8>,
}

#[derive(Clone)]
enum Repr {
    Rsa(Box<rsa::RsaPrivateKey>),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

/// The public-key algorithm of a [`PrivateKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA (RFC 8017).
    Rsa,
    /// ECDSA on P-256 (secp256r1).
    EcdsaP256,
    /// ECDSA on P-384 (secp384r1).
    EcdsaP384,
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyAlgorithm::Rsa => "RSA",
            KeyAlgorithm::EcdsaP256 => "ECDSA P-256",
            KeyAlgorithm::EcdsaP384 => "ECDSA P-384",
        })
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({}, <redacted>)", self.algorithm())
    }
}

impl PartialEq for PrivateKey {
    /// Compared by public half: two private keys are the same key when their public keys are.
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public
    }
}

impl Eq for PrivateKey {}

impl PrivateKey {
    fn new(repr: Repr) -> Result<PrivateKey> {
        use spki::EncodePublicKey;
        let public = match &repr {
            Repr::Rsa(key) => key.to_public_key().to_public_key_der(),
            Repr::P256(key) => key.public_key().to_public_key_der(),
            Repr::P384(key) => key.public_key().to_public_key_der(),
        }
        .map_err(|e| smime_error("a public key", e))?
        .as_bytes()
        .to_vec();
        Ok(PrivateKey { repr, public })
    }

    /// Which algorithm the key is for.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        match &self.repr {
            Repr::Rsa(_) => KeyAlgorithm::Rsa,
            Repr::P256(_) => KeyAlgorithm::EcdsaP256,
            Repr::P384(_) => KeyAlgorithm::EcdsaP384,
        }
    }

    /// An RSA key made elsewhere in this crate (the test authorities).
    #[cfg(feature = "testing")]
    pub(crate) fn from_rsa(key: rsa::RsaPrivateKey) -> Result<PrivateKey> {
        PrivateKey::new(Repr::Rsa(Box::new(key)))
    }

    /// From PKCS#8 `PrivateKeyInfo`, DER, within `limits`: an RSA key must be within
    /// [`Limits::rsa_bits`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] with [`Limit::Input`](crate::Limit) or
    /// [`Limit::RsaBits`](crate::Limit); [`ErrorKind::Malformed`] with
    /// [`Format::Smime`] for a key that does not parse; [`ErrorKind::Unsupported`] for a key that
    /// is not RSA, P-256 or P-384.
    pub fn from_pkcs8_der(der: &[u8], limits: &Limits) -> Result<PrivateKey> {
        use pkcs8::DecodePrivateKey;
        limits.check_input(der.len())?;
        let info = pkcs8::PrivateKeyInfo::from_der(der).map_err(|e| smime_error("a key", e))?;
        let oid = info.algorithm.oid;
        if oid == asn1::RSA_ENCRYPTION {
            // The size is read from the key's own encoding first: the RSA implementation
            // refuses a modulus over 4096 bits as malformed, which would hide that it was only
            // too large.
            let pkcs1 = rsa::pkcs1::RsaPrivateKey::from_der(info.private_key)
                .map_err(|e| smime_error("an RSA key", e))?;
            limits.check_rsa_bits(asn1::bit_length(pkcs1.modulus.as_bytes()))?;
            let key = rsa::RsaPrivateKey::from_pkcs8_der(der)
                .map_err(|e| smime_error("an RSA key", e))?;
            return PrivateKey::new(Repr::Rsa(Box::new(key)));
        }
        if oid == asn1::EC_PUBLIC_KEY {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|e| smime_error("an EC key", e))?;
            if curve == asn1::SECP256R1 {
                let key = p256::SecretKey::from_pkcs8_der(der)
                    .map_err(|e| smime_error("a P-256 key", e))?;
                return PrivateKey::new(Repr::P256(key));
            }
            if curve == asn1::SECP384R1 {
                let key = p384::SecretKey::from_pkcs8_der(der)
                    .map_err(|e| smime_error("a P-384 key", e))?;
                return PrivateKey::new(Repr::P384(key));
            }
            return Err(Error::unsupported(
                Format::Smime,
                format!("keys on the curve {curve} are not supported"),
            ));
        }
        Err(Error::unsupported(
            Format::Smime,
            format!("{} keys are not supported", asn1::name(&oid)),
        ))
    }

    /// From a PKCS#8 PEM block (`BEGIN PRIVATE KEY`), as a key store holds it, within `limits`.
    ///
    /// # Errors
    ///
    /// As [`PrivateKey::from_pkcs8_der`], and [`ErrorKind::Malformed`] for PEM that does not decode
    /// or has another label.
    pub fn from_pkcs8_pem(pem: &str, limits: &Limits) -> Result<PrivateKey> {
        limits.check_input(pem.len())?;
        let (label, der) =
            der::pem::decode_vec(pem.as_bytes()).map_err(|e| smime_error("a PEM key", e))?;
        let der = Zeroizing::new(der);
        if label != "PRIVATE KEY" {
            return Err(Error::malformed(
                Format::Smime,
                format!("a PEM block labelled {label:?} is not a PKCS#8 private key"),
            ));
        }
        PrivateKey::from_pkcs8_der(&der, limits)
    }

    /// PKCS#8 `PrivateKeyInfo`, DER. Wiped when dropped.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`] if the key cannot be encoded.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        use pkcs8::EncodePrivateKey;
        let document = match &self.repr {
            Repr::Rsa(key) => key.to_pkcs8_der(),
            Repr::P256(key) => key.to_pkcs8_der(),
            Repr::P384(key) => key.to_pkcs8_der(),
        }
        .map_err(|e| smime_error("a key", e))?;
        Ok(Zeroizing::new(document.as_bytes().to_vec()))
    }

    /// A PKCS#8 PEM block, as a key store keeps it. Wiped when dropped.
    ///
    /// # Errors
    ///
    /// As [`PrivateKey::to_pkcs8_der`].
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        let der = self.to_pkcs8_der()?;
        der::pem::encode_string("PRIVATE KEY", der::pem::LineEnding::LF, &der)
            .map(Zeroizing::new)
            .map_err(|e| smime_error("a key", e))
    }

    /// The public half as a subject public key info, DER: what matches it to its certificate.
    pub(crate) fn public_spki_der(&self) -> &[u8] {
        &self.public
    }

    /// The digest this key signs mail with: SHA-384 for P-384, whose strength SHA-256 would
    /// cap, and SHA-256 for the rest.
    pub(crate) fn digest(&self) -> DigestAlg {
        match &self.repr {
            Repr::P384(_) => DigestAlg::Sha384,
            Repr::Rsa(_) | Repr::P256(_) => DigestAlg::Sha256,
        }
    }

    /// A signature over `hash` (made with [`PrivateKey::digest`]), and the algorithm identifier
    /// a SignerInfo names it by.
    ///
    /// An RSA signature is blinded with `rng` (`sign_with_rng`), so its timing does not depend
    /// on the key; ECDSA signatures are deterministic (RFC 6979) and need none.
    pub(crate) fn sign(
        &self,
        hash: &[u8],
        rng: &mut impl crate::Rng,
    ) -> Result<(Vec<u8>, AlgorithmIdentifierOwned)> {
        use signature::hazmat::PrehashSigner;
        let failed = |e: &dyn std::fmt::Display| smime_error("signing", e);
        match &self.repr {
            Repr::Rsa(key) => {
                let signature = key
                    .sign_with_rng(rng, rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), hash)
                    .map_err(|e| failed(&e))?;
                // RFC 3370 §3.2: rsaEncryption, with NULL parameters, is what every reader knows.
                Ok((
                    signature,
                    AlgorithmIdentifierOwned {
                        oid: asn1::RSA_ENCRYPTION,
                        parameters: Some(der::Any::null()),
                    },
                ))
            }
            Repr::P256(key) => {
                let signer = p256::ecdsa::SigningKey::from(key);
                let signature: p256::ecdsa::Signature =
                    signer.sign_prehash(hash).map_err(|e| failed(&e))?;
                Ok((
                    signature.to_der().as_bytes().to_vec(),
                    AlgorithmIdentifierOwned {
                        oid: asn1::ECDSA_WITH_SHA256,
                        parameters: None,
                    },
                ))
            }
            Repr::P384(key) => {
                let signer = p384::ecdsa::SigningKey::from(key);
                let signature: p384::ecdsa::Signature =
                    signer.sign_prehash(hash).map_err(|e| failed(&e))?;
                Ok((
                    signature.to_der().as_bytes().to_vec(),
                    AlgorithmIdentifierOwned {
                        oid: asn1::ECDSA_WITH_SHA384,
                        parameters: None,
                    },
                ))
            }
        }
    }

    /// The content-encryption key a key-transport recipient info carries, decrypted, always
    /// `key_len` bytes long.
    ///
    /// RSA only: PKCS#1 v1.5 (RFC 8017 §7.2) or RSAES-OAEP (RFC 8017 §7.1, RFC 4055). A key that
    /// does not unwrap, or unwraps to a size other than `key_len`, is **rejected implicitly**
    /// (the way of draft-irtf-cfrg-rsa-guidance and OpenSSL 3.2 for PKCS#1 v1.5): it is replaced
    /// by a stand-in, [`stand_in`], derived from the private key and the wrapped bytes, so the
    /// caller decrypts the content with it whether the unwrapping worked or not, and the failure
    /// shows at the padding or the tag, as one reason, and not as an early return. Only what the
    /// message states in the open (an algorithm or parameters not read, a key that is not RSA)
    /// is an error here.
    ///
    /// What is left is the `rsa` crate's own decryption, which is not constant time
    /// (RUSTSEC-2023-0071, the Marvin attack) and which this crate cannot change.
    pub(crate) fn unwrap_key(
        &self,
        algorithm: &AlgorithmIdentifierOwned,
        wrapped: &[u8],
        key_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, UnreadableReason> {
        use rsa::traits::PrivateKeyParts;
        use sha2::Digest;
        use subtle::{Choice, ConditionallySelectable};
        let Repr::Rsa(key) = &self.repr else {
            return Err(UnreadableReason::NotKeyTransport);
        };
        let clear = if algorithm.oid == asn1::RSA_ENCRYPTION {
            key.decrypt(rsa::Pkcs1v15Encrypt, wrapped)
        } else if algorithm.oid == asn1::RSAES_OAEP {
            let params = match &algorithm.parameters {
                Some(any) => any
                    .to_der()
                    .ok()
                    .and_then(|der| asn1::OaepParams::from_der(&der).ok())
                    .ok_or(UnreadableReason::OaepParameters)?,
                None => asn1::OaepParams {
                    hash: None,
                    mask_gen: None,
                    label: None,
                },
            };
            key.decrypt(oaep(&params)?, wrapped)
        } else {
            return Err(UnreadableReason::KeyTransport {
                algorithm: ObjectIdentifier::of(&algorithm.oid),
            });
        };
        let secret = Zeroizing::new(<[u8; 32]>::from(
            sha2::Sha256::new()
                .chain_update(STAND_IN_LABEL)
                .chain_update(Zeroizing::new(key.d().to_bytes_be()).as_slice())
                .finalize(),
        ));
        let stand_in = stand_in(&secret, wrapped, key_len);
        let clear = Zeroizing::new(clear.unwrap_or_default());
        let right = Choice::from(u8::from(clear.len() == key_len));
        let mut padded = Zeroizing::new(Vec::with_capacity(key_len));
        padded.extend(
            clear
                .iter()
                .copied()
                .chain(std::iter::repeat(0))
                .take(key_len),
        );
        // An empty unwrapping (a failure) is never of the right size, unless a key of no size is
        // asked for, and then the stand-in is empty too.
        Ok(Zeroizing::new(
            stand_in
                .iter()
                .zip(padded.iter())
                .map(|(stand_in, clear)| u8::conditional_select(stand_in, clear, right))
                .collect(),
        ))
    }
}

/// What the secret a private key gives the stand-in is hashed under, so it is no other use of
/// the key's bytes.
const STAND_IN_LABEL: &[u8] = b"email-crypto S/MIME implicit rejection v1";

/// The key a wrapped key that does not unwrap is replaced by: `len` bytes of HMAC-SHA-256 under
/// `secret` (a hash of the private key), over the wrapped bytes and a block counter. The same
/// private key and bytes give the same stand-in, so a bad message fails the same way each time;
/// without the private key it cannot be told from random.
fn stand_in(secret: &[u8; 32], wrapped: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    use hmac::{Hmac, Mac};
    // HMAC pads a key shorter than the hash's block with zeros; the padded form is the array
    // the constructor takes.
    let key: Zeroizing<[u8; 64]> = Zeroizing::new(std::array::from_fn(|at| {
        secret.get(at).copied().unwrap_or(0)
    }));
    let block = |counter: u32| {
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new((&*key).into());
        mac.update(wrapped);
        mac.update(&counter.to_be_bytes());
        mac.finalize().into_bytes()
    };
    let mut out = Zeroizing::new(Vec::with_capacity(len.next_multiple_of(32)));
    // A key is at most a few dozen bytes, so the counter does not wrap.
    (0u32..)
        .take(len.div_ceil(32))
        .for_each(|counter| out.extend_from_slice(&block(counter)));
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::stand_in;

    #[test]
    fn the_stand_in_is_the_size_asked_and_follows_the_secret_and_the_bytes() {
        let secret = [7u8; 32];
        for len in [0, 1, 16, 24, 32, 33, 70] {
            assert_eq!(stand_in(&secret, b"wrapped", len).len(), len);
        }
        let first = stand_in(&secret, b"wrapped", 32);
        assert_eq!(first, stand_in(&secret, b"wrapped", 32));
        assert_ne!(first, stand_in(&secret, b"wrapped too", 32));
        assert_ne!(first, stand_in(&[8u8; 32], b"wrapped", 32));
        // Longer ones do not repeat a block.
        let long = stand_in(&secret, b"wrapped", 64);
        assert_ne!(long[..32], long[32..]);
    }
}

/// The OAEP padding `params` names. The label is always empty in S/MIME (RFC 4055 §4.1).
fn oaep(params: &asn1::OaepParams) -> Result<rsa::Oaep, UnreadableReason> {
    let digest = |id: &AlgorithmIdentifierOwned| {
        DigestAlg::of(&id.oid).map_err(|algorithm| UnreadableReason::OaepDigest { algorithm })
    };
    let hash = params.hash.as_ref().map_or(Ok(DigestAlg::Sha1), digest)?;
    let mgf = match &params.mask_gen {
        None => DigestAlg::Sha1,
        Some(mgf) if mgf.oid == asn1::MGF1 => mgf
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<AlgorithmIdentifierOwned>().ok())
            .map_or(Ok(DigestAlg::Sha1), |h| digest(&h))?,
        Some(other) => {
            return Err(UnreadableReason::OaepMaskGeneration {
                algorithm: ObjectIdentifier::of(&other.oid),
            });
        }
    };
    use sha2::{Sha256, Sha384, Sha512};
    Ok(match (hash, mgf) {
        (DigestAlg::Sha1, DigestAlg::Sha1) => rsa::Oaep::new::<sha1::Sha1>(),
        (DigestAlg::Sha256, DigestAlg::Sha256) => rsa::Oaep::new::<Sha256>(),
        (DigestAlg::Sha384, DigestAlg::Sha384) => rsa::Oaep::new::<Sha384>(),
        (DigestAlg::Sha512, DigestAlg::Sha512) => rsa::Oaep::new::<Sha512>(),
        (DigestAlg::Sha256, DigestAlg::Sha1) => {
            rsa::Oaep::new_with_mgf_hash::<Sha256, sha1::Sha1>()
        }
        _ => return Err(UnreadableReason::OaepCombination),
    })
}

/// An S/MIME identity: a private key, its certificate, and the issuers that came with it — what
/// a PKCS#12 file holds (RFC 7292), and what signing and decrypting need.
///
/// The key is checked to be the certificate's when the identity is made, and the fields are
/// private so that stays true. `Debug` prints the certificate and a redacted key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    key: PrivateKey,
    cert: Certificate,
    chain: Vec<Certificate>,
}

impl Identity {
    /// An identity from its parts. Refused with [`ErrorKind::KeyCertMismatch`] when the key is
    /// not the certificate's. `chain` is the issuers' certificates, nearest first.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::KeyCertMismatch`].
    pub fn new(key: PrivateKey, cert: Certificate, chain: Vec<Certificate>) -> Result<Identity> {
        // Both are encoded once when made and are never empty, so two empty ones cannot "match".
        if key.public_spki_der().is_empty() || key.public_spki_der() != cert.spki_der() {
            return Err(Error::new(ErrorKind::KeyCertMismatch));
        }
        Ok(Identity { key, cert, chain })
    }

    /// The private key.
    #[must_use]
    pub fn key(&self) -> &PrivateKey {
        &self.key
    }

    /// The certificate the key belongs to.
    #[must_use]
    pub fn cert(&self) -> &Certificate {
        &self.cert
    }

    /// The issuers' certificates, nearest first. Sent with every signature so the recipient can
    /// build the chain.
    #[must_use]
    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }
}

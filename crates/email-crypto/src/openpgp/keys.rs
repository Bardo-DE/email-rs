//! OpenPGP keys: reading them from files and headers, making one, and saying what one is.
//!
//! [`PublicKey`] is a transferable public key and [`SecretKey`] a transferable secret key (RFC
//! 9580 section 10), each already checked: every
//! self-signature binding its user ids and subkeys verified when it was read, so nothing past
//! this module holds a key whose parts were stitched together by someone else.

use super::revokers::{self, Designated};
use super::rpgp::{convert_fingerprint, convert_key_id, is_refused_hash, pgp_error};
use super::standing;
use super::{Fingerprint, KeyId};
use crate::common::distinct;
use crate::time::{from_unix_secs, unix_secs};
use crate::wire;
use crate::{Error, Limits, Passphrase, Result, Rng};
use pgp::composed::{
    ArmorOptions, EncryptionCaps, KeyType, PublicOrSecret, SecretKeyParamsBuilder,
    SignedKeyDetails, SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::ser::Serialize as _;
use pgp::types::{
    CompressionAlgorithm, KeyDetails, Password, PublicParams, Tag, Timestamp as PgpTimestamp,
    VerifyingKey,
};
use std::borrow::Cow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::time::SystemTime;
use zeroize::Zeroizing;

/// A public key — a correspondent's, or the public half of the user's own.
///
/// Equal when the same key material and signatures; hashed by fingerprint.
///
/// `Debug` prints the fingerprint and nothing else: a derived one would print the key and every
/// signature on it into each log line that touched it.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub(super) inner: SignedPublicKey,
    /// Checked to be representable when the key was read or made, so it never has to be guessed.
    fingerprint: Fingerprint,
    /// Revocations by the keys this one names as its designated revokers (see [`revokers`]).
    designated: Vec<Designated>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.fingerprint().hash(state);
    }
}

/// A secret key: the user's own.
///
/// `Debug` is written by hand: a derived one would print the secret key material into every log
/// line that ever touched it. It is not `PartialEq`: comparing secrets is not something to do
/// casually, and compare [`SecretKey::fingerprint`]s when two must be told apart.
#[derive(Clone)]
pub struct SecretKey {
    pub(super) inner: SignedSecretKey,
    fingerprint: Fingerprint,
    designated: Vec<Designated>,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("fingerprint", &self.fingerprint())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// One transferable key (RFC 9580 section 10) read from a file: public, or secret.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Transferable {
    /// A public key.
    Public(Box<PublicKey>),
    /// A secret key.
    Secret(Box<SecretKey>),
}

impl PublicKey {
    fn new(inner: SignedPublicKey, designated: Vec<Designated>) -> Result<PublicKey> {
        let fingerprint = fingerprint_of(&inner.primary_key.fingerprint())?;
        Ok(PublicKey {
            inner,
            fingerprint,
            designated,
        })
    }

    /// What the primary key says about itself: its own revocations, and those of a designated
    /// revoker whose key checked them (see [`PublicKey::with_revokers`]).
    pub(super) fn standing(&self) -> standing::Standing {
        standing::primary(&self.inner, revokers::verified(&self.designated))
    }

    /// The key as written out: its designated revokers' revocations, checked or not, among its
    /// own, so a key read back from what a store kept still has them.
    fn written(&self) -> Cow<'_, SignedPublicKey> {
        if self.designated.is_empty() {
            return Cow::Borrowed(&self.inner);
        }
        let mut inner = self.inner.clone();
        revokers::placed(&self.designated).for_each(|(subkey, signature)| match subkey {
            None => inner.details.revocation_signatures.push(signature.clone()),
            Some(fingerprint) => inner
                .public_subkeys
                .iter_mut()
                .filter(|sub| sub.key.fingerprint().as_bytes() == fingerprint)
                .for_each(|sub| sub.signatures.push(signature.clone())),
        });
        Cow::Owned(inner)
    }

    /// The standing of `sub`, one of this key's subkeys: its own revocations, and those of a
    /// designated revoker whose key checked them.
    pub(super) fn subkey_standing(&self, sub: &SignedPublicSubKey) -> standing::Standing {
        let fingerprint = sub.key.fingerprint();
        standing::subkey(
            sub,
            revokers::verified_for(&self.designated, fingerprint.as_bytes()),
        )
    }

    /// Whether a revocation of the primary key is waiting for its revoker's key.
    pub(super) fn primary_unverified(&self) -> bool {
        revokers::primary_unverified(&self.designated)
    }

    /// Whether a revocation of `sub`, one of this key's subkeys, is waiting for its revoker's key.
    pub(super) fn subkey_unverified(&self, sub: &SignedPublicSubKey) -> bool {
        revokers::subkey_unverified(&self.designated, sub.key.fingerprint().as_bytes())
    }

    /// Whether a revocation of the key or of one of its subkeys by a key this one names as a
    /// designated revoker is here and no key held has checked it: the revoker's public key was not
    /// at hand, so whether it is revoked is not known. The key (or that subkey) is not encrypted
    /// to, and a signature made with it is good with [`KeyStatus::revocation_unverified`](super::KeyStatus::revocation_unverified)
    /// set. [`PublicKey::with_revokers`] settles it when the revoker's key is at hand.
    #[must_use]
    pub fn revocation_unverified(&self) -> bool {
        revokers::any_unverified(&self.designated)
    }

    /// This key with its designated revokers' revocations checked against `held`, the public keys
    /// the caller has (RFC 4880 section 5.2.3.15, deprecated by RFC 9580 section 5.2.3.23).
    ///
    /// A revocation by a key among `held` that the key names and that verifies counts, as the key's
    /// own does ([`PublicKey::is_revoked`], and encrypting to it is refused); one that does not
    /// verify is dropped; one whose revoker is not among `held` stays unchecked
    /// ([`PublicKey::revocation_unverified`]). [`open`](fn@super::open) does this against
    /// [`Keys::public`](super::Keys::public); a caller of [`encrypt`](super::encrypt) does it to
    /// each recipient first, with its keyring.
    #[must_use]
    pub fn with_revokers(&self, held: &[PublicKey]) -> PublicKey {
        self.resolved(held).into_owned()
    }

    /// [`PublicKey::with_revokers`], borrowing the key when there is nothing to check.
    pub(super) fn resolved<'a>(&'a self, held: &[PublicKey]) -> Cow<'a, PublicKey> {
        if !revokers::any_unverified(&self.designated) {
            return Cow::Borrowed(self);
        }
        Cow::Owned(PublicKey {
            inner: self.inner.clone(),
            fingerprint: self.fingerprint,
            designated: revokers::resolve(&self.designated, &self.inner, held),
        })
    }

    /// The key's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The primary key's id and every subkey's.
    pub fn key_ids(&self) -> Vec<KeyId> {
        std::iter::once(convert_key_id(&self.inner.primary_key.legacy_key_id()))
            .chain(
                self.inner
                    .public_subkeys
                    .iter()
                    .map(|sub| convert_key_id(&sub.key.legacy_key_id())),
            )
            .collect()
    }

    /// The user ids, as text, that the key's own newest certification still stands for.
    ///
    /// Each is judged by its newest self-certification (types 0x10 to 0x13): one a certification
    /// revocation (0x30) as new as that certification revokes is left out, as is one that is not
    /// UTF-8, rather than guessed at. Time is not known here, so an id whose certification
    /// has an expiration time is listed; [`PublicKey::user_ids_at`] drops it once it is past.
    pub fn user_ids(&self) -> Vec<String> {
        self.standing_user_ids(None)
    }

    /// [`PublicKey::user_ids`] without those whose certification had expired at `now`.
    pub fn user_ids_at(&self, now: SystemTime) -> Vec<String> {
        self.standing_user_ids(Some(unix_secs(now)))
    }

    fn standing_user_ids(&self, now: Option<u64>) -> Vec<String> {
        self.inner
            .details
            .users
            .iter()
            .filter(|user| standing::user_stands(user, now))
            .filter_map(|user| user.id.as_str().map(str::to_owned))
            .collect()
    }

    /// The addresses in the user ids of [`PublicKey::user_ids`], lower-cased, in order, each once.
    pub fn emails(&self) -> Vec<String> {
        distinct(self.user_ids().iter().filter_map(|uid| address_in(uid)))
    }

    /// The addresses in the user ids of [`PublicKey::user_ids_at`], lower-cased, in order, each
    /// once: the addresses the key may be said to name at `now`.
    pub fn emails_at(&self, now: SystemTime) -> Vec<String> {
        distinct(
            self.user_ids_at(now)
                .iter()
                .filter_map(|uid| address_in(uid)),
        )
    }

    /// The transferable public key, binary: what a key store keeps and Autocrypt carries.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) if rPGP cannot serialize it.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.written().to_bytes().map_err(pgp_error)
    }

    /// The key ASCII-armored (RFC 9580 section 6).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) if rPGP cannot serialize it.
    pub fn to_armored_string(&self) -> Result<String> {
        self.written()
            .to_armored_string(ArmorOptions::default())
            .map_err(pgp_error)
    }

    /// Refuse a primary key or subkey whose RSA modulus is outside [`Limits::rsa_bits`].
    pub(super) fn check_rsa_bits(&self, limits: &Limits) -> Result<()> {
        rsa_bits_of_public(&self.inner, limits)
    }

    /// When the primary key was made.
    #[must_use]
    pub fn created_at(&self) -> SystemTime {
        from_unix_secs(u64::from(self.inner.primary_key.created_at().as_secs()))
    }

    /// When the key expires, by its newest self-signature — a direct-key signature or a user id
    /// binding. `None` when it does not.
    #[must_use]
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.standing().expires().map(from_unix_secs)
    }

    /// Whether a revocation signature on the primary key holds (RFC 9580 section 5.2.1,
    /// signature type 0x20).
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.standing().is_revoked()
    }

    /// Whether some part of this key can be encrypted to at `now`: the primary key is neither
    /// expired nor revoked, and it or one of its subkeys is flagged for encryption and is neither.
    /// Any revocation counts, soft (superseded, retired) or hard, made at any time.
    #[must_use]
    pub fn can_encrypt_at(&self, now: SystemTime) -> bool {
        !super::seal::encryption_keys(self, now).is_empty()
    }

    /// The first key in `bytes`, armored or binary, within `limits`. A secret key gives its
    /// public half.
    ///
    /// # Errors
    ///
    /// As [`read_keys`], and [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) when there is
    /// no key in `bytes`.
    pub fn from_bytes(bytes: &[u8], limits: &Limits) -> Result<PublicKey> {
        match read_keys(bytes, limits)?.into_iter().next() {
            Some(Transferable::Public(key)) => Ok(*key),
            Some(Transferable::Secret(secret)) => Ok(secret.public()),
            None => Err(Error::openpgp("no key in the bytes")),
        }
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;

    /// The first key in `bytes`, armored or binary: what a key store holds. A secret key
    /// gives its public half. Within [`Limits::default`]; see [`PublicKey::from_bytes`].
    fn try_from(bytes: &[u8]) -> Result<PublicKey> {
        PublicKey::from_bytes(bytes, &Limits::default())
    }
}

impl SecretKey {
    fn new(inner: SignedSecretKey, designated: Vec<Designated>) -> Result<SecretKey> {
        let fingerprint = fingerprint_of(&inner.primary_key.fingerprint())?;
        Ok(SecretKey {
            inner,
            fingerprint,
            designated,
        })
    }

    /// The key's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// Refuse a primary key or subkey whose RSA modulus is outside [`Limits::rsa_bits`].
    pub(super) fn check_rsa_bits(&self, limits: &Limits) -> Result<()> {
        rsa_bits_of_secret(&self.inner, limits)
    }

    /// The public half.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        PublicKey {
            inner: self.inner.to_public_key(),
            fingerprint: self.fingerprint,
            designated: self.designated.clone(),
        }
    }

    /// Whether signing or decrypting with it needs a passphrase: its secret material is
    /// encrypted under a string-to-key specifier (RFC 9580 section 3.7).
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.inner.primary_key.secret_params().is_encrypted()
            || self
                .inner
                .secret_subkeys
                .iter()
                .any(|sub| sub.key.secret_params().is_encrypted())
    }

    /// Whether `passphrase` opens this key. Always true for a key that is not
    /// [locked](SecretKey::is_locked).
    #[must_use]
    pub fn unlocks_with(&self, passphrase: &Passphrase) -> bool {
        let password = Password::from(passphrase.expose());
        let primary = self
            .inner
            .primary_key
            .unlock(&password, |_, _| Ok(()))
            .is_ok_and(|inner| inner.is_ok());
        primary
            && self.inner.secret_subkeys.iter().all(|sub| {
                sub.key
                    .unlock(&password, |_, _| Ok(()))
                    .is_ok_and(|inner| inner.is_ok())
            })
    }

    /// The key ASCII-armored (RFC 9580 section 6). Secret material is included as it is held:
    /// in the clear for a key that is not [locked](SecretKey::is_locked).
    ///
    /// The text is wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) if rPGP cannot serialize it.
    pub fn to_armored_string(&self) -> Result<Zeroizing<String>> {
        // The designated revokers' revocations go out with the key, as for a public key; the
        // secret key is copied only when there are some.
        let written: Cow<'_, SignedSecretKey> = if self.designated.is_empty() {
            Cow::Borrowed(&self.inner)
        } else {
            let mut inner = self.inner.clone();
            revokers::placed(&self.designated).for_each(|(subkey, signature)| match subkey {
                None => inner.details.revocation_signatures.push(signature.clone()),
                Some(fingerprint) => {
                    inner
                        .public_subkeys
                        .iter_mut()
                        .filter(|sub| sub.key.fingerprint().as_bytes() == fingerprint)
                        .for_each(|sub| sub.signatures.push(signature.clone()));
                    inner
                        .secret_subkeys
                        .iter_mut()
                        .filter(|sub| sub.key.fingerprint().as_bytes() == fingerprint)
                        .for_each(|sub| sub.signatures.push(signature.clone()));
                }
            });
            Cow::Owned(inner)
        };
        written
            .to_armored_string(ArmorOptions::default())
            .map(Zeroizing::new)
            .map_err(pgp_error)
    }

    /// This key with its secret material locked by `passphrase` — the primary key and every
    /// subkey — for handing to another program.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) if rPGP cannot lock a part of the key.
    pub fn with_passphrase(
        &self,
        passphrase: impl Into<Passphrase>,
        rng: &mut impl Rng,
    ) -> Result<SecretKey> {
        let passphrase = passphrase.into();
        let password = Password::from(passphrase.expose());
        // rPGP locks a key in place: its API takes `&mut self`.
        let mut inner = self.inner.clone();
        inner
            .primary_key
            .set_password(&mut *rng, &password)
            .map_err(pgp_error)?;
        inner.secret_subkeys.iter_mut().try_for_each(|sub| {
            sub.key
                .set_password(&mut *rng, &password)
                .map_err(pgp_error)
        })?;
        Ok(SecretKey {
            inner,
            fingerprint: self.fingerprint,
            designated: self.designated.clone(),
        })
    }

    /// Read back what [`SecretKey::to_armored_string`] wrote, within `limits`.
    ///
    /// # Errors
    ///
    /// As [`read_keys`], and [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) when the first
    /// key is a public one or there is none.
    pub fn from_armored_str(text: &str, limits: &Limits) -> Result<SecretKey> {
        match read_keys(text.as_bytes(), limits)?.into_iter().next() {
            Some(Transferable::Secret(secret)) => Ok(*secret),
            Some(Transferable::Public(_)) | None => {
                Err(Error::openpgp("there is no secret key in it"))
            }
        }
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    /// Read back what [`SecretKey::to_armored_string`] wrote, within [`Limits::default`].
    fn from_str(text: &str) -> Result<SecretKey> {
        SecretKey::from_armored_str(text, &Limits::default())
    }
}

/// Every key in `bytes`: an armored block, several concatenated, or a binary keyring.
///
/// Each key's self-signatures are checked; a key whose user ids or subkeys are not bound by its
/// own signature is refused, named by its fingerprint, rather than imported half-trusted. So is a
/// key whose fingerprint this crate cannot represent (a version 3 key, whose MD5 fingerprint is
/// neither of the two lengths a [`Fingerprint`] has).
///
/// Within `limits`: [`Limits::max_input`] bytes, [`Limits::max_items`] keys, and an RSA modulus
/// of [`Limits::rsa_bits`] in the primary key and each subkey.
///
/// # Errors
///
/// [`ErrorKind::LimitExceeded`](crate::ErrorKind::LimitExceeded) past a limit, with
/// [`Limit::RsaBits`](crate::Limit::RsaBits) for an RSA key too small or too large;
/// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) with [`Format::OpenPgp`](crate::Format)
/// for bytes that hold no key, a key that does not parse, a key not bound by its own signatures,
/// or one whose fingerprint is not of version 4 or 6.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::openpgp::{self, Transferable};
/// use email_crypto::rand::rngs::OsRng;
/// use email_crypto::Limits;
/// use std::time::SystemTime;
///
/// let key = openpgp::generate("Ada <ada@example.org>", SystemTime::now(), &mut OsRng)?;
/// let armored = key.public().to_armored_string()?;
/// let read = openpgp::read_keys(armored.as_bytes(), &Limits::default())?;
/// assert!(matches!(read.as_slice(), [Transferable::Public(found)] if found.fingerprint() == key.fingerprint()));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
pub fn read_keys(bytes: &[u8], limits: &Limits) -> Result<Vec<Transferable>> {
    limits.check_input(bytes.len())?;
    // With no armor in it, the whole input is one binary keyring.
    let blocks = armor_blocks(bytes);
    let blocks = if blocks.is_empty() {
        vec![bytes]
    } else {
        blocks
    };
    let keys = blocks
        .into_iter()
        .try_fold(Vec::new(), |keys, block| read_block(block, keys, limits))?;
    if keys.is_empty() {
        return Err(Error::openpgp("no OpenPGP key was found"));
    }
    Ok(keys)
}

/// The RSA modulus of `key`, when it is an RSA key, within [`Limits::rsa_bits`]: counted in bits
/// rounded up to whole bytes, as S/MIME counts them. Another kind of key is not bounded here.
fn rsa_bits_within(key: &impl KeyDetails, limits: &Limits) -> Result<()> {
    match key.public_params() {
        PublicParams::RSA(params) => {
            // The modulus is written first, as an MPI: two bytes of its length in bits.
            let written = params.to_bytes().map_err(pgp_error)?;
            let bits = written
                .first_chunk::<2>()
                .map(|length| usize::from(u16::from_be_bytes(*length)))
                .ok_or_else(|| Error::openpgp("an RSA key with no modulus"))?;
            limits.check_rsa_bits(bits.div_ceil(8) * 8)
        }
        _ => Ok(()),
    }
}

/// [`rsa_bits_within`] for the primary key of a public `key` and each of its subkeys.
fn rsa_bits_of_public(key: &SignedPublicKey, limits: &Limits) -> Result<()> {
    std::iter::once(rsa_bits_within(&key.primary_key, limits))
        .chain(
            key.public_subkeys
                .iter()
                .map(|sub| rsa_bits_within(&sub.key, limits)),
        )
        .collect()
}

/// [`rsa_bits_within`] for the primary key of `key` and each of its subkeys.
fn rsa_bits_of_secret(key: &SignedSecretKey, limits: &Limits) -> Result<()> {
    std::iter::once(rsa_bits_within(&key.primary_key, limits))
        .chain(
            key.secret_subkeys
                .iter()
                .map(|sub| rsa_bits_within(&sub.key, limits)),
        )
        .collect()
}

/// `keys` and the keys in `bytes`, each checked, at most [`Limits::max_items`] in all.
fn read_block(bytes: &[u8], keys: Vec<Transferable>, limits: &Limits) -> Result<Vec<Transferable>> {
    let (read, _) = PublicOrSecret::from_reader_many(bytes).map_err(pgp_error)?;
    read.into_iter().try_fold(keys, |mut keys, key| {
        limits.check_items(keys.len() + 1)?;
        let mut key = key.map_err(pgp_error)?;
        let foreign = take_foreign_revocations(&mut key);
        limits.check_items(foreign.len())?;
        let key = valid_signatures(own_signatures(key, limits)?);
        let designated = revokers::designate(
            key_details(&key),
            &subkey_fingerprints(&key),
            foreign,
            |sig| sig.hash_alg().is_some_and(is_refused_hash),
        );
        match &key {
            PublicOrSecret::Public(inner) => rsa_bits_of_public(inner, limits)?,
            PublicOrSecret::Secret(inner) => rsa_bits_of_secret(inner, limits)?,
        }
        if let Err(e) = key.verify_bindings() {
            let fingerprint = match &key {
                PublicOrSecret::Public(k) => k.primary_key.fingerprint(),
                PublicOrSecret::Secret(k) => k.primary_key.fingerprint(),
            };
            return Err(Error::openpgp(format!(
                "key {fingerprint:X} is not bound by its own signatures: {e}"
            )));
        }
        keys.push(match key {
            PublicOrSecret::Public(inner) => {
                Transferable::Public(Box::new(PublicKey::new(inner, designated)?))
            }
            PublicOrSecret::Secret(inner) => {
                Transferable::Secret(Box::new(SecretKey::new(inner, designated)?))
            }
        });
        Ok(keys)
    })
}

/// The key and subkey revocations in `key` that another key issued, taken out of it: what a
/// designated revoker's revocation looks like before it is judged (see [`revokers`]).
fn take_foreign_revocations(key: &mut PublicOrSecret) -> Vec<revokers::Foreign> {
    match key {
        PublicOrSecret::Public(inner) => {
            let primary = &inner.primary_key;
            let own = |sig: &Signature| is_own(sig, primary);
            let mut taken = revokers::take_foreign(
                &mut inner.details.revocation_signatures,
                SignatureType::KeyRevocation,
                None,
                own,
            );
            for sub in &mut inner.public_subkeys {
                let fingerprint = sub.key.fingerprint().as_bytes().to_vec();
                taken.extend(revokers::take_foreign(
                    &mut sub.signatures,
                    SignatureType::SubkeyRevocation,
                    Some(&fingerprint),
                    own,
                ));
            }
            taken
        }
        PublicOrSecret::Secret(inner) => {
            let primary = &inner.primary_key;
            let own = |sig: &Signature| is_own(sig, primary);
            let mut taken = revokers::take_foreign(
                &mut inner.details.revocation_signatures,
                SignatureType::KeyRevocation,
                None,
                own,
            );
            for sub in &mut inner.public_subkeys {
                let fingerprint = sub.key.fingerprint().as_bytes().to_vec();
                taken.extend(revokers::take_foreign(
                    &mut sub.signatures,
                    SignatureType::SubkeyRevocation,
                    Some(&fingerprint),
                    own,
                ));
            }
            for sub in &mut inner.secret_subkeys {
                let fingerprint = sub.key.fingerprint().as_bytes().to_vec();
                taken.extend(revokers::take_foreign(
                    &mut sub.signatures,
                    SignatureType::SubkeyRevocation,
                    Some(&fingerprint),
                    own,
                ));
            }
            taken
        }
    }
}

/// The fingerprints, as bytes, of the subkeys `key` has.
fn subkey_fingerprints(key: &PublicOrSecret) -> Vec<Vec<u8>> {
    match key {
        PublicOrSecret::Public(inner) => inner
            .public_subkeys
            .iter()
            .map(|sub| sub.key.fingerprint().as_bytes().to_vec())
            .collect(),
        PublicOrSecret::Secret(inner) => inner
            .public_subkeys
            .iter()
            .map(|sub| sub.key.fingerprint().as_bytes().to_vec())
            .chain(
                inner
                    .secret_subkeys
                    .iter()
                    .map(|sub| sub.key.fingerprint().as_bytes().to_vec()),
            )
            .collect(),
    }
}

fn key_details(key: &PublicOrSecret) -> &SignedKeyDetails {
    match key {
        PublicOrSecret::Public(inner) => &inner.details,
        PublicOrSecret::Secret(inner) => &inner.details,
    }
}

/// Whether `signature` may be one of `primary`'s own statements about itself: it names no other
/// key as its issuer, by fingerprint or by key id, and its hash is not one that is always refused.
///
/// What a key says about itself is signed by that key; a certification by a third party (a
/// signature of someone else's on a user id), or a revocation by a designated revoker, is not a
/// statement of the key's own, and carrying one must not stop the key from being read. (A
/// designated revoker's key revocation is set aside before this, not lost: see [`revokers`].)
fn is_own(signature: &Signature, primary: &impl KeyDetails) -> bool {
    let fingerprint = primary.fingerprint();
    let key_id = primary.legacy_key_id();
    signature
        .issuer_fingerprint()
        .iter()
        .all(|issuer| **issuer == fingerprint)
        && signature
            .issuer_key_id()
            .iter()
            .all(|issuer| **issuer == key_id)
        && !signature.hash_alg().is_some_and(is_refused_hash)
}

fn keep_own(signatures: &mut Vec<Signature>, primary: &impl KeyDetails) {
    signatures.retain(|signature| is_own(signature, primary));
}

/// `details` with only the signatures `primary` made, and the user ids and attributes that are
/// left with none dropped (a user id nobody the key trusts vouched for is not the key's).
fn keep_own_details(details: &mut SignedKeyDetails, primary: &impl KeyDetails) {
    keep_own(&mut details.revocation_signatures, primary);
    keep_own(&mut details.direct_signatures, primary);
    for user in &mut details.users {
        keep_own(&mut user.signatures, primary);
    }
    details.users.retain(|user| !user.signatures.is_empty());
    for attribute in &mut details.user_attributes {
        keep_own(&mut attribute.signatures, primary);
    }
    details
        .user_attributes
        .retain(|attribute| !attribute.signatures.is_empty());
}

/// How many signatures `details` holds.
fn signature_count(details: &SignedKeyDetails) -> usize {
    details.revocation_signatures.len()
        + details.direct_signatures.len()
        + details
            .users
            .iter()
            .map(|user| user.signatures.len())
            .sum::<usize>()
        + details
            .user_attributes
            .iter()
            .map(|attribute| attribute.signatures.len())
            .sum::<usize>()
}

/// Refuse a key with more user ids, user attributes, subkeys, or signatures of its own in all
/// than [`Limits::max_items`]: each is checked in [`PublicOrSecret::verify_bindings`], so a key
/// stuffed with them is a way to make a reader burn its processor.
fn check_key_size(
    details: &SignedKeyDetails,
    subkeys: usize,
    subkey_signatures: usize,
    limits: &Limits,
) -> Result<()> {
    limits.check_items(details.users.len())?;
    limits.check_items(details.user_attributes.len())?;
    limits.check_items(subkeys)?;
    limits.check_items(signature_count(details).saturating_add(subkey_signatures))
}

/// `key` with the signatures that are not its own taken off (see [`is_own`]), within the bounds
/// on a key's size.
fn own_signatures(key: PublicOrSecret, limits: &Limits) -> Result<PublicOrSecret> {
    Ok(match key {
        PublicOrSecret::Public(mut inner) => {
            keep_own_details(&mut inner.details, &inner.primary_key);
            for sub in &mut inner.public_subkeys {
                keep_own(&mut sub.signatures, &inner.primary_key);
            }
            inner
                .public_subkeys
                .retain(|sub| !sub.signatures.is_empty());
            let sub_signatures = inner
                .public_subkeys
                .iter()
                .map(|sub| sub.signatures.len())
                .sum::<usize>();
            check_key_size(
                &inner.details,
                inner.public_subkeys.len(),
                sub_signatures,
                limits,
            )?;
            PublicOrSecret::Public(inner)
        }
        PublicOrSecret::Secret(mut inner) => {
            keep_own_details(&mut inner.details, &inner.primary_key);
            for sub in &mut inner.public_subkeys {
                keep_own(&mut sub.signatures, &inner.primary_key);
            }
            inner
                .public_subkeys
                .retain(|sub| !sub.signatures.is_empty());
            for sub in &mut inner.secret_subkeys {
                keep_own(&mut sub.signatures, &inner.primary_key);
            }
            inner
                .secret_subkeys
                .retain(|sub| !sub.signatures.is_empty());
            let sub_signatures = inner
                .public_subkeys
                .iter()
                .map(|sub| sub.signatures.len())
                .chain(inner.secret_subkeys.iter().map(|sub| sub.signatures.len()))
                .sum::<usize>();
            let subkeys = inner.public_subkeys.len() + inner.secret_subkeys.len();
            check_key_size(&inner.details, subkeys, sub_signatures, limits)?;
            PublicOrSecret::Secret(inner)
        }
    })
}

/// Whether `signature` binds `subkey` to `primary`, as a signature of the primary: a subkey
/// binding or revocation that verifies, and for a binding of a signing subkey the subkey's
/// embedded back signature too (RFC 9580 section 5.2.1.2), as rPGP's own check asks.
fn binding_holds<K>(signature: &Signature, primary: &pgp::packet::PublicKey, subkey: &K) -> bool
where
    K: VerifyingKey + pgp::ser::Serialize,
{
    signature.verify_subkey_binding(primary, subkey).is_ok()
        && (signature.typ() != Some(pgp::packet::SignatureType::SubkeyBinding)
            || !signature.key_flags().sign()
            || signature
                .embedded_signature()
                .is_some_and(|back| back.verify_primary_key_binding(subkey, primary).is_ok()))
}

/// `details` with only the signatures that verify as `primary`'s own: a statement a key makes
/// about itself that does not hold is dropped, as a third party's is, and does not make the key
/// unreadable. A user id or attribute left with none is dropped. What is left is checked as a
/// whole by [`PublicOrSecret::verify_bindings`], which refuses a key with no valid
/// self-signature at all.
fn keep_valid_details(details: &mut SignedKeyDetails, primary: &pgp::packet::PublicKey) {
    details
        .revocation_signatures
        .retain(|signature| signature.verify_key(primary).is_ok());
    details
        .direct_signatures
        .retain(|signature| signature.verify_key(primary).is_ok());
    for user in &mut details.users {
        let id = &user.id;
        user.signatures.retain(|signature| {
            signature
                .verify_certification(primary, Tag::UserId, id)
                .is_ok()
        });
    }
    details.users.retain(|user| !user.signatures.is_empty());
    for attribute in &mut details.user_attributes {
        let attr = &attribute.attr;
        attribute.signatures.retain(|signature| {
            signature
                .verify_certification(primary, Tag::UserAttribute, attr)
                .is_ok()
        });
    }
    details
        .user_attributes
        .retain(|attribute| !attribute.signatures.is_empty());
}

/// `key` with the signatures that do not verify as the primary key's own taken off (see
/// [`keep_valid_details`]), and the subkeys left with no binding.
fn valid_signatures(key: PublicOrSecret) -> PublicOrSecret {
    match key {
        PublicOrSecret::Public(mut inner) => {
            keep_valid_details(&mut inner.details, &inner.primary_key);
            let primary = &inner.primary_key;
            for sub in &mut inner.public_subkeys {
                let subkey = &sub.key;
                sub.signatures
                    .retain(|signature| binding_holds(signature, primary, subkey));
            }
            inner
                .public_subkeys
                .retain(|sub| !sub.signatures.is_empty());
            PublicOrSecret::Public(inner)
        }
        PublicOrSecret::Secret(mut inner) => {
            keep_valid_details(&mut inner.details, inner.primary_key.public_key());
            let primary = inner.primary_key.public_key();
            for sub in &mut inner.public_subkeys {
                let subkey = &sub.key;
                sub.signatures
                    .retain(|signature| binding_holds(signature, primary, subkey));
            }
            inner
                .public_subkeys
                .retain(|sub| !sub.signatures.is_empty());
            for sub in &mut inner.secret_subkeys {
                let subkey = sub.key.public_key();
                sub.signatures
                    .retain(|signature| binding_holds(signature, primary, subkey));
            }
            inner
                .secret_subkeys
                .retain(|sub| !sub.signatures.is_empty());
            PublicOrSecret::Secret(inner)
        }
    }
}

/// The armored blocks in `bytes`, each from its `-----BEGIN PGP` line to its `-----END PGP`
/// line. Empty when there are none, which is what a binary keyring looks like.
fn armor_blocks(bytes: &[u8]) -> Vec<&[u8]> {
    std::iter::successors(next_armor(bytes), |&(_, tail)| next_armor(tail))
        .map(|(block, _)| block)
        .collect()
}

/// The first armored block in `rest`, and what follows it. `None` when there is none, or it never
/// ends.
fn next_armor(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let after = rest
        .get(find_line(rest, wire::PGP_BEGIN)?..)
        .unwrap_or_default();
    let end_marker = find_line(after, wire::PGP_END)?;
    // To the end of the END line.
    let line_end = after
        .get(end_marker..)
        .unwrap_or_default()
        .iter()
        .position(|&b| b == b'\n')
        .map_or(after.len(), |at| end_marker + at + 1);
    Some((
        after.get(..line_end).unwrap_or_default(),
        after.get(line_end..).unwrap_or_default(),
    ))
}

/// Where `needle` first starts a line of `hay`: armor markers are lines (RFC 9580 section 6.2),
/// and one met in the middle of a line is text.
pub(super) fn find_line(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len())
        .enumerate()
        .find(|&(at, window)| {
            window == needle
                && at
                    .checked_sub(1)
                    .and_then(|before| hay.get(before))
                    .is_none_or(|&b| b == b'\n')
        })
        .map(|(at, _)| at)
}

pub(super) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Make a key for `user_id` — `Name <address>` — created at `now`.
///
/// Version 4, with an Ed25519 primary key that certifies and signs and a Curve25519 subkey that
/// encrypts: the pair every current OpenPGP implementation reads, GnuPG 2.2 included. Version 6
/// keys and the RFC 9580 Ed25519/X25519 algorithm ids are newer than much of what correspondents
/// run, and a key they cannot use is a key that does not work. The key has no passphrase; lock it
/// with [`SecretKey::with_passphrase`] to store or export it protected. The algorithms are this
/// crate's choice, fixed here; a caller that wants others builds the key with another tool and
/// reads it with [`read_keys`].
///
/// # Errors
///
/// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) with [`Format::OpenPgp`](crate::Format)
/// when rPGP cannot build or generate the key (for example a user id it cannot encode).
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::openpgp;
/// use email_crypto::rand::rngs::OsRng;
/// use std::time::SystemTime;
///
/// let key = openpgp::generate("Ada <ada@example.org>", SystemTime::now(), &mut OsRng)?;
/// assert_eq!(key.public().emails(), ["ada@example.org"]);
/// assert!(!key.is_locked());
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
pub fn generate(user_id: &str, now: SystemTime, rng: &mut impl Rng) -> Result<SecretKey> {
    let created = timestamp(now);
    let encrypting = SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .created_at(created)
        .build()
        .map_err(|e| Error::openpgp(e.to_string()))?;
    let params = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(user_id.to_owned())
        .created_at(created)
        .preferred_symmetric_algorithms(smallvec::smallvec![
            SymmetricKeyAlgorithm::AES256,
            SymmetricKeyAlgorithm::AES128,
        ])
        .preferred_hash_algorithms(smallvec::smallvec![
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha512,
        ])
        .preferred_compression_algorithms(smallvec::smallvec![
            CompressionAlgorithm::ZLIB,
            CompressionAlgorithm::ZIP,
        ])
        .subkeys(vec![encrypting])
        .build()
        .map_err(|e| Error::openpgp(e.to_string()))?;
    let inner = params.generate(rng).map_err(pgp_error)?;
    SecretKey::new(inner, Vec::new())
}

pub(super) fn timestamp(at: SystemTime) -> PgpTimestamp {
    // OpenPGP times are unsigned 32-bit seconds; past that is not a time a message is sent at,
    // and clamping keeps a broken clock from failing a send.
    PgpTimestamp::from_secs(u32::try_from(unix_secs(at)).unwrap_or(u32::MAX))
}

fn fingerprint_of(fp: &pgp::types::Fingerprint) -> Result<Fingerprint> {
    convert_fingerprint(fp).ok_or_else(|| {
        Error::openpgp(format!(
            "a key with a {}-byte fingerprint is not supported: only versions 4 and 6 are",
            fp.as_bytes().len()
        ))
    })
}

/// The address in a user id: inside the last `<…>`, or the whole id when it is a bare address.
/// Lower-cased. `None` when there is no `@`.
fn address_in(user_id: &str) -> Option<String> {
    let inner = match (user_id.rfind('<'), user_id.rfind('>')) {
        (Some(open), Some(close)) if open < close => user_id.get(open + 1..close)?,
        _ => user_id,
    };
    let inner = inner.trim();
    (inner.contains('@') && !inner.contains(char::is_whitespace))
        .then(|| inner.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_read_out_of_a_user_id() {
        const CASES: &[(&str, Option<&str>)] = &[
            ("Joe Doe <Joe.Doe@Example.ORG>", Some("joe.doe@example.org")),
            ("joe@example.org", Some("joe@example.org")),
            ("Joe Doe", None),
            ("Joe <not an address>", None),
        ];
        for (uid, expected) in CASES {
            assert_eq!(address_in(uid).as_deref(), *expected, "{uid}");
        }
    }

    #[test]
    fn armored_blocks_are_found_one_by_one() {
        let text = b"junk\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n-----END PGP PUBLIC KEY BLOCK-----\n\
                     between\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nB\n-----END PGP PUBLIC KEY BLOCK-----\n";
        let blocks = armor_blocks(text);
        assert_eq!(blocks.len(), 2);
        assert!(blocks[1].starts_with(b"-----BEGIN") && blocks[1].ends_with(b"BLOCK-----\n"));
        assert!(armor_blocks(b"\x99\x01binary").is_empty());
        // A marker in the middle of a line is text, not the start of a block.
        assert!(
            armor_blocks(b"see -----BEGIN PGP PUBLIC KEY BLOCK----- and -----END PGP X-----\n")
                .is_empty()
        );
    }
}

//! Designated revokers: a key naming another key that may revoke it (RFC 4880 section 5.2.3.15,
//! the Revocation Key subpacket; RFC 9580 section 5.2.3.23 keeps it, deprecated).
//!
//! A key says whom it names in the Revocation Key subpackets of its own direct-key and user id
//! self-signatures. A key revocation (type 0x20) issued by one of those keys is kept when the key
//! is read, apart from the key's own signatures: whether it holds depends on the revoker's public
//! key, which only the caller has. [`Designated::verified`] says whether it has been checked.
//!
//! A subkey revocation (type 0x28) by a designated revoker is kept the same way, against the
//! subkey it revokes. rPGP verifies a subkey revocation only as one the primary key made, so
//! [`verify_subkey_revocation`] checks it with the revoker's key.

use super::keys::PublicKey;
use pgp::composed::SignedKeyDetails;
use pgp::composed::SignedPublicKey;
use pgp::packet::{Signature, SignatureType, SignatureVersion, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, VerifyingKey};
use std::io::Write as _;

/// A key revocation by a key the revoked key names, and whether the revoker's key checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Designated {
    signature: Signature,
    /// The fingerprint bytes the revoked key names.
    revoker: Vec<u8>,
    /// The fingerprint bytes of the subkey it revokes, none for a revocation of the primary key.
    subkey: Option<Vec<u8>>,
    /// The revoker's public key was held and the signature verified with it.
    verified: bool,
}

/// A revocation that another key issued, and the subkey (by fingerprint bytes) it is over, none
/// when it is over the primary key.
pub(super) type Foreign = (Option<Vec<u8>>, Signature);

/// Take the revocations of type `typ` that are not the key's own out of `signatures`, to be judged
/// against the keys the key names, each marked with `subkey`. The rest are left for the rule that
/// drops what the key did not sign.
pub(super) fn take_foreign(
    signatures: &mut Vec<Signature>,
    typ: SignatureType,
    subkey: Option<&[u8]>,
    is_own: impl Fn(&Signature) -> bool,
) -> Vec<Foreign> {
    let (foreign, rest): (Vec<_>, Vec<_>) = std::mem::take(signatures)
        .into_iter()
        .partition(|sig| sig.typ() == Some(typ) && !is_own(sig));
    *signatures = rest;
    foreign
        .into_iter()
        .map(|sig| (subkey.map(<[u8]>::to_vec), sig))
        .collect()
}

/// The fingerprints `details` names as designated revokers, in its self-signatures (the
/// direct-key signatures and each user id's certifications, which are the key's own by now).
fn named(details: &SignedKeyDetails) -> Vec<Vec<u8>> {
    details
        .direct_signatures
        .iter()
        .chain(details.users.iter().flat_map(|user| user.signatures.iter()))
        .filter(|sig| sig.typ() != Some(SignatureType::CertRevocation))
        .filter_map(Signature::config)
        .flat_map(|config| config.hashed_subpackets())
        .filter_map(|packet| match &packet.data {
            SubpacketData::RevocationKey(key) => Some(key.fingerprint.to_vec()),
            _ => None,
        })
        .collect()
}

/// Whether `signature` names `revoker` as its issuer, by fingerprint or key id, and names no one
/// else.
fn issued_by(signature: &Signature, revoker: &[u8]) -> bool {
    let fingerprints = signature.issuer_fingerprint();
    let key_ids = signature.issuer_key_id();
    (!fingerprints.is_empty() || !key_ids.is_empty())
        && fingerprints
            .iter()
            .all(|issuer| issuer.as_bytes() == revoker)
        && key_ids
            .iter()
            .all(|issuer| revoker.ends_with(issuer.as_ref()))
}

/// Which of `foreign` an issuer named by `details` made, over the primary key or one of the
/// `subkeys` (fingerprint bytes) that are left: those, not yet checked.
pub(super) fn designate(
    details: &SignedKeyDetails,
    subkeys: &[Vec<u8>],
    foreign: Vec<Foreign>,
    refused_hash: impl Fn(&Signature) -> bool,
) -> Vec<Designated> {
    let named = named(details);
    foreign
        .into_iter()
        .filter(|(subkey, sig)| {
            !refused_hash(sig) && subkey.as_ref().is_none_or(|fp| subkeys.contains(fp))
        })
        .filter_map(|(subkey, signature)| {
            named
                .iter()
                .find(|revoker| issued_by(&signature, revoker))
                .map(|revoker| Designated {
                    signature,
                    revoker: revoker.clone(),
                    subkey,
                    verified: false,
                })
        })
        .collect()
}

/// Whether `signature` is a subkey revocation (type 0x28) of `subkey` of `primary` that `revoker`
/// made.
///
/// This mirrors rPGP's `Signature::verify_subkey_binding` with a third key, which rPGP has no
/// call for: it hashes the primary key and the subkey (RFC 4880 section 5.2.4, `0x99`, a two
/// octet length and the key packet body, for each) and then the signature's own data, as it does,
/// but verifies with `revoker` instead of the key it hashed first. Only version 4 signatures and
/// keys: a Revocation Key subpacket names a version 4 fingerprint.
fn verify_subkey_revocation(
    signature: &Signature,
    primary: &(impl KeyDetails + Serialize),
    subkey: &(impl KeyDetails + Serialize),
    revoker: &pgp::packet::PublicKey,
) -> Option<()> {
    let config = signature.config()?;
    let v4 = [primary.version(), subkey.version(), revoker.version()]
        .iter()
        .all(|version| *version == KeyVersion::V4);
    let named_by_issuer = issued_by(signature, revoker.fingerprint().as_bytes());
    (signature.typ() == Some(SignatureType::SubkeyRevocation)
        && signature.version() == SignatureVersion::V4
        && v4
        && named_by_issuer)
        .then_some(())?;
    let mut hasher = config.hash_alg.new_hasher().ok()?;
    [hashed_key(primary)?, hashed_key(subkey)?]
        .iter()
        .for_each(|bytes| hasher.update(bytes));
    let len = config.hash_signature_data(&mut hasher).ok()?;
    hasher.update(&config.trailer(len).ok()?);
    let hash = hasher.finalize();
    (signature.signed_hash_value()?.as_slice() == hash.get(..2)?).then_some(())?;
    revoker
        .verify(config.hash_alg, &hash, signature.signature()?)
        .ok()
}

/// A key as a signature over it hashes it: `0x99`, the length in two octets, the packet body.
fn hashed_key(key: &impl Serialize) -> Option<Vec<u8>> {
    let length = u16::try_from(key.write_len()).ok()?;
    let mut bytes = vec![0x99];
    bytes.write_all(&length.to_be_bytes()).ok()?;
    key.to_writer(&mut bytes).ok()?;
    Some(bytes)
}

/// Whether some revocation is there that no held key has checked.
pub(super) fn any_unverified(designated: &[Designated]) -> bool {
    designated.iter().any(|d| !d.verified)
}

/// The revocations a revoker's key verified.
pub(super) fn verified(designated: &[Designated]) -> impl Iterator<Item = &Signature> {
    designated
        .iter()
        .filter(|d| d.verified && d.subkey.is_none())
        .map(|d| &d.signature)
}

/// Every revocation, checked or not, with the fingerprint bytes of the subkey it is over (none
/// for the primary key): what is written out with the key.
pub(super) fn placed(
    designated: &[Designated],
) -> impl Iterator<Item = (Option<&[u8]>, &Signature)> {
    designated
        .iter()
        .map(|d| (d.subkey.as_deref(), &d.signature))
}

/// `designated` with each unchecked revocation checked against the key among `held` that it names,
/// as one over `revoked`: one that verifies is now checked, one that does not is dropped (a
/// forgery, or damage), and one whose revoker is not among `held` stays unchecked.
pub(super) fn resolve(
    designated: &[Designated],
    revoked: &SignedPublicKey,
    held: &[PublicKey],
) -> Vec<Designated> {
    designated
        .iter()
        .filter_map(|d| {
            if d.verified {
                return Some(d.clone());
            }
            let holder = held
                .iter()
                .map(|key| &key.inner.primary_key)
                .find(|key| key.fingerprint().as_bytes() == d.revoker.as_slice());
            match holder {
                None => Some(d.clone()),
                Some(revoker) => holds(d, revoked, revoker).then(|| Designated {
                    verified: true,
                    ..d.clone()
                }),
            }
        })
        .collect()
}

/// Whether `d` verifies with `revoker`, as a revocation of the primary key of `revoked` or of the
/// subkey it names; a subkey that is not in `revoked` is not revoked by it.
fn holds(d: &Designated, revoked: &SignedPublicKey, revoker: &pgp::packet::PublicKey) -> bool {
    match &d.subkey {
        None => d
            .signature
            .verify_key_third_party(&revoked.primary_key, revoker)
            .is_ok(),
        Some(fingerprint) => revoked
            .public_subkeys
            .iter()
            .find(|sub| sub.key.fingerprint().as_bytes() == fingerprint.as_slice())
            .and_then(|sub| {
                verify_subkey_revocation(&d.signature, &revoked.primary_key, &sub.key, revoker)
            })
            .is_some(),
    }
}

/// Whether a revocation of the primary key is waiting for its revoker's key.
pub(super) fn primary_unverified(designated: &[Designated]) -> bool {
    designated.iter().any(|d| !d.verified && d.subkey.is_none())
}

/// Whether a revocation of the subkey with this fingerprint is waiting for its revoker's key.
pub(super) fn subkey_unverified(designated: &[Designated], fingerprint: &[u8]) -> bool {
    designated
        .iter()
        .any(|d| !d.verified && d.subkey.as_deref() == Some(fingerprint))
}

/// The revocations of the subkey with this fingerprint that a revoker's key verified.
pub(super) fn verified_for<'a>(
    designated: &'a [Designated],
    fingerprint: &'a [u8],
) -> impl Iterator<Item = &'a Signature> {
    designated
        .iter()
        .filter(move |d| d.verified && d.subkey.as_deref() == Some(fingerprint))
        .map(|d| &d.signature)
}

//! Whether a key, or one of its subkeys, may be used at an instant: made, not expired, not revoked
//! (RFC 9580 sections 5.2.3.13 and 5.2.3.31), and what it is for (section 5.2.3.29).
//!
//! What a key says about itself is in its self-signatures, and the newest one wins. Every
//! signature here was already checked when the key was read, so this only decides what they
//! mean. Instants are whole seconds since the epoch, as OpenPGP counts them.

use pgp::composed::{SignedKeyDetails, SignedPublicKey, SignedPublicSubKey};
use pgp::packet::{KeyFlags, RevocationCode, Signature, SignatureType};
use pgp::types::KeyDetails as _;

/// What is wrong with a key at an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Problem {
    /// The key did not exist yet.
    NotYetValid,
    /// Its expiration time had passed.
    Expired,
    /// A revocation signature on it holds.
    Revoked,
}

/// When a key was made, when it stops, and whether it was revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Standing {
    created: u64,
    expires: Option<u64>,
    /// Each revocation: when it was made, and whether it is hard — a key revoked as compromised
    /// or for no reason is not to be trusted for anything it ever signed, while one marked
    /// superseded or retired only stops being used from then on (RFC 9580 section 5.2.3.31).
    revocations: Vec<(u64, bool)>,
}

impl Standing {
    /// What is wrong with the key at `at`, whole seconds since the epoch: `None` when it may be
    /// used.
    pub fn problem(&self, at: u64) -> Option<Problem> {
        if self
            .revocations
            .iter()
            .any(|&(made, hard)| hard || at >= made)
        {
            return Some(Problem::Revoked);
        }
        if at < self.created {
            return Some(Problem::NotYetValid);
        }
        if self.expires.is_some_and(|end| at >= end) {
            return Some(Problem::Expired);
        }
        None
    }

    /// When the key stops being valid, if it does, in seconds since the epoch.
    pub fn expires(&self) -> Option<u64> {
        self.expires
    }

    /// Whether a revocation signature on it holds, whenever it was made.
    pub fn is_revoked(&self) -> bool {
        !self.revocations.is_empty()
    }
}

/// The newest of `signatures`: the one that says what the key is now.
pub(super) fn newest<'a>(
    signatures: impl IntoIterator<Item = &'a Signature>,
) -> Option<&'a Signature> {
    signatures
        .into_iter()
        .max_by_key(|sig| sig.created().map_or(0, |at| at.as_secs()))
}

/// Every self-signature that says something about the primary key itself.
fn self_signatures(details: &SignedKeyDetails) -> impl Iterator<Item = &Signature> {
    details
        .direct_signatures
        .iter()
        .chain(details.users.iter().flat_map(|user| user.signatures.iter()))
}

fn revocations<'a>(signatures: impl IntoIterator<Item = &'a Signature>) -> Vec<(u64, bool)> {
    signatures
        .into_iter()
        .map(|sig| {
            let soft = matches!(
                sig.revocation_reason_code(),
                Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired)
            );
            (sig.created().map_or(0, |at| u64::from(at.as_secs())), !soft)
        })
        .collect()
}

/// The expiry its newest binding sets: `created` plus the key expiration time, none when that
/// is absent or zero (RFC 9580 section 5.2.3.13).
fn expiry(newest: Option<&Signature>, created: u64) -> Option<u64> {
    let secs = newest?.key_expiration_time()?.as_secs()?;
    Some(created.saturating_add(u64::from(secs)))
}

/// The standing of the primary key of `key`.
pub(super) fn primary(key: &SignedPublicKey) -> Standing {
    let created = u64::from(key.primary_key.created_at().as_secs());
    Standing {
        created,
        expires: expiry(newest(self_signatures(&key.details)), created),
        revocations: revocations(&key.details.revocation_signatures),
    }
}

/// The standing of `sub`: its newest binding sets its expiry, and a subkey revocation ends it.
pub(super) fn subkey(sub: &SignedPublicSubKey) -> Standing {
    let created = u64::from(sub.key.created_at().as_secs());
    let binding = newest(
        sub.signatures
            .iter()
            .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding)),
    );
    Standing {
        created,
        expires: expiry(binding, created),
        revocations: revocations(
            sub.signatures
                .iter()
                .filter(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation)),
        ),
    }
}

/// What the primary key is for, by the newest self-signature that states it.
pub(super) fn primary_flags(details: &SignedKeyDetails) -> KeyFlags {
    newest(self_signatures(details).filter(|sig| sig.key_flags() != KeyFlags::default()))
        .map(Signature::key_flags)
        .unwrap_or_default()
}

/// What a subkey is for, by its newest binding.
pub(super) fn subkey_flags(sub: &SignedPublicSubKey) -> KeyFlags {
    newest(
        sub.signatures
            .iter()
            .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding)),
    )
    .map(Signature::key_flags)
    .unwrap_or_default()
}

/// Whether the primary key may sign: its flags say so, or it states none and its algorithm can.
pub(super) fn primary_signs(details: &SignedKeyDetails, algorithm_signs: bool) -> bool {
    let flags = primary_flags(details);
    if flags == KeyFlags::default() {
        algorithm_signs
    } else {
        flags.sign()
    }
}

/// Whether a subkey may sign: as [`primary_signs`], by its binding.
pub(super) fn subkey_signs(sub: &SignedPublicSubKey) -> bool {
    let flags = subkey_flags(sub);
    if flags == KeyFlags::default() {
        sub.key.algorithm().can_sign()
    } else {
        flags.sign()
    }
}

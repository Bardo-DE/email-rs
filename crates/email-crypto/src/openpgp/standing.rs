//! Whether a key, or one of its subkeys, may be used at an instant: made, not expired, not revoked
//! (RFC 9580 sections 5.2.3.13 and 5.2.3.31), and what it is for (section 5.2.3.29).
//!
//! What a key says about itself is in its self-signatures, and the newest one wins. Every
//! signature here was already checked when the key was read, so this only decides what they
//! mean. Instants are whole seconds since the epoch, as OpenPGP counts them.
//!
//! A signing key is judged at the time its signature says it was made, and a key to encrypt to
//! at the reader's clock: see [`Standing::problem_when_signed`] and
//! [`Standing::problem_when_encrypting`].

use pgp::composed::{SignedKeyDetails, SignedPublicKey, SignedPublicSubKey};
use pgp::packet::{Features, KeyFlags, RevocationCode, Signature, SignatureType};
use pgp::types::{KeyDetails as _, KeyVersion, SignedUser};

/// What is wrong with a key for a use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Problem {
    /// The key did not exist yet.
    NotYetValid,
    /// Its expiration time had passed.
    Expired,
    /// A revocation signature on it holds: for a signature, a hard one, or a soft one made at or
    /// before the signature's time.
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
    /// What is wrong with the key as the maker of a signature created at `at`, whole seconds
    /// since the epoch: `None` when the signature stands.
    ///
    /// The key is judged at the signature's own time, not at the reader's: a key that has since
    /// expired, or was since retired or superseded, still made a good signature while it was
    /// valid. A hard revocation holds at every time, since it says the key was never to be
    /// trusted (RFC 9580 section 5.2.3.31).
    pub fn problem_when_signed(&self, at: u64) -> Option<Problem> {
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

    /// What is wrong with the key as one to encrypt to at `now`, whole seconds since the epoch:
    /// `None` when it may be encrypted to.
    ///
    /// Any revocation refuses, soft or hard, made at any time: a key that was superseded or
    /// retired is one its owner no longer reads mail with.
    pub fn problem_when_encrypting(&self, now: u64) -> Option<Problem> {
        if !self.revocations.is_empty() {
            return Some(Problem::Revoked);
        }
        if now < self.created {
            return Some(Problem::NotYetValid);
        }
        if self.expires.is_some_and(|end| now >= end) {
            return Some(Problem::Expired);
        }
        None
    }

    /// Whether the key's expiration time had passed at `now`, whole seconds since the epoch.
    pub fn expired_at(&self, now: u64) -> bool {
        self.expires.is_some_and(|end| now >= end)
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
///
/// `designated` are the key revocations of its designated revokers that a held key verified: they
/// count as its own do.
pub(super) fn primary<'a>(
    key: &'a SignedPublicKey,
    designated: impl Iterator<Item = &'a Signature>,
) -> Standing {
    let created = u64::from(key.primary_key.created_at().as_secs());
    Standing {
        created,
        expires: expiry(newest(self_signatures(&key.details)), created),
        revocations: revocations(key.details.revocation_signatures.iter().chain(designated)),
    }
}

/// The standing of `sub`: its newest binding sets its expiry, and a subkey revocation ends it.
///
/// `designated` are the subkey revocations of its designated revokers that a held key verified.
pub(super) fn subkey<'a>(
    sub: &'a SignedPublicSubKey,
    designated: impl Iterator<Item = &'a Signature>,
) -> Standing {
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
                .filter(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
                .chain(designated),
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

/// Whether a subkey that signs has proved it agrees to be the primary key's: its newest binding
/// carries a primary key binding signature (type 0x19, RFC 9580 section 5.2.1) made by the subkey
/// over the primary key and itself, and that signature verifies.
///
/// rPGP checks this only for a binding that sets the sign flag, so a key bound with no flags
/// at all, which this crate takes to be a signer by its algorithm, would otherwise let a primary
/// key adopt any other key's material as its own subkey and have that key's signatures read as
/// its own.
pub(super) fn backsigned(primary: &SignedPublicKey, sub: &SignedPublicSubKey) -> bool {
    newest(
        sub.signatures
            .iter()
            .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding)),
    )
    .and_then(Signature::embedded_signature)
    .is_some_and(|back| {
        back.verify_primary_key_binding(&sub.key, &primary.primary_key)
            .is_ok()
    })
}

/// Whether a user id still stands by its own certifications: the newest certification
/// (0x10 to 0x13) exists, no certification revocation (0x30) is as new, and, when `now` is given,
/// the certification's own signature expiration time has not passed. Every signature here was
/// made by the key itself: the others were dropped when the key was read.
pub(super) fn user_stands(user: &SignedUser, now: Option<u64>) -> bool {
    let made = |sig: &Signature| sig.created().map_or(0, |at| u64::from(at.as_secs()));
    let Some(certification) = newest(user.signatures.iter().filter(|sig| {
        matches!(
            sig.typ(),
            Some(
                SignatureType::CertGeneric
                    | SignatureType::CertPersona
                    | SignatureType::CertCasual
                    | SignatureType::CertPositive
            )
        )
    })) else {
        return false;
    };
    let revoked = user.signatures.iter().any(|sig| {
        sig.typ() == Some(SignatureType::CertRevocation) && made(sig) >= made(certification)
    });
    let expired = now.is_some_and(|now| {
        certification
            .signature_expiration_time()
            .and_then(|duration| duration.as_secs())
            .is_some_and(|secs| now >= made(certification).saturating_add(u64::from(secs)))
    });
    !revoked && !expired
}

/// Which encrypted-data packets a key's owner reads, by the Features its newest self-signature
/// states (RFC 9580 section 5.2.3.32).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reads {
    /// SEIPD version 1. Every version 4 key reads it; a version 6 key says so.
    pub v1: bool,
    /// SEIPD version 2. Every version 6 key reads it; a version 4 key says so.
    pub v2: bool,
}

pub(super) fn reads(key: &SignedPublicKey) -> Reads {
    let features = newest(self_signatures(&key.details).filter(|sig| sig.features().is_some()))
        .and_then(Signature::features);
    let v6 = key.primary_key.version() == KeyVersion::V6;
    Reads {
        v1: !v6 || features.is_some_and(Features::seipd_v1),
        v2: v6 || features.is_some_and(Features::seipd_v2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standing(expires: Option<u64>, revocations: &[(u64, bool)]) -> Standing {
        Standing {
            created: 100,
            expires,
            revocations: revocations.to_vec(),
        }
    }

    #[test]
    fn a_key_is_judged_for_a_signature_at_the_signatures_time() {
        // Made at 100, expires at 200.
        let expiring = standing(Some(200), &[]);
        assert_eq!(expiring.problem_when_signed(99), Some(Problem::NotYetValid));
        assert_eq!(expiring.problem_when_signed(150), None);
        assert_eq!(expiring.problem_when_signed(200), Some(Problem::Expired));
        // Soft revocation at 300: signatures before it stand, from it on they do not.
        let soft = standing(None, &[(300, false)]);
        assert_eq!(soft.problem_when_signed(299), None);
        assert_eq!(soft.problem_when_signed(300), Some(Problem::Revoked));
        // Hard revocation at 300: nothing it signed stands, before or after.
        let hard = standing(None, &[(300, true)]);
        assert_eq!(hard.problem_when_signed(150), Some(Problem::Revoked));
        assert_eq!(hard.problem_when_signed(400), Some(Problem::Revoked));
    }

    #[test]
    fn a_key_to_encrypt_to_is_judged_at_the_readers_clock_and_any_revocation_refuses() {
        assert_eq!(standing(None, &[]).problem_when_encrypting(150), None);
        assert_eq!(
            standing(None, &[]).problem_when_encrypting(99),
            Some(Problem::NotYetValid)
        );
        assert_eq!(
            standing(Some(200), &[]).problem_when_encrypting(200),
            Some(Problem::Expired)
        );
        for hard in [false, true] {
            // Even a revocation dated after `now` refuses.
            assert_eq!(
                standing(None, &[(300, hard)]).problem_when_encrypting(150),
                Some(Problem::Revoked),
                "hard: {hard}"
            );
        }
    }
}

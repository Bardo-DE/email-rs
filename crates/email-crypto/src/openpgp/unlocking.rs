//! What [`open`](fn@super::open) is given: the keys it may use, and the passphrases to try on them.

use super::{PublicKey, SecretKey};
use crate::Passphrase;
use std::time::SystemTime;

/// A secret key offered for signing or decryption, with the passphrase to try on it.
///
/// The passphrase is empty for a key that has none, and for one whose passphrase has not been
/// asked for yet — which [`open`](fn@super::open) reports as
/// [`Encryption::Locked`](super::Encryption::Locked). `Debug` prints the key's fingerprint and
/// nothing secret.
#[derive(Debug, Clone)]
pub struct Unlocking {
    key: SecretKey,
    passphrase: Passphrase,
}

impl Unlocking {
    /// `key`, to be unlocked with `passphrase`.
    pub fn new(key: SecretKey, passphrase: impl Into<Passphrase>) -> Unlocking {
        Unlocking {
            key,
            passphrase: passphrase.into(),
        }
    }

    /// The secret key.
    #[must_use]
    pub fn key(&self) -> &SecretKey {
        &self.key
    }

    /// The passphrase offered for it.
    #[must_use]
    pub fn passphrase(&self) -> &Passphrase {
        &self.passphrase
    }
}

/// The keys [`open`](fn@super::open) may use, and when it is.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Keys {
    /// Public keys to check signatures against.
    pub public: Vec<PublicKey>,
    /// The user's secret keys that the message is encrypted to, from
    /// [`recipients`](super::recipients).
    pub secret: Vec<Unlocking>,
    /// Now, as the caller's clock says: the instant a signature is judged at (it may not be from
    /// the future, nor past its own expiration time). The key that made it is judged at the
    /// signature's own creation time, which is the signer's claim: a key that has expired or
    /// been retired since still made a good signature before, and a key revoked as compromised
    /// made none.
    pub now: SystemTime,
    /// Whether to accept what the algorithm cutoffs refuse: SHA-1 signatures once `now` is past
    /// 2020. Off by default; a caller that opens an archive of old mail turns it on, knowing a
    /// forger can then choose SHA-1. MD5 and RIPEMD-160 stay refused. The same name and meaning
    /// as `smime::Keys::allow_deprecated`.
    pub allow_deprecated: bool,
}

impl Keys {
    /// `public` keys to check signatures against, `secret` keys to decrypt with, and `now`.
    /// Deprecated algorithms are refused; see [`Keys::with_allow_deprecated`].
    #[must_use]
    pub fn new(public: Vec<PublicKey>, secret: Vec<Unlocking>, now: SystemTime) -> Keys {
        Keys {
            public,
            secret,
            now,
            allow_deprecated: false,
        }
    }

    /// With [`allow_deprecated`](Keys::allow_deprecated) set.
    #[must_use]
    pub fn with_allow_deprecated(mut self, allow: bool) -> Keys {
        self.allow_deprecated = allow;
        self
    }
}

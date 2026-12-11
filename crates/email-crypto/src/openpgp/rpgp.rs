//! The seams to rPGP: its errors and its identifiers as this crate's.

use super::{Fingerprint, KeyId};
use crate::Error;
use pgp::crypto::hash::HashAlgorithm;

#[expect(
    clippy::needless_pass_by_value,
    reason = "the shape `map_err` hands an error to; the error is consumed into its text"
)]
pub(super) fn pgp_error(e: pgp::errors::Error) -> Error {
    Error::openpgp(e.to_string())
}

pub(super) fn convert_fingerprint(fp: &pgp::types::Fingerprint) -> Option<Fingerprint> {
    Fingerprint::try_from(fp.as_bytes()).ok()
}

pub(super) fn convert_key_id(id: &pgp::types::KeyId) -> KeyId {
    // A key id is eight bytes by construction; a shorter slice leaves the rest zero.
    let raw: &[u8] = id.as_ref();
    KeyId::from(std::array::from_fn::<u8, 8, _>(|at| {
        raw.get(at).copied().unwrap_or(0)
    }))
}

/// Hashes no signature of this crate's is accepted under, whatever the clock: MD5 and RIPEMD-160.
/// SHA-1 is refused after a cutoff, unless the caller allows it (see
/// [`Keys::allow_deprecated`](super::Keys::allow_deprecated)), and is the caller's choice for old
/// mail, so it is not here.
pub(super) fn is_refused_hash(hash: HashAlgorithm) -> bool {
    matches!(hash, HashAlgorithm::Md5 | HashAlgorithm::Ripemd160)
}

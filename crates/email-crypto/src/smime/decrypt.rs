//! Encryption opened: enveloped and auth-enveloped data decrypted with the user's key, and the
//! content algorithms refused or read.

use super::asn1;
use super::open::{Keys, auth_enveloped, enveloped, ids};
use super::{Encryption, ObjectIdentifier, UnreadableReason};
use crate::Limits;
use crate::time::unix_secs;
use cms::content_info::ContentInfo;
use cms::enveloped_data::RecipientInfo;
use der::Encode;
use der::asn1::OctetString;
use spki::AlgorithmIdentifierOwned;
use std::ops::ControlFlow;
use zeroize::Zeroizing;

/// Why [`decrypt`] produced nothing: what the message is, or a limit it went past.
pub(super) enum Stop {
    Unreadable(Encryption),
    Limit(crate::Error),
}

impl From<Encryption> for Stop {
    fn from(encryption: Encryption) -> Stop {
        Stop::Unreadable(encryption)
    }
}

/// Enveloped or auth-enveloped data decrypted with whichever of the user's identities it names,
/// to at most [`Limits::max_output`] bytes.
pub(super) fn decrypt(
    info: &ContentInfo,
    keys: &Keys<'_>,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let plain = decrypt_content(info, keys, limits)?;
    limits.check_output(plain.len()).map_err(Stop::Limit)?;
    Ok(plain)
}

fn decrypt_content(
    info: &ContentInfo,
    keys: &Keys<'_>,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let unreadable = |why: UnreadableReason| Stop::Unreadable(Encryption::Unreadable { why });
    let (infos, content, auth) = if info.content_type == asn1::AUTH_ENVELOPED_DATA {
        let data = auth_enveloped(info, limits)
            .map_err(Stop::Limit)?
            .ok_or_else(|| unreadable(UnreadableReason::Envelope))?;
        let aad = match &data.auth_attrs {
            Some(attrs) => attrs
                .to_der()
                .map_err(|_| unreadable(UnreadableReason::AuthAttributes))?,
            None => Vec::new(),
        };
        (
            data.recip_infos,
            data.auth_encrypted_content_info,
            Some((data.mac.as_bytes().to_vec(), aad)),
        )
    } else {
        let data = enveloped(info, limits)
            .map_err(Stop::Limit)?
            .ok_or_else(|| unreadable(UnreadableReason::Envelope))?;
        (data.recip_infos, data.encrypted_content, None)
    };
    let to = ids(&infos);
    let key_len = content_key_len(&content.content_enc_alg);
    let (content, auth) = (&content, auth.as_ref());
    // Every key the message is wrapped for that an identity given holds, in the message's order.
    // A key that does not unwrap is replaced by a stand-in (implicit rejection, see
    // `PrivateKey::unwrap_key`) and the content is decrypted with it all the same, so a key that
    // unwrapped and one that did not take one path to one reason. So the first whose content
    // decrypts is used, and when none does, the last one's reason is the answer. With several
    // matching recipients the order of the tries is not secret: it is the message's own.
    match infos
        .0
        .iter()
        .zip(&to)
        .filter_map(|(info, id)| match info {
            RecipientInfo::Ktri(ktri) => Some((ktri, id)),
            _ => None,
        })
        .flat_map(|(ktri, id)| {
            keys.identities
                .iter()
                .filter(move |identity| id.identifies(identity.cert()))
                .map(move |identity| {
                    let cek = identity.key().unwrap_key(
                        &ktri.key_enc_alg,
                        ktri.enc_key.as_bytes(),
                        key_len,
                    )?;
                    let ciphertext = content
                        .encrypted_content
                        .as_ref()
                        .map(OctetString::as_bytes)
                        .ok_or(UnreadableReason::NoContent)?;
                    content_decrypt(&content.content_enc_alg, &cek, ciphertext, auth, keys)
                })
        })
        .try_fold(None, |_, attempt| match attempt {
            Ok(plain) => ControlFlow::Break(plain),
            Err(why) => ControlFlow::Continue(Some(why)),
        }) {
        ControlFlow::Break(plain) => Ok(plain),
        ControlFlow::Continue(Some(why)) => Err(unreadable(why)),
        ControlFlow::Continue(None) => Err(Encryption::CannotDecrypt { to }.into()),
    }
}

/// The size of the key `algorithm` takes, for the stand-in a key that does not unwrap is
/// replaced by. An algorithm not read here is refused by [`content_decrypt`] whatever the key is,
/// so its size is any.
fn content_key_len(algorithm: &AlgorithmIdentifierOwned) -> usize {
    match algorithm.oid {
        asn1::AES128_CBC | asn1::AES128_GCM => 16,
        asn1::AES192_CBC | asn1::AES192_GCM | asn1::DES_EDE3_CBC => 24,
        _ => 32,
    }
}

/// Every failure once the message key is in hand is one reason: which of the key size, the
/// padding or the tag it was must not be told (see [`UnreadableReason::Damaged`]).
fn damaged<E>(_: E) -> UnreadableReason {
    UnreadableReason::Damaged
}

/// When triple DES stops being read, as seconds after the epoch: 2024-01-01T00:00:00Z. NIST
/// disallowed it for encryption after 2023 (SP 800-131A rev. 2), so a message that uses it was
/// made by something that should not have.
///
/// Compared with the caller's clock and never with the message's `Date`, which the sender
/// writes. A caller that must read old mail says so in [`Keys::allow_deprecated`].
const TDES_CUTOFF: u64 = 1_704_067_200;

fn content_decrypt(
    algorithm: &AlgorithmIdentifierOwned,
    key: &[u8],
    ciphertext: &[u8],
    auth: Option<&(Vec<u8>, Vec<u8>)>,
    keys: &Keys<'_>,
) -> Result<Zeroizing<Vec<u8>>, UnreadableReason> {
    use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    // Authenticated-enveloped data (RFC 5083) holds authenticated encryption only: CBC under it
    // has no tag, and would be reported as authenticated.
    if auth.is_some()
        && matches!(
            algorithm.oid,
            asn1::AES128_CBC | asn1::AES192_CBC | asn1::AES256_CBC | asn1::DES_EDE3_CBC
        )
    {
        return Err(UnreadableReason::CbcInAuthenticatedData);
    }
    let iv = || -> Result<Vec<u8>, UnreadableReason> {
        algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<OctetString>().ok())
            .map(|o| o.as_bytes().to_vec())
            .ok_or(UnreadableReason::NoInitialisationVector)
    };
    macro_rules! cbc {
        ($cipher:ty) => {
            cbc::Decryptor::<$cipher>::new_from_slices(key, &iv()?)
                .map_err(damaged)?
                .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map(Zeroizing::new)
                .map_err(damaged)
        };
    }
    match algorithm.oid {
        asn1::AES128_CBC => cbc!(aes::Aes128),
        asn1::AES192_CBC => cbc!(aes::Aes192),
        asn1::AES256_CBC => cbc!(aes::Aes256),
        asn1::DES_EDE3_CBC => {
            if !keys.allow_deprecated && unix_secs(keys.now) >= TDES_CUTOFF {
                return Err(UnreadableReason::TripleDes);
            }
            cbc!(des::TdesEde3)
        }
        asn1::AES128_GCM | asn1::AES192_GCM | asn1::AES256_GCM => {
            let (mac, aad) = auth.ok_or(UnreadableReason::GcmOutsideAuthenticatedData)?;
            gcm(algorithm, key, ciphertext, mac, aad)
        }
        other => Err(UnreadableReason::ContentAlgorithm {
            algorithm: ObjectIdentifier::of(&other),
        }),
    }
}

/// AES-GCM (RFC 5084): the ciphertext and its tag checked together.
fn gcm(
    algorithm: &AlgorithmIdentifierOwned,
    key: &[u8],
    ciphertext: &[u8],
    mac: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, UnreadableReason> {
    use aes_gcm::aead::consts::{U12, U16};
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{AesGcm, Nonce};
    let params = algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<asn1::GcmParameters>().ok())
        .ok_or(UnreadableReason::GcmParameters)?;
    if params.nonce.as_bytes().len() != 12 {
        return Err(UnreadableReason::GcmNonce);
    }
    if usize::from(params.icv_len) != mac.len() {
        return Err(UnreadableReason::GcmTagMismatch);
    }
    let nonce = Nonce::<U12>::from_slice(params.nonce.as_bytes());
    let sealed = [ciphertext, mac].concat();
    let payload = Payload { msg: &sealed, aad };
    macro_rules! open {
        ($cipher:ty, $tag:ty) => {
            AesGcm::<$cipher, U12, $tag>::new_from_slice(key)
                .map_err(damaged)?
                .decrypt(nonce, payload)
                .map(Zeroizing::new)
                .map_err(damaged)
        };
    }
    match (algorithm.oid, mac.len()) {
        (asn1::AES128_GCM, 16) => open!(aes::Aes128, U16),
        (asn1::AES192_GCM, 16) => open!(aes::Aes192, U16),
        (asn1::AES256_GCM, 16) => open!(aes::Aes256, U16),
        (asn1::AES128_GCM, 12) => open!(aes::Aes128, U12),
        (asn1::AES192_GCM, 12) => open!(aes::Aes192, U12),
        (asn1::AES256_GCM, 12) => open!(aes::Aes256, U12),
        _ => Err(UnreadableReason::GcmTagLength),
    }
}

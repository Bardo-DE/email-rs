//! What a key's own statements do to a message: revocation (soft and hard), expiry of a key and
//! of a subkey, the packet that has no integrity protection, and the bounds on an RSA key.
//!
//! The keys come from [`generate`] and rPGP's builders, and the statements a generated key does
//! not make (a revocation, an expiration time) are signed here by the key itself with rPGP's own
//! signature configuration, then read back through [`read_keys`] as any key is. Instants are
//! hours after the moment the keys are made: hour 0.

use super::{
    Encryption, Keys, Options, PublicKey, SecretKey, SignatureProblem, Transferable, Unlocking,
    UnreadableReason, Verification, encrypt, generate, open, read_keys, sign,
};
use crate::time::unix_secs;
use crate::{ErrorKind, Limit, Limits, Recipient};
use mail_parser::MessageParser;
use pgp::bytes::Bytes;
use pgp::composed::{
    EncryptionCaps, KeyType, MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey,
    SubkeyParamsBuilder,
};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    KeyFlags, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
use pgp::ser::Serialize as _;
use pgp::types::{ExpirationDuration, KeyDetails as _, Password, Timestamp};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::time::{Duration, SystemTime};

const HOUR: u64 = 3_600;

/// Far in the future, so a statement dated then is the newest one a key makes.
const NEWEST: Timestamp = Timestamp::from_secs(4_000_000_000);

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

/// The moment the keys of these tests are made: seconds since the epoch, in September 2026.
const MADE: u64 = 1_790_000_000;

/// `hours` after the moment the keys of these tests are made.
fn at(hours: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(MADE + hours * HOUR)
}

fn stamp(hours: u64) -> Timestamp {
    Timestamp::from_secs(u32::try_from(unix_secs(at(hours))).unwrap())
}

fn key() -> SecretKey {
    generate("Ann <ann@example.test>", at(0), &mut rng(1)).unwrap()
}

fn message() -> Vec<u8> {
    b"From: Ann <ann@example.test>\r\nTo: bea@example.test\r\nSubject: Hi\r\n\
      Date: Thu, 24 Sep 2026 17:00:00 +0000\r\nMessage-ID: <built@example.test>\r\n\
      MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
      Content-Transfer-Encoding: 7bit\r\n\r\nHello\r\n"
        .to_vec()
}

/// `secret`'s signature over [`message`], made at hour `hours`.
fn signed_at(secret: &SecretKey, hours: u64) -> Vec<u8> {
    sign(
        &message(),
        &Unlocking::new(secret.clone(), ""),
        at(hours),
        &Options::default(),
        &mut rng(5),
    )
    .unwrap()
}

/// What opening `raw` with only `public` to check it against says, at hour `now`.
fn verdict(raw: &[u8], public: PublicKey, now: u64) -> Verification {
    let parsed = MessageParser::new().parse(raw).unwrap();
    let keys = Keys::new(vec![public], Vec::new(), at(now));
    open(parsed.root(), &keys, &Limits::default())
        .unwrap()
        .unwrap()
        .verification
}

fn is_good(verification: &Verification) -> bool {
    matches!(verification, Verification::Good { .. })
}

fn is_revoked(verification: &Verification) -> bool {
    matches!(
        verification,
        Verification::Invalid {
            problem: SignatureProblem::KeyRevoked,
            ..
        }
    )
}

/// A signature of `typ` made by `secret`'s primary key at `when`, carrying `extra` as hashed
/// subpackets: over the whole key, or over its first subkey when `over_subkey`.
fn self_signature(
    secret: &SecretKey,
    public: &SignedPublicKey,
    typ: SignatureType,
    when: Timestamp,
    extra: Vec<SubpacketData>,
    over_subkey: bool,
) -> Signature {
    let primary = &secret.inner.primary_key;
    let mut config = SignatureConfig::from_key(&mut rng(9), primary, typ).unwrap();
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(when),
        SubpacketData::IssuerFingerprint(primary.fingerprint()),
    ]
    .into_iter()
    .chain(extra)
    .map(|data| Subpacket::regular(data).unwrap())
    .collect();
    config.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id())).unwrap()];
    let no_password = Password::empty();
    let signed = if over_subkey {
        config.sign_subkey_binding(
            primary,
            &public.primary_key,
            &no_password,
            &public.public_subkeys[0].key,
        )
    } else {
        config.sign_key(primary, &no_password, &public.primary_key)
    };
    signed.unwrap()
}

/// `public` read back as any key is, so what a test added is checked like the rest.
fn read_back(public: &SignedPublicKey) -> PublicKey {
    PublicKey::from_bytes(&public.to_bytes().unwrap(), &Limits::default()).unwrap()
}

/// The reason subpacket of a revocation, none for a revocation that gives none.
fn reason(code: Option<RevocationCode>) -> Vec<SubpacketData> {
    code.map(|code| SubpacketData::RevocationReason(code, Bytes::new()))
        .into_iter()
        .collect()
}

/// `secret`'s public key, its primary key revoked at hour `when` for `code`.
fn revoked(secret: &SecretKey, code: Option<RevocationCode>, when: u64) -> PublicKey {
    let mut public = secret.inner.to_public_key();
    let revocation = self_signature(
        secret,
        &public,
        SignatureType::KeyRevocation,
        stamp(when),
        reason(code),
        false,
    );
    public.details.revocation_signatures.push(revocation);
    read_back(&public)
}

/// `secret`'s public key, its encryption subkey revoked at hour `when` for `code`.
fn subkey_revoked(secret: &SecretKey, code: Option<RevocationCode>, when: u64) -> PublicKey {
    let mut public = secret.inner.to_public_key();
    let revocation = self_signature(
        secret,
        &public,
        SignatureType::SubkeyRevocation,
        stamp(when),
        reason(code),
        true,
    );
    public.public_subkeys[0].signatures.push(revocation);
    read_back(&public)
}

fn lifetime(hours: u64) -> SubpacketData {
    SubpacketData::KeyExpirationTime(
        ExpirationDuration::try_from(Duration::from_secs(hours * HOUR)).unwrap(),
    )
}

/// `secret`'s public key, its primary key expiring `hours` after it was made.
fn expiring(secret: &SecretKey, hours: u64) -> PublicKey {
    let mut public = secret.inner.to_public_key();
    let statement = self_signature(
        secret,
        &public,
        SignatureType::Key,
        NEWEST,
        vec![lifetime(hours)],
        false,
    );
    public.details.direct_signatures.push(statement);
    read_back(&public)
}

/// `secret`'s public key, its encryption subkey expiring `hours` after it was made.
fn subkey_expiring(secret: &SecretKey, hours: u64) -> PublicKey {
    let mut public = secret.inner.to_public_key();
    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    flags.set_encrypt_storage(true);
    let binding = self_signature(
        secret,
        &public,
        SignatureType::SubkeyBinding,
        NEWEST,
        vec![SubpacketData::KeyFlags(flags), lifetime(hours)],
        true,
    );
    public.public_subkeys[0].signatures.push(binding);
    read_back(&public)
}

/// Whether `public` can be encrypted to at hour `now`, as [`encrypt`] says.
fn encrypts(public: &PublicKey, now: u64) -> Result<(), ErrorKind> {
    encrypt(
        &message(),
        std::slice::from_ref(public),
        at(now),
        &Options::default(),
        &mut rng(6),
    )
    .map(|_| ())
    .map_err(|error| error.kind())
}

const SOFT: [RevocationCode; 2] = [RevocationCode::KeySuperseded, RevocationCode::KeyRetired];

#[test]
fn a_signature_made_before_a_soft_revocation_stands_and_one_made_at_or_after_it_does_not() {
    let secret = key();
    for code in SOFT {
        let public = revoked(&secret, Some(code), 10);
        assert!(public.is_revoked());
        // Made at hour 5, read at hour 20 and at hour 6, before the revocation was made.
        let before = signed_at(&secret, 5);
        assert!(
            is_good(&verdict(&before, public.clone(), 20)),
            "{code:?} after"
        );
        assert!(
            is_good(&verdict(&before, public.clone(), 6)),
            "{code:?} before"
        );
        // Made at or after the revocation: not accepted, however early it is read.
        for hours in [10, 15] {
            let after = signed_at(&secret, hours);
            let found = verdict(&after, public.clone(), 20);
            assert!(is_revoked(&found), "{code:?} signed at {hours}: {found:?}");
        }
    }
}

#[test]
fn a_hard_revocation_voids_every_signature_the_key_made() {
    let secret = key();
    let hard = [
        Some(RevocationCode::KeyCompromised),
        Some(RevocationCode::NoReason),
        Some(RevocationCode::Other(0x7f)),
        None,
    ];
    for code in hard {
        let public = revoked(&secret, code, 10);
        for hours in [5, 15] {
            let signed = signed_at(&secret, hours);
            let found = verdict(&signed, public.clone(), 20);
            assert!(is_revoked(&found), "{code:?} signed at {hours}: {found:?}");
        }
    }
}

#[test]
fn a_signature_made_before_the_key_expired_stands_and_one_made_after_does_not() {
    let secret = key();
    let public = expiring(&secret, 10);
    assert_eq!(
        public.expires_at(),
        Some(at(10)),
        "the lifetime is counted from the key's creation"
    );
    let before = signed_at(&secret, 5);
    assert!(
        is_good(&verdict(&before, public.clone(), 20)),
        "expired since"
    );
    assert!(is_good(&verdict(&before, public.clone(), 5)));
    for hours in [10, 12] {
        let after = signed_at(&secret, hours);
        assert!(
            matches!(
                verdict(&after, public.clone(), 20),
                Verification::Invalid {
                    problem: SignatureProblem::KeyExpired,
                    ..
                }
            ),
            "signed at {hours}"
        );
    }
}

#[test]
fn a_key_with_a_revocation_is_not_encrypted_to_whenever_it_was_made() {
    let secret = key();
    assert_eq!(encrypts(&secret.public(), 5), Ok(()));
    for code in [
        Some(RevocationCode::KeySuperseded),
        Some(RevocationCode::KeyRetired),
        Some(RevocationCode::KeyCompromised),
        None,
    ] {
        let public = revoked(&secret, code, 10);
        for now in [5, 20] {
            assert!(!public.can_encrypt_at(at(now)), "{code:?} at {now}");
            assert_eq!(
                encrypts(&public, now),
                Err(ErrorKind::CannotEncryptTo {
                    recipient: Recipient::OpenPgp(public.fingerprint())
                }),
                "{code:?} at {now}"
            );
        }
    }
}

#[test]
fn a_subkey_is_encrypted_to_only_until_it_expires_or_is_revoked() {
    let secret = key();
    let refused = |public: &PublicKey| -> Result<(), ErrorKind> {
        Err(ErrorKind::CannotEncryptTo {
            recipient: Recipient::OpenPgp(public.fingerprint()),
        })
    };

    let expiring = subkey_expiring(&secret, 10);
    assert_eq!(encrypts(&expiring, 5), Ok(()));
    assert!(expiring.can_encrypt_at(at(5)));
    assert_eq!(encrypts(&expiring, 20), refused(&expiring));
    assert!(!expiring.can_encrypt_at(at(20)));

    for code in [Some(RevocationCode::KeyRetired), None] {
        let revoked = subkey_revoked(&secret, code, 10);
        for now in [5, 20] {
            assert_eq!(
                encrypts(&revoked, now),
                refused(&revoked),
                "{code:?} at {now}"
            );
        }
    }
    // A revoked primary key takes its subkeys with it.
    assert!(!revoked(&secret, None, 10).can_encrypt_at(at(5)));
}

/// The first packet of `bytes` ends where? Its header is the new format (RFC 9580 section 4.2.1)
/// with a length of one or two octets.
fn first_packet_end(bytes: &[u8]) -> usize {
    assert_eq!(bytes[0] & 0xC0, 0xC0, "a new-format packet header");
    match bytes[1] {
        short @ 0..=191 => 2 + usize::from(short),
        high @ 192..=223 => 3 + ((usize::from(high) - 192) << 8) + usize::from(bytes[2]) + 192,
        other => panic!("a packet length of {other}"),
    }
}

/// `payload` as the second part of a PGP/MIME message (RFC 3156 section 4).
fn pgp_mime(payload: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(payload);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(76)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "From: ann@example.test\r\nTo: bob@example.test\r\nSubject: Hi\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/encrypted; \
         protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n\
         --b\r\nContent-Type: application/octet-stream\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
        lines.join("\r\n")
    )
    .into_bytes()
}

fn opened_by(secret: &SecretKey, raw: &[u8]) -> Encryption {
    let parsed = MessageParser::new().parse(raw).unwrap();
    let keys = Keys::new(Vec::new(), vec![Unlocking::new(secret.clone(), "")], at(0));
    open(parsed.root(), &keys, &Limits::default())
        .unwrap()
        .unwrap()
        .encryption
}

/// RFC 9580 section 5.7: the symmetrically encrypted data packet (tag 9) has no integrity
/// protection and is not decrypted. rPGP cannot write one, so the packet of an integrity-protected
/// message (tag 18) is given the other tag, which leaves the packet's framing as it was: a
/// message that rPGP reads as encrypted with SED, to a key that is held, and which is refused
/// before any of it is decrypted.
#[test]
fn a_symmetrically_encrypted_data_packet_is_refused_and_an_integrity_protected_one_opens() {
    let bob = generate("Bob <bob@example.test>", at(0), &mut rng(2)).unwrap();
    let mut builder =
        MessageBuilder::from_bytes("", b"Content-Type: text/plain\r\n\r\nSecret\r\n".to_vec())
            .seipd_v1(&mut rng(3), SymmetricKeyAlgorithm::AES256);
    builder
        .encrypt_to_key(&mut rng(4), &bob.public().inner.public_subkeys[0])
        .unwrap();
    let protected = builder.to_vec(rng(5)).unwrap();

    let (session_keys, data) = protected.split_at(first_packet_end(&protected));
    assert_eq!(data[0], 0xC0 | 18, "the packet is SEIPD");
    let unprotected = [session_keys, &[0xC0 | 9], &data[1..]].concat();

    assert_eq!(
        opened_by(&bob, &pgp_mime(&protected)),
        Encryption::Decrypted
    );
    assert_eq!(
        opened_by(&bob, &pgp_mime(&unprotected)),
        Encryption::Unreadable {
            why: UnreadableReason::Decryption
        }
    );
}

/// A secret key with a 2048-bit RSA primary key, or, when `in_subkey`, an Ed25519 primary key with
/// a 2048-bit RSA subkey.
fn rsa_key(in_subkey: bool) -> pgp::composed::SignedSecretKey {
    // rPGP's builder is `&mut self` all the way: each step is a call on it.
    let mut primary = SecretKeyParamsBuilder::default();
    primary
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Rae <rae@example.test>".to_owned())
        .created_at(stamp(0));
    let params = if in_subkey {
        primary
            .key_type(KeyType::Ed25519Legacy)
            .subkeys(vec![
                SubkeyParamsBuilder::default()
                    .key_type(KeyType::Rsa(2048))
                    .can_encrypt(EncryptionCaps::All)
                    .created_at(stamp(0))
                    .build()
                    .unwrap(),
            ])
            .build()
    } else {
        primary.key_type(KeyType::Rsa(2048)).build()
    };
    params.unwrap().generate(rng(7)).unwrap()
}

/// [`Limits::rsa_bits`] binds an OpenPGP key's primary key and subkeys as it binds an S/MIME
/// key: when it is read, and when it is handed to [`open`].
#[test]
fn an_rsa_key_outside_the_allowed_sizes_is_refused_as_an_smime_one_is() {
    let refused = ErrorKind::LimitExceeded(Limit::RsaBits);
    let too_small = Limits::default().with_rsa_bits(4096, 8192);
    let too_large = Limits::default().with_rsa_bits(1024, 1536);
    let raw = message();
    let parsed = MessageParser::new().parse(&raw).unwrap();
    for in_subkey in [false, true] {
        let secret = rsa_key(in_subkey);
        let public_bytes = secret.to_public_key().to_bytes().unwrap();
        let secret_bytes = secret.to_bytes().unwrap();
        for bytes in [&public_bytes, &secret_bytes] {
            assert!(read_keys(bytes, &Limits::default()).is_ok());
            for limits in [&too_small, &too_large] {
                let error = read_keys(bytes, limits).unwrap_err();
                assert_eq!(error.kind(), refused, "subkey: {in_subkey}");
            }
        }

        // The same key handed in to verify or decrypt with, read under looser limits.
        let Some(Transferable::Public(public)) = read_keys(&public_bytes, &Limits::default())
            .unwrap()
            .into_iter()
            .next()
        else {
            panic!("a public key");
        };
        let Some(Transferable::Secret(own)) = read_keys(&secret_bytes, &Limits::default())
            .unwrap()
            .into_iter()
            .next()
        else {
            panic!("a secret key");
        };
        let verifying = Keys::new(vec![(*public).clone()], Vec::new(), at(0));
        let decrypting = Keys::new(Vec::new(), vec![Unlocking::new(*own, "")], at(0));
        for keys in [&verifying, &decrypting] {
            assert!(open(parsed.root(), keys, &Limits::default()).is_ok());
            for limits in [&too_small, &too_large] {
                let error = open(parsed.root(), keys, limits).unwrap_err();
                assert_eq!(error.kind(), refused, "subkey: {in_subkey}");
            }
        }
    }
}

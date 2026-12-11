//! What a key's own statements do to a message: revocation (soft and hard), expiry of a key and
//! of a subkey, the packet that has no integrity protection, and the bounds on an RSA key.
//!
//! The keys come from [`generate`] and rPGP's builders, and the statements a generated key does
//! not make (a revocation, an expiration time) are signed here by the key itself with rPGP's own
//! signature configuration, then read back through [`read_keys`] as any key is. Instants are
//! hours after the moment the keys are made: hour 0.

use super::autocrypt::{Header, PreferEncrypt};
use super::{
    Encryption, KeyStatus, Keys, Options, PublicKey, SecretKey, SignatureProblem, Transferable,
    Unlocking, UnreadableReason, Verification, encrypt, generate, open, read_keys, sign,
    sign_and_encrypt, wkd,
};
use crate::time::unix_secs;
use crate::{ErrorKind, Limit, Limits, Recipient};
use mail_parser::MessageParser;
use pgp::bytes::Bytes;
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, DetachedSignature, EncryptionCaps, Esk, KeyType, Message,
    MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
    SubkeyParamsBuilder, SubpacketConfig,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    KeyFlags, PublicSubkey, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket,
    SubpacketData,
};
use pgp::ser::Serialize as _;
use pgp::types::{
    ExpirationDuration, KeyDetails as _, KeyVersion, Password, PkeskVersion, RevocationKey,
    RevocationKeyClass, Tag, Timestamp,
};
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

// ---- The audit's findings: what a key and a message may be made to say.

/// `secret` as this crate reads a key back.
fn secret_from(inner: &SignedSecretKey) -> SecretKey {
    match read_keys(&inner.to_bytes().unwrap(), &Limits::default())
        .unwrap()
        .into_iter()
        .next()
    {
        Some(Transferable::Secret(secret)) => *secret,
        other => panic!("a secret key, got {other:?}"),
    }
}

/// The statement `secret` makes of itself that `reason` and `typ` say, at hour `when`.
fn statement(
    secret: &SecretKey,
    typ: SignatureType,
    when: u64,
    extra: Vec<SubpacketData>,
) -> Signature {
    let public = secret.inner.to_public_key();
    self_signature(secret, &public, typ, stamp(when), extra, false)
}

/// A key with a version 6 primary key that certifies and signs, and a version 6 X25519 subkey.
fn v6_key(seed: u64) -> SecretKey {
    let encrypting = SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::X25519)
        .can_encrypt(EncryptionCaps::All)
        .created_at(stamp(0))
        .build()
        .unwrap();
    let params = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Vera <vera@example.test>".to_owned())
        .created_at(stamp(0))
        .subkeys(vec![encrypting])
        .build()
        .unwrap();
    secret_from(&params.generate(rng(seed)).unwrap())
}

/// A 2048-bit RSA key, which signs with every hash.
fn rsa_secret() -> SecretKey {
    secret_from(&rsa_key(false))
}

/// A PGP/MIME `multipart/signed` message around `entity`, with `signature_part` after the head of
/// its signature part.
fn pgp_signed_mail(entity: &str, signature_part: &str) -> Vec<u8> {
    format!(
        "From: ann@example.test\r\nTo: bea@example.test\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/signed; micalg=pgp-sha256;\r\n \
         protocol=\"application/pgp-signature\"; boundary=\"b\"\r\n\r\n\
         --b\r\n{entity}\r\n--b\r\nContent-Type: application/pgp-signature\r\n\
         {signature_part}\r\n--b--\r\n"
    )
    .into_bytes()
}

const ENTITY: &str =
    "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nHello\r\n";

/// A detached signature of [`ENTITY`] by `secret`'s primary key with `hash`, made at hour `hours`.
fn detached_with(secret: &SecretKey, hash: HashAlgorithm, hours: u64) -> DetachedSignature {
    let key = &secret.inner.primary_key;
    let subpackets = SubpacketConfig::UserDefined {
        hashed: vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::SignatureCreationTime(stamp(hours))).unwrap(),
        ],
        unhashed: vec![
            Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id())).unwrap(),
        ],
    };
    DetachedSignature::sign_binary_data_with_subpackets(
        rng(1),
        key,
        &Password::empty(),
        hash,
        ENTITY.as_bytes(),
        subpackets,
    )
    .unwrap()
}

/// [`ENTITY`] signed by `secret` with `hash`, as a message.
fn signed_with_hash(secret: &SecretKey, hash: HashAlgorithm, hours: u64) -> Vec<u8> {
    let armored = detached_with(secret, hash, hours)
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    pgp_signed_mail(ENTITY, &format!("\r\n{armored}"))
}

fn verdict_with(raw: &[u8], keys: &Keys, limits: &Limits) -> Result<Verification, ErrorKind> {
    let parsed = MessageParser::new().parse(raw).unwrap();
    open(parsed.root(), keys, limits)
        .map(|opened| opened.unwrap().verification)
        .map_err(|error| error.kind())
}

#[test]
fn a_subkey_adopted_from_another_key_with_no_flags_does_not_sign_for_its_adopter() {
    let alice = key();
    let mallory = generate("Mallory <mallory@example.test>", at(0), &mut rng(2)).unwrap();
    // Alice's primary key material, as a subkey of Mallory's key, bound with no flags at all and no
    // back-signature: rPGP checks a back-signature only when the binding sets the sign flag.
    let primary = &alice.inner.primary_key;
    let adopted = PublicSubkey::new(
        KeyVersion::V4,
        primary.algorithm(),
        primary.created_at(),
        None,
        primary.public_params().clone(),
    )
    .unwrap();
    let mut public = mallory.inner.to_public_key();
    let binding = adopted
        .sign(
            rng(4),
            &mallory.inner.primary_key,
            &public.primary_key,
            &Password::empty(),
            KeyFlags::default(),
            None,
        )
        .unwrap();
    public
        .public_subkeys
        .push(SignedPublicSubKey::new(adopted, vec![binding]));
    let stolen = read_back(&public);

    // Alice's own signature, made by her primary key.
    let signed = signed_at(&alice, 5);
    assert!(is_good(&verdict(&signed, alice.public(), 6)), "the control");
    let found = verdict(&signed, stolen, 6);
    assert!(
        matches!(
            found,
            Verification::Invalid {
                problem: SignatureProblem::KeyCannotSign,
                ..
            }
        ),
        "{found:?}"
    );
}

#[test]
fn a_signing_subkey_with_its_back_signature_signs_and_verifies() {
    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .created_at(stamp(0))
        .build()
        .unwrap();
    let mut primary = SecretKeyParamsBuilder::default();
    let params = primary
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(false)
        .primary_user_id("Sue <sue@example.test>".to_owned())
        .created_at(stamp(0))
        .subkeys(vec![subkey])
        .build()
        .unwrap();
    let sue = secret_from(&params.generate(rng(11)).unwrap());
    let signed = signed_at(&sue, 5);
    assert!(is_good(&verdict(&signed, sue.public(), 6)));
}

#[test]
fn a_certification_or_revocation_by_another_key_does_not_stop_a_key_being_read() {
    let (alice, mallory) = (
        key(),
        generate("Mallory <m@example.test>", at(0), &mut rng(2)).unwrap(),
    );
    let mut public = alice.inner.to_public_key();
    // A third party's certification of Alice's user id, and revocations of her key and her subkey
    // that Mallory made: none of them is Alice's, and each would fail the check of her key.
    let certification = public.details.users[0]
        .id
        .sign_third_party(
            rng(3),
            &mallory.inner.primary_key,
            &Password::empty(),
            &public.primary_key,
            SignatureType::CertGeneric,
        )
        .unwrap();
    let key_revocation = self_signature(
        &mallory,
        &public,
        SignatureType::KeyRevocation,
        stamp(10),
        reason(None),
        false,
    );
    let subkey_revocation = self_signature(
        &mallory,
        &public,
        SignatureType::SubkeyRevocation,
        stamp(10),
        reason(None),
        true,
    );
    public.details.users[0]
        .signatures
        .extend(certification.signatures);
    public.details.revocation_signatures.push(key_revocation);
    public.public_subkeys[0].signatures.push(subkey_revocation);
    let read = read_back(&public);
    assert!(!read.is_revoked());
    assert!(read.can_encrypt_at(at(20)));
    assert_eq!(read.emails(), ["ann@example.test"]);
    assert!(is_good(&verdict(&signed_at(&alice, 5), read, 20)));
}

/// A direct key signature made by `forger` that says `target` made it: its issuer is `target`'s
/// primary key, and it does not verify.
fn forged_self_signature(forger: &SecretKey, target: &SignedPublicKey) -> Signature {
    let primary = &forger.inner.primary_key;
    let mut config = SignatureConfig::from_key(&mut rng(9), primary, SignatureType::Key).unwrap();
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(stamp(10)),
        SubpacketData::IssuerFingerprint(target.primary_key.fingerprint()),
    ]
    .into_iter()
    .map(|data| Subpacket::regular(data).unwrap())
    .collect();
    config.unhashed_subpackets = vec![
        Subpacket::regular(SubpacketData::IssuerKeyId(
            target.primary_key.legacy_key_id(),
        ))
        .unwrap(),
    ];
    config
        .sign_key(primary, &Password::empty(), &target.primary_key)
        .unwrap()
}

#[test]
fn a_forged_self_signature_is_dropped_and_does_not_make_the_key_unreadable() {
    let (alice, mallory) = (
        key(),
        generate("Mallory <m@example.test>", at(0), &mut rng(2)).unwrap(),
    );
    let mut public = alice.inner.to_public_key();
    let forged = forged_self_signature(&mallory, &public);
    public.details.direct_signatures.push(forged.clone());
    public.details.revocation_signatures.push(forged.clone());
    let read = read_back(&public);
    assert!(!read.is_revoked());
    assert_eq!(read.emails(), ["ann@example.test"]);
    assert!(read.can_encrypt_at(at(20)));
    // A user id vouched for only by a forgery is dropped, and a key with nothing valid is refused.
    let mut bare = public.clone();
    bare.details.users.clear();
    bare.details.direct_signatures = vec![forged];
    bare.details.user_attributes.clear();
    bare.details.revocation_signatures.clear();
    assert!(read_keys(&bare.to_bytes().unwrap(), &Limits::default()).is_err());
}

#[test]
fn a_key_with_more_than_max_items_signatures_of_its_own_is_refused() {
    let secret = key();
    let mut public = secret.inner.to_public_key();
    let flood: Vec<Signature> = (1..=101)
        .map(|hours| {
            self_signature(
                &secret,
                &public,
                SignatureType::Key,
                stamp(hours),
                Vec::new(),
                false,
            )
        })
        .collect();
    public.details.direct_signatures.extend(flood);
    let bytes = public.to_bytes().unwrap();
    assert_eq!(
        read_keys(&bytes, &Limits::default()).unwrap_err().kind(),
        ErrorKind::LimitExceeded(Limit::Items)
    );
    assert!(read_keys(&bytes, &Limits::default().with_max_items(200)).is_ok());
}

#[test]
fn a_message_with_more_than_max_signatures_signatures_is_refused() {
    let secret = key();
    let one = detached_with(&secret, HashAlgorithm::Sha256, 5);
    let many = |copies: usize| {
        use base64::Engine as _;
        let packets: Vec<u8> = (0..copies).flat_map(|_| one.to_bytes().unwrap()).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(packets);
        pgp_signed_mail(
            ENTITY,
            &format!("Content-Transfer-Encoding: base64\r\n\r\n{encoded}"),
        )
    };
    let keys = Keys::new(vec![secret.public()], Vec::new(), at(6));
    let limits = Limits::default();
    assert!(is_good(&verdict_with(&many(16), &keys, &limits).unwrap()));
    assert_eq!(
        verdict_with(&many(17), &keys, &limits),
        Err(ErrorKind::LimitExceeded(Limit::Signatures))
    );
}

#[test]
fn a_signature_with_a_weak_hash_is_not_accepted() {
    let secret = rsa_secret();
    let keys = Keys::new(vec![secret.public()], Vec::new(), at(6));
    let lenient = Keys::new(vec![secret.public()], Vec::new(), at(6)).with_allow_deprecated(true);
    let weak = |found: Result<Verification, ErrorKind>| {
        matches!(
            found,
            Ok(Verification::Invalid {
                problem: SignatureProblem::WeakHash,
                ..
            })
        )
    };
    let limits = Limits::default();
    let sha256 = signed_with_hash(&secret, HashAlgorithm::Sha256, 5);
    assert!(is_good(&verdict_with(&sha256, &keys, &limits).unwrap()));
    // SHA-1: refused past the cutoff, unless the caller says to read old mail.
    let sha1 = signed_with_hash(&secret, HashAlgorithm::Sha1, 5);
    assert!(weak(verdict_with(&sha1, &keys, &limits)));
    assert!(is_good(&verdict_with(&sha1, &lenient, &limits).unwrap()));
    // MD5 and RIPEMD-160: never.
    for hash in [HashAlgorithm::Md5, HashAlgorithm::Ripemd160] {
        let raw = signed_with_hash(&secret, hash, 5);
        assert!(weak(verdict_with(&raw, &keys, &limits)), "{hash:?}");
        assert!(
            weak(verdict_with(&raw, &lenient, &limits)),
            "{hash:?} allowed"
        );
    }
}

/// An encrypted-and-signed message from Ann whose own `From` is `inner_from`, with the outer
/// `From` made `swapped` after it was sealed (the outer header is nobody's to vouch for), and
/// opened by Bob.
fn from_swapped_after_sealing(inner_from: &str, swapped: &str) -> super::Opened {
    let (ann, bob) = (
        key(),
        generate("Bob <bob@example.test>", at(0), &mut rng(3)).unwrap(),
    );
    let text = String::from_utf8(message()).unwrap().replace(
        "From: Ann <ann@example.test>",
        &format!("From: {inner_from}"),
    );
    let sealed = sign_and_encrypt(
        text.as_bytes(),
        &Unlocking::new(ann.clone(), ""),
        &[bob.public(), ann.public()],
        at(0),
        &Options::default(),
        &mut rng(5),
    )
    .unwrap();
    let tampered = String::from_utf8(sealed).unwrap().replacen(
        &format!("From: {inner_from}"),
        &format!("From: {swapped}"),
        1,
    );
    let parsed = MessageParser::new().parse(tampered.as_bytes()).unwrap();
    let keys = Keys::new(vec![ann.public()], vec![Unlocking::new(bob, "")], at(0));
    open(parsed.root(), &keys, &Limits::default())
        .unwrap()
        .unwrap()
}

#[test]
fn an_inner_from_the_signer_does_not_name_does_not_replace_the_outer_one() {
    // Ann signs a message that claims to be from the CEO; the outer From is whatever a relay wrote.
    let opened = from_swapped_after_sealing("CEO <ceo@example.test>", "Relay <relay@example.test>");
    assert!(matches!(opened.verification, Verification::Good { .. }));
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(shown.contains("relay@example.test"), "{shown}");
    assert!(!shown.contains("ceo@example.test"), "{shown}");
    assert!(
        opened
            .protected_headers
            .iter()
            .any(|(name, value)| name == "From" && value.contains("ceo@example.test"))
    );
}

#[test]
fn an_inner_from_the_signer_names_replaces_the_outer_one() {
    let opened = from_swapped_after_sealing("Ann <ann@example.test>", "Relay <relay@example.test>");
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(shown.contains("ann@example.test"), "{shown}");
    assert!(!shown.contains("relay@example.test"), "{shown}");
}

#[test]
fn only_the_authors_fields_replace_the_outer_ones_under_a_good_signature() {
    let (ann, bob) = (
        key(),
        generate("Bob <bob@example.test>", at(0), &mut rng(3)).unwrap(),
    );
    let text = String::from_utf8(message())
        .unwrap()
        .replace(
            "Subject: Hi\r\n",
            "Subject: Hi\r\nAuthentication-Results: inner.test; dkim=pass\r\n\
             List-Unsubscribe: <mailto:inner@example.test>\r\n\
             References: <inner-ref@example.test>\r\n",
        )
        .replace("17:00:00", "17:00:01");
    let protected = [
        "From",
        "Date",
        "Authentication-Results",
        "List-Unsubscribe",
        "References",
    ];
    let sealed = sign_and_encrypt(
        text.as_bytes(),
        &Unlocking::new(ann.clone(), ""),
        &[bob.public(), ann.public()],
        at(0),
        &Options::default().with_protected_headers(&protected),
        &mut rng(5),
    )
    .unwrap();
    // What a relay wrote outside: each field is replaced once, the first occurrence being the outer.
    let tampered = String::from_utf8(sealed)
        .unwrap()
        .replacen(
            "Authentication-Results: inner.test",
            "Authentication-Results: outer.test",
            1,
        )
        .replacen(
            "<mailto:inner@example.test>",
            "<mailto:outer@example.test>",
            1,
        )
        .replacen("<inner-ref@example.test>", "<outer-ref@example.test>", 1)
        .replacen("17:00:01", "16:00:00", 1);
    let parsed = MessageParser::new().parse(tampered.as_bytes()).unwrap();
    let keys = Keys::new(vec![ann.public()], vec![Unlocking::new(bob, "")], at(0));
    let opened = open(parsed.root(), &keys, &Limits::default())
        .unwrap()
        .unwrap();
    assert!(matches!(opened.verification, Verification::Good { .. }));
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(
        shown.contains("Authentication-Results: outer.test"),
        "{shown}"
    );
    assert!(!shown.contains("inner.test"), "{shown}");
    assert!(shown.contains("mailto:outer@example.test"), "{shown}");
    assert!(!shown.contains("mailto:inner@example.test"), "{shown}");
    assert!(shown.contains("inner-ref@example.test"), "{shown}");
    assert!(
        shown.contains("17:00:01") && !shown.contains("16:00:00"),
        "{shown}"
    );
    assert!(
        opened
            .protected_headers
            .iter()
            .any(|(name, _)| name == "Authentication-Results")
    );
}

/// `plaintext` encrypted to `bob`'s subkey as an OpenPGP message, with nothing else in it.
fn encrypted_to(bob: &SecretKey, plaintext: &[u8]) -> Vec<u8> {
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng(3), SymmetricKeyAlgorithm::AES256);
    builder
        .encrypt_to_key(&mut rng(4), &bob.public().inner.public_subkeys[0])
        .unwrap();
    builder.to_vec(rng(5)).unwrap()
}

fn opened_with(bob: &SecretKey, raw: &[u8]) -> Option<super::Opened> {
    let parsed = MessageParser::new().parse(raw).unwrap();
    let keys = Keys::new(Vec::new(), vec![Unlocking::new(bob.clone(), "")], at(0));
    open(parsed.root(), &keys, &Limits::default()).unwrap()
}

#[test]
fn inner_header_fields_count_only_when_the_content_declares_protected_headers() {
    let bob = generate("Bob <bob@example.test>", at(0), &mut rng(2)).unwrap();
    let undeclared =
        b"From: Eve <eve@example.test>\r\nSubject: Inside\r\nContent-Type: text/plain\r\n\r\nbody\r\n";
    let declared = b"From: Eve <eve@example.test>\r\nSubject: Inside\r\n\
                     Content-Type: text/plain; protected-headers=\"v1\"\r\n\r\nbody\r\n";
    let opened = opened_with(&bob, &pgp_mime(&encrypted_to(&bob, undeclared))).unwrap();
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(
        shown.contains("Subject: Hi") && !shown.contains("Inside"),
        "{shown}"
    );
    assert!(opened.protected_headers.is_empty());

    let opened = opened_with(&bob, &pgp_mime(&encrypted_to(&bob, declared))).unwrap();
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(shown.contains("Subject: Inside"), "{shown}");
    // No signature, so the inner From is only listed.
    assert!(shown.contains("From: ann@example.test") && !shown.contains("eve@example.test"));
    assert!(
        opened
            .protected_headers
            .iter()
            .any(|(name, _)| name == "From")
    );
}

#[test]
fn gossip_counts_only_when_decrypted_and_only_for_the_messages_recipients() {
    let (bob, cara) = (
        generate("Bob <bob@example.test>", at(0), &mut rng(2)).unwrap(),
        generate("Cara <cara@example.test>", at(0), &mut rng(3)).unwrap(),
    );
    let gossip = Header::new(
        "cara@example.test",
        PreferEncrypt::NoPreference,
        cara.public(),
    )
    .to_gossip_field()
    .unwrap();
    let content = |to: &str| {
        [
            gossip.clone(),
            format!(
                "To: {to}\r\nContent-Type: text/plain; protected-headers=\"v1\"\r\n\r\nbody\r\n"
            )
            .into_bytes(),
        ]
        .concat()
    };
    // Cara is a recipient, and it was decrypted: her key is gossiped.
    let sealed = pgp_mime(&encrypted_to(
        &bob,
        &content("bob@example.test, cara@example.test"),
    ));
    assert_eq!(opened_with(&bob, &sealed).unwrap().gossip.len(), 1);
    // Cara is nobody the message went to.
    let sealed = pgp_mime(&encrypted_to(&bob, &content("dan@example.test")));
    assert!(opened_with(&bob, &sealed).unwrap().gossip.is_empty());
    // Not encrypted at all: bytes anyone could have written.
    let plain = MessageBuilder::from_bytes("", content("cara@example.test"))
        .to_vec(rng(5))
        .unwrap();
    let opened = opened_with(&bob, &pgp_mime(&plain)).unwrap();
    assert_eq!(opened.encryption, Encryption::NotEncrypted);
    assert!(opened.gossip.is_empty());
}

#[test]
fn a_pgp_mime_control_part_that_is_not_version_one_is_not_read() {
    let bob = generate("Bob <bob@example.test>", at(0), &mut rng(2)).unwrap();
    let raw = pgp_mime(&encrypted_to(
        &bob,
        b"Content-Type: text/plain\r\n\r\nbody\r\n",
    ));
    assert!(opened_with(&bob, &raw).is_some());
    let other = String::from_utf8(raw)
        .unwrap()
        .replace("Version: 1", "Version: 2");
    assert!(opened_with(&bob, other.as_bytes()).is_none());
}

#[test]
fn a_key_is_judged_now_beside_its_standing_when_it_signed() {
    let secret = key();
    let signed = signed_at(&secret, 5);
    let status = |public: PublicKey| match verdict(&signed, public, 20) {
        Verification::Good { key_now, .. } => key_now,
        other => panic!("{other:?}"),
    };
    assert_eq!(status(secret.public()), KeyStatus::default());
    assert!(status(secret.public()).is_current());
    let expired = status(expiring(&secret, 10));
    assert!(expired.expired && !expired.revoked);
    let retired = status(revoked(&secret, Some(RevocationCode::KeyRetired), 10));
    assert!(retired.revoked && !retired.expired);
}

#[test]
fn a_key_that_is_expired_or_revoked_does_not_sign() {
    let secret = key();
    let with = |statement: Signature| {
        let mut inner = secret.inner.clone();
        inner.details.direct_signatures.push(statement);
        secret_from(&inner)
    };
    let expired = with(self_signature(
        &secret,
        &secret.inner.to_public_key(),
        SignatureType::Key,
        NEWEST,
        vec![lifetime(10)],
        false,
    ));
    let retired = with(statement(
        &secret,
        SignatureType::KeyRevocation,
        10,
        reason(Some(RevocationCode::KeySuperseded)),
    ));
    for key in [expired, retired] {
        let signing = |hours: u64| {
            sign(
                &message(),
                &Unlocking::new(key.clone(), ""),
                at(hours),
                &Options::default(),
                &mut rng(5),
            )
            .map_err(|error| error.kind())
        };
        assert!(signing(5).is_ok());
        assert_eq!(
            signing(20),
            Err(ErrorKind::CannotSign {
                fingerprint: key.fingerprint()
            })
        );
    }
}

/// The versions of the session key packets in a PGP/MIME encrypted message.
fn pkesk_versions(sealed: &[u8]) -> Vec<PkeskVersion> {
    let parsed = MessageParser::new().parse(sealed).unwrap();
    let payload = parsed
        .root()
        .root_part()
        .children()
        .nth(1)
        .unwrap()
        .decoded()
        .into_owned();
    match Message::from_armor(payload.as_slice()).unwrap().0 {
        Message::Encrypted { esk, .. } => esk
            .iter()
            .filter_map(|esk| match esk {
                Esk::PublicKeyEncryptedSessionKey(pkesk) => Some(pkesk.version()),
                Esk::SymKeyEncryptedSessionKey(_) => None,
            })
            .collect(),
        _ => panic!("not encrypted"),
    }
}

#[test]
fn a_message_to_version_6_keys_is_written_with_the_aead_packet_and_read_back() {
    let (ann, vera) = (key(), v6_key(21));
    let seal = |to: &[PublicKey]| {
        encrypt(&message(), to, at(0), &Options::default(), &mut rng(6)).unwrap()
    };
    // Every recipient reads version 2: version 6 session key packets, and Vera opens it.
    let to_vera = seal(&[vera.public()]);
    assert_eq!(pkesk_versions(&to_vera), [PkeskVersion::V6]);
    let opened = opened_with(&vera, &to_vera).unwrap();
    assert_eq!(opened.encryption, Encryption::Decrypted);
    // Ann's key does not list version 2: the message stays readable by her.
    let to_both = seal(&[ann.public(), vera.public()]);
    assert!(
        pkesk_versions(&to_both)
            .iter()
            .all(|v| *v == PkeskVersion::V3)
    );
    assert_eq!(
        opened_with(&ann, &to_both).unwrap().encryption,
        Encryption::Decrypted
    );
}

#[test]
fn user_ids_are_those_the_keys_own_certifications_stand_for() {
    let secret = key();
    let mut public = secret.inner.to_public_key();
    let extra = |address: &str| {
        pgp::packet::UserId::from_str(Default::default(), format!("Ann <{address}>"))
            .unwrap()
            .sign(
                rng(8),
                &secret.inner.primary_key,
                &public.primary_key,
                &Password::empty(),
            )
            .unwrap()
    };
    let (revoked_id, expiring_id) = (extra("old@example.test"), extra("temp@example.test"));
    // The first extra id is revoked at hour 1000, after it was certified; the other expires.
    let config = |typ, when: Timestamp, extra: Vec<SubpacketData>| {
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
        config
    };
    let revocation = config(SignatureType::CertRevocation, NEWEST, Vec::new())
        .sign_certification(
            &secret.inner.primary_key,
            &public.primary_key,
            &Password::empty(),
            Tag::UserId,
            &revoked_id.id,
        )
        .unwrap();
    let expiring_certification = config(
        SignatureType::CertPositive,
        stamp(0),
        vec![SubpacketData::SignatureExpirationTime(
            ExpirationDuration::try_from(Duration::from_secs(10 * HOUR)).unwrap(),
        )],
    )
    .sign_certification(
        &secret.inner.primary_key,
        &public.primary_key,
        &Password::empty(),
        Tag::UserId,
        &expiring_id.id,
    )
    .unwrap();
    let mut revoked_id = revoked_id;
    revoked_id.signatures.push(revocation);
    let mut expiring_id = expiring_id;
    expiring_id.signatures = vec![expiring_certification];
    public.details.users.extend([revoked_id, expiring_id]);
    let read = read_back(&public);

    assert_eq!(read.emails(), ["ann@example.test", "temp@example.test"]);
    assert_eq!(
        read.emails_at(at(5)),
        ["ann@example.test", "temp@example.test"]
    );
    assert_eq!(read.emails_at(at(20)), ["ann@example.test"]);

    // The Web Key Directory matches no address the key does not stand for.
    let body = read.to_bytes().unwrap();
    let find = |address: &str, hours: u64| {
        wkd::key_for_address(&body, address, at(hours), &Limits::default()).is_some()
    };
    assert!(find("ann@example.test", 20));
    assert!(find("temp@example.test", 5));
    assert!(!find("temp@example.test", 20));
    assert!(!find("old@example.test", 5));
}

#[test]
fn an_autocrypt_address_that_would_end_the_field_is_not_written() {
    let public = key().public();
    for addr in [
        "ann@example.test\r\nBcc: spy@example.test",
        "ann@example.test; keydata=AAAA",
        "ann@example.test\nX: y",
        "ann @example.test",
        "ann",
    ] {
        let header = Header::new(addr, PreferEncrypt::Mutual, public.clone());
        assert_eq!(
            header.to_field().unwrap_err().kind(),
            ErrorKind::Malformed(crate::Format::OpenPgp),
            "{addr:?}"
        );
        assert!(header.to_gossip_field().is_err(), "{addr:?}");
    }
    assert!(
        Header::new("ann@example.test", PreferEncrypt::Mutual, public)
            .to_field()
            .is_ok()
    );
}

#[test]
fn a_public_key_debug_prints_no_key_material() {
    let printed = format!("{:?}", key().public());
    assert!(printed.starts_with("PublicKey"), "{printed}");
    assert!(
        printed.len() < 400 && !printed.contains("details"),
        "{printed}"
    );
}

#[test]
fn a_cleartext_signed_message_shows_the_text_that_was_signed() {
    let secret = key();
    // Armor marker lines inside it are dash-escaped in the block and must come out as they were.
    let text = "-----dashed line\r\n-----BEGIN PGP MESSAGE-----\r\nbody\r\n";
    let armored =
        CleartextSignedMessage::sign(rng(1), text, &secret.inner.primary_key, &Password::empty())
            .unwrap()
            .to_armored_string(ArmorOptions::default())
            .unwrap();
    assert!(armored.contains("- -----dashed line"), "{armored}");
    let mail = format!(
        "From: ann@example.test\r\nTo: bea@example.test\r\nSubject: Hi\r\n\
         Content-Type: text/plain\r\n\r\n{armored}"
    );
    let parsed = MessageParser::new().parse(mail.as_bytes()).unwrap();
    // The clock is past the moment the signature was made, which is the real one.
    let keys = Keys::new(vec![secret.public()], Vec::new(), at(24 * 365));
    let opened = open(parsed.root(), &keys, &Limits::default())
        .unwrap()
        .unwrap();
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    assert_eq!(opened.encryption, Encryption::NotEncrypted);
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(shown.contains("\r\n-----dashed line\r\n"), "{shown}");
    assert!(!shown.contains("- -----dashed line"), "{shown}");
}

#[test]
fn an_armor_marker_in_the_middle_of_a_line_is_text() {
    let bob = generate("Bob <bob@example.test>", at(0), &mut rng(2)).unwrap();
    let mail = "From: ann@example.test\r\nTo: bob@example.test\r\nSubject: Hi\r\n\
                Content-Type: text/plain\r\n\r\n\
                I wrote -----BEGIN PGP MESSAGE----- in a sentence,\r\n\
                and so -----END PGP MESSAGE----- ended it.\r\n";
    assert!(opened_with(&bob, mail.as_bytes()).is_none());
}

// ---- Designated revokers (RFC 4880 section 5.2.3.15, deprecated by RFC 9580 section 5.2.3.23).

fn other_key(seed: u64, name: &str) -> SecretKey {
    generate(
        &format!("{name} <{name}@example.test>"),
        at(0),
        &mut rng(seed),
    )
    .unwrap()
}

/// `secret`'s public key, its direct-key signature naming `revoker` as a designated revoker.
fn naming(secret: &SecretKey, revoker: &SecretKey) -> SignedPublicKey {
    let mut public = secret.inner.to_public_key();
    let key = &revoker.inner.primary_key;
    let named = SubpacketData::RevocationKey(RevocationKey::new(
        RevocationKeyClass::Default,
        key.algorithm(),
        key.fingerprint().as_bytes(),
    ));
    let statement = self_signature(
        secret,
        &public,
        SignatureType::Key,
        stamp(1),
        vec![named],
        false,
    );
    public.details.direct_signatures.push(statement);
    public
}

/// A key revocation of `public` made by `signer`'s primary key at hour `when`, claiming `claimed`
/// as its issuer.
fn revocation_claiming(
    signer: &SecretKey,
    claimed: &SecretKey,
    public: &SignedPublicKey,
    code: RevocationCode,
    when: u64,
) -> Signature {
    let primary = &signer.inner.primary_key;
    let claimed = &claimed.inner.primary_key;
    let mut config =
        SignatureConfig::from_key(&mut rng(9), primary, SignatureType::KeyRevocation).unwrap();
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(stamp(when)),
        SubpacketData::IssuerFingerprint(claimed.fingerprint()),
        SubpacketData::RevocationReason(code, Bytes::new()),
    ]
    .into_iter()
    .map(|data| Subpacket::regular(data).unwrap())
    .collect();
    config.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(claimed.legacy_key_id())).unwrap()];
    config
        .sign_key(primary, &Password::empty(), &public.primary_key)
        .unwrap()
}

/// `secret`'s public key naming `named` as its revoker, carrying a revocation that `signer` made
/// claiming to be `claimed`.
fn carrying(
    secret: &SecretKey,
    named: &SecretKey,
    signer: &SecretKey,
    claimed: &SecretKey,
    code: RevocationCode,
) -> PublicKey {
    let mut public = naming(secret, named);
    let revocation = revocation_claiming(signer, claimed, &public, code, 10);
    public.details.revocation_signatures.push(revocation);
    read_back(&public)
}

fn verdict_among(raw: &[u8], public: Vec<PublicKey>, now: u64) -> Verification {
    let parsed = MessageParser::new().parse(raw).unwrap();
    let keys = Keys::new(public, Vec::new(), at(now));
    open(parsed.root(), &keys, &Limits::default())
        .unwrap()
        .unwrap()
        .verification
}

fn refused(public: &PublicKey) -> Result<(), ErrorKind> {
    Err(ErrorKind::CannotEncryptTo {
        recipient: Recipient::OpenPgp(public.fingerprint()),
    })
}

#[test]
fn a_revocation_by_a_designated_revoker_whose_key_is_held_revokes_the_key() {
    let (ann, rex) = (key(), other_key(2, "rex"));
    for code in [RevocationCode::KeyCompromised, RevocationCode::NoReason] {
        let public = carrying(&ann, &rex, &rex, &rex, code);
        // Alone it is not known; with the revoker's key it is.
        assert!(public.revocation_unverified() && !public.is_revoked());
        let held = public.with_revokers(&[rex.public()]);
        assert!(
            held.is_revoked() && !held.revocation_unverified(),
            "{code:?}"
        );
        assert_eq!(encrypts(&held, 20), refused(&held), "{code:?}");
        // Hard: what ann signed before it is void too, and open() looks the revoker up itself.
        let signed = signed_at(&ann, 5);
        let found = verdict_among(&signed, vec![public.clone(), rex.public()], 20);
        assert!(is_revoked(&found), "{code:?}: {found:?}");
    }
}

#[test]
fn a_soft_revocation_by_a_designated_revoker_spares_what_was_signed_before() {
    let (ann, rex) = (key(), other_key(2, "rex"));
    let public = carrying(&ann, &rex, &rex, &rex, RevocationCode::KeySuperseded);
    let keys = vec![public.clone(), rex.public()];
    let before = verdict_among(&signed_at(&ann, 5), keys.clone(), 20);
    assert!(
        matches!(
            before,
            Verification::Good { key_now, .. } if key_now.revoked && !key_now.is_current()
        ),
        "{before:?}"
    );
    let after = verdict_among(&signed_at(&ann, 12), keys, 20);
    assert!(is_revoked(&after), "{after:?}");
    let held = public.with_revokers(&[rex.public()]);
    assert_eq!(encrypts(&held, 5), refused(&held), "a soft one refuses too");
}

#[test]
fn a_revocation_by_a_revoker_not_held_is_exposed_and_refuses_encrypting() {
    let (ann, rex) = (key(), other_key(2, "rex"));
    let public = carrying(&ann, &rex, &rex, &rex, RevocationCode::KeyCompromised);
    assert!(public.revocation_unverified());
    assert_eq!(encrypts(&public, 5), refused(&public));
    assert!(!public.can_encrypt_at(at(5)));
    // Another key held does not settle it.
    let stranger = other_key(3, "sam").public();
    assert!(public.with_revokers(&[stranger]).revocation_unverified());
    // The signature is good, and says what is not known.
    let found = verdict_among(&signed_at(&ann, 5), vec![public.clone()], 20);
    assert!(
        matches!(
            found,
            Verification::Good { key_now, .. }
                if key_now.revocation_unverified && !key_now.revoked && !key_now.is_current()
        ),
        "{found:?}"
    );
    // It survives being stored and read again.
    let again = PublicKey::from_bytes(&public.to_bytes().unwrap(), &Limits::default()).unwrap();
    assert_eq!(again, public);
    assert!(again.revocation_unverified());
}

#[test]
fn a_revocation_by_a_key_the_key_does_not_name_is_dropped() {
    let (ann, rex, xan) = (key(), other_key(2, "rex"), other_key(3, "xan"));
    let public = carrying(&ann, &rex, &xan, &xan, RevocationCode::KeyCompromised);
    assert!(!public.revocation_unverified() && !public.is_revoked());
    assert_eq!(encrypts(&public, 5), Ok(()));
    let held = public.with_revokers(&[xan.public(), rex.public()]);
    assert!(!held.is_revoked() && !held.revocation_unverified());
    assert_eq!(encrypts(&held, 5), Ok(()));
    assert!(is_good(&verdict_among(
        &signed_at(&ann, 5),
        vec![public, xan.public(), rex.public()],
        20
    )));
}

#[test]
fn a_forged_revocation_claiming_the_revoker_is_dropped_once_the_revoker_is_held() {
    let (ann, rex, xan) = (key(), other_key(2, "rex"), other_key(3, "xan"));
    // Made by xan, issuer fields say rex.
    let public = carrying(&ann, &rex, &xan, &rex, RevocationCode::KeyCompromised);
    assert!(
        public.revocation_unverified(),
        "not known to be a forgery without rex's key"
    );
    let held = public.with_revokers(&[rex.public()]);
    assert!(!held.is_revoked() && !held.revocation_unverified());
    assert_eq!(encrypts(&held, 5), Ok(()));
    let found = verdict_among(&signed_at(&ann, 5), vec![public, rex.public()], 20);
    assert!(
        matches!(found, Verification::Good { key_now, .. } if key_now.is_current()),
        "{found:?}"
    );
}

/// `secret`'s public key naming `named` as its revoker, its encryption subkey revoked by
/// `signer`, whose signature is over `over`'s first subkey when that is given (a signature over
/// the wrong subkey), the subkey the key has when not.
fn subkey_carrying(
    secret: &SecretKey,
    named: &SecretKey,
    signer: &SecretKey,
    over: Option<&SecretKey>,
) -> PublicKey {
    let mut public = naming(secret, named);
    let mut signed_over = public.clone();
    if let Some(other) = over {
        signed_over.public_subkeys = other.inner.to_public_key().public_subkeys;
    }
    // The signature carries the signer's own issuer fields, which for `named` as signer are the
    // designated revoker's.
    let revocation = self_signature(
        signer,
        &signed_over,
        SignatureType::SubkeyRevocation,
        stamp(10),
        reason(Some(RevocationCode::KeyCompromised)),
        true,
    );
    public.public_subkeys[0].signatures.push(revocation);
    read_back(&public)
}

#[test]
fn a_subkey_revoked_by_a_designated_revoker_whose_key_is_held_is_not_encrypted_to() {
    let (ann, rex) = (key(), other_key(2, "rex"));
    let public = subkey_carrying(&ann, &rex, &rex, None);
    assert!(public.revocation_unverified());
    let held = public.with_revokers(&[rex.public()]);
    assert!(!held.revocation_unverified());
    // The primary key is not revoked; the only encryption subkey is.
    assert!(!held.is_revoked());
    assert_eq!(encrypts(&held, 20), refused(&held));
    assert!(!held.can_encrypt_at(at(20)));
    // And it is stored with the key.
    let again = PublicKey::from_bytes(&held.to_bytes().unwrap(), &Limits::default()).unwrap();
    assert!(again.revocation_unverified());
    assert_eq!(
        encrypts(&again.with_revokers(&[rex.public()]), 20),
        refused(&held)
    );
}

#[test]
fn a_subkey_revocation_by_a_revoker_not_held_is_exposed_and_refuses_that_subkey() {
    let (ann, rex) = (key(), other_key(2, "rex"));
    let public = subkey_carrying(&ann, &rex, &rex, None);
    assert!(public.revocation_unverified());
    assert_eq!(encrypts(&public, 20), refused(&public));
    // A signature by the primary key is not made doubtful by it.
    let found = verdict_among(&signed_at(&ann, 5), vec![public], 20);
    assert!(matches!(found, Verification::Good { key_now, .. } if key_now.is_current()));
}

#[test]
fn a_subkey_revocation_that_does_not_verify_is_dropped_once_the_revoker_is_held() {
    let (ann, rex, xan) = (key(), other_key(2, "rex"), other_key(3, "xan"));
    // Rex's signature, over xan's subkey instead of ann's.
    let public = subkey_carrying(&ann, &rex, &rex, Some(&xan));
    assert!(public.revocation_unverified());
    let held = public.with_revokers(&[rex.public()]);
    assert!(!held.revocation_unverified() && !held.is_revoked());
    assert_eq!(encrypts(&held, 20), Ok(()));
}

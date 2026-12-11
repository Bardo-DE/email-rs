//! What a stranger's message cannot make this crate do: read without bound, trust its own clock,
//! or put words in a sender's mouth. One regression test for each.

use crate::read;
use email_crypto::openpgp::{self, SecretKey, Unlocking, Verification};
use email_crypto::smime::{self, Identity};
use email_crypto::testing::smime::{DATE, Person, at, identity, message, now, pki, rng};
use email_crypto::{ErrorKind, Limit, Limits};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::time::{Duration, SystemTime};

const ALICE: &str = "alice@example.test";
const BOB: &str = "bob@example.test";

fn year_before(t: SystemTime) -> SystemTime {
    t - Duration::from_secs(365 * 24 * 3600)
}

fn pgp_key(seed: u64) -> SecretKey {
    openpgp::generate(
        "Ada <ada@example.test>",
        now(),
        &mut StdRng::seed_from_u64(seed),
    )
    .unwrap()
}

fn alice() -> Identity {
    identity(pki(), &Person::new("Alice", &[ALICE], 10, 1001))
}

fn bob() -> Identity {
    identity(pki(), &Person::new("Bob", &[BOB], 11, 1002))
}

/// A large body of one repeated line: what compresses to nothing and decrypts to a lot.
fn big_message(from: &str, to: &str) -> Vec<u8> {
    let mut raw = message(from, to, DATE);
    raw.extend_from_slice("All work and no play.\r\n".repeat(8_000).as_bytes());
    raw
}

#[test]
fn openpgp_decrypted_content_past_max_output_is_refused() {
    let key = pgp_key(1);
    let sealed = openpgp::encrypt(
        &big_message(ALICE, BOB),
        &[key.public()],
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(2),
    )
    .unwrap();
    let keys = openpgp::Keys::new(Vec::new(), vec![Unlocking::new(key, "")], now());
    assert!(
        read::open_pgp_with(&sealed, &keys, &Limits::default())
            .unwrap()
            .is_some()
    );
    let small = Limits::default().with_max_output(16 * 1024);
    let refused = read::open_pgp_with(&sealed, &keys, &small).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::LimitExceeded(Limit::Output));
}

#[test]
fn smime_decrypted_content_past_max_output_is_refused() {
    let sealed = smime::encrypt(
        &big_message(ALICE, BOB),
        &[bob().cert().clone()],
        now(),
        &smime::Options::default(),
        &mut rng(3),
    )
    .unwrap();
    let identities = [bob()];
    let keys = smime::Keys::new(&identities, &[], &[], now());
    assert!(
        read::open_smime_with(&sealed, &keys, &Limits::default())
            .unwrap()
            .is_some()
    );
    let small = Limits::default().with_max_output(16 * 1024);
    let refused = read::open_smime_with(&sealed, &keys, &small).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::LimitExceeded(Limit::Output));
}

#[test]
fn an_openpgp_signature_is_not_good_at_a_clock_before_it_was_made() {
    let key = pgp_key(4);
    let signed = openpgp::sign(
        &message(ALICE, BOB, DATE),
        &Unlocking::new(key.clone(), ""),
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(5),
    )
    .unwrap();
    let on_time = openpgp::Keys::new(vec![key.public()], Vec::new(), now());
    let opened = read::open_pgp(&signed, &on_time).unwrap();
    assert!(matches!(opened.verification, Verification::Good { .. }));
    let early = openpgp::Keys::new(vec![key.public()], Vec::new(), year_before(now()));
    let opened = read::open_pgp(&signed, &early).unwrap();
    assert!(
        matches!(opened.verification, Verification::Invalid { .. }),
        "{:?}",
        opened.verification
    );
}

#[test]
fn openpgp_encrypt_refuses_a_key_not_yet_valid() {
    let key = pgp_key(6);
    let refused = openpgp::encrypt(
        &message(ALICE, BOB, DATE),
        &[key.public()],
        year_before(now()),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(7),
    )
    .unwrap_err();
    assert!(
        matches!(refused.kind(), ErrorKind::CannotEncryptTo { .. }),
        "{refused}"
    );
}

/// A mailing list or a relay writes the outer headers; only a good signature covers the inner.
#[test]
fn an_unsigned_inner_from_does_not_replace_the_outer_one() {
    let key = pgp_key(8);
    let sealed = openpgp::encrypt(
        &message(ALICE, BOB, DATE),
        &[key.public()],
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(9),
    )
    .unwrap();
    let forged = String::from_utf8(sealed)
        .unwrap()
        .replacen(&format!("<{ALICE}>"), "<mallory@example.test>", 1)
        .into_bytes();
    let keys = openpgp::Keys::new(Vec::new(), vec![Unlocking::new(key, "")], now());
    let opened = read::open_pgp(&forged, &keys).unwrap();
    let shown = String::from_utf8_lossy(&opened.message);
    assert!(shown.contains("mallory@example.test"), "{shown}");
    assert!(
        opened
            .protected_headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("From") && value.contains(ALICE)),
        "{:?}",
        opened.protected_headers
    );
}

#[test]
fn openpgp_subject_is_hidden_only_when_it_is_protected() {
    let key = pgp_key(10);
    let none: &[&str] = &[];
    let options = openpgp::Options::default().with_protected_headers(none);
    let sealed = openpgp::encrypt(
        &message(ALICE, BOB, DATE),
        &[key.public()],
        now(),
        &options,
        &mut StdRng::seed_from_u64(11),
    )
    .unwrap();
    let wire = String::from_utf8_lossy(&sealed);
    assert!(wire.contains("Subject: The plan") && !wire.contains("Subject: ..."));
}

#[test]
fn smime_encrypt_refuses_a_certificate_that_is_expired_or_not_for_mail() {
    let mut expired = Person::new("Old Bob", &[BOB], 12, 1002);
    expired.valid = (at(2024, 1, 1), at(2025, 1, 1));
    let old = identity(pki(), &expired);
    let refused = smime::encrypt(
        &message(ALICE, BOB, DATE),
        &[old.cert().clone()],
        now(),
        &smime::Options::default(),
        &mut rng(13),
    )
    .unwrap_err();
    assert!(
        matches!(refused.kind(), ErrorKind::CannotEncryptTo { .. }),
        "{refused}"
    );
    // The same certificate is fine at a clock inside its dates.
    smime::encrypt(
        &message(ALICE, BOB, DATE),
        &[old.cert().clone()],
        at(2024, 6, 1),
        &smime::Options::default(),
        &mut rng(14),
    )
    .unwrap();
}

#[test]
fn the_key_derivation_work_of_a_pkcs12_file_is_counted_over_the_whole_file() {
    let file = alice().to_pkcs12("pw", &mut rng(15)).unwrap();
    // Each derivation in the file asks for 100,000 iterations, and the file has several. A limit
    // that allows one of them and not their sum refuses the file, not the single step.
    assert!(Identity::from_pkcs12(&file, "pw", &Limits::default()).is_ok());
    let one_step = Limits::default().with_max_kdf_iterations(150_000);
    let refused = Identity::from_pkcs12(&file, "pw", &one_step).unwrap_err();
    assert_eq!(
        refused.kind(),
        ErrorKind::LimitExceeded(Limit::KdfIterations)
    );
}

#[test]
fn recipients_are_read_within_the_callers_limits_in_both_formats() {
    let key = pgp_key(16);
    let pgp = openpgp::encrypt(
        &message(ALICE, BOB, DATE),
        &[key.public()],
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(17),
    )
    .unwrap();
    let small = Limits::default().with_max_input(pgp.len() - 1);
    assert_eq!(
        read::pgp_recipients_with(&pgp, &small).unwrap_err().kind(),
        ErrorKind::LimitExceeded(Limit::Input)
    );
    assert!(
        read::pgp_recipients_with(&pgp, &Limits::default())
            .unwrap()
            .is_some()
    );

    let smime_sealed = smime::encrypt(
        &message(ALICE, BOB, DATE),
        &[bob().cert().clone()],
        now(),
        &smime::Options::default(),
        &mut rng(18),
    )
    .unwrap();
    let small = Limits::default().with_max_input(smime_sealed.len() - 1);
    assert_eq!(
        read::smime_recipients_with(&smime_sealed, &small)
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded(Limit::Input)
    );
    assert!(
        read::smime_recipients_with(&smime_sealed, &Limits::default())
            .unwrap()
            .is_some()
    );
}

//! The message is read as the caller's parser read it: the bytes a signature covers are the ones
//! `mail-parser` finds between the boundary lines, a message nested in another is read in place,
//! and the header forms the caller chose change no verdict.

use crate::read;
use base64::Engine as _;
use email_crypto::mail_parser::{HeaderForm, HeaderName, MessageParser};
use email_crypto::openpgp::autocrypt::{Header, PreferEncrypt};
use email_crypto::openpgp::{self, SecretKey, Unlocking};
use email_crypto::smime::{self, Certificate, Identity};
use email_crypto::testing::smime::{DATE, Person, identity, message, now, pki, rng};
use email_crypto::{Coverage, ErrorKind, Format, Limits};
use rand::SeedableRng;
use rand::rngs::StdRng;

const ALICE: &str = "alice@example.test";
const BOB: &str = "bob@example.test";

fn alice() -> Identity {
    identity(pki(), &Person::new("Alice", &[ALICE], 10, 1001))
}

fn pgp_key() -> SecretKey {
    openpgp::generate(
        "Ada <alice@example.test>",
        now(),
        &mut StdRng::seed_from_u64(40),
    )
    .unwrap()
}

/// A message signed with S/MIME, and the trust anchors that check it.
fn smime_signed() -> (Vec<u8>, [Certificate; 1]) {
    let signed = smime::sign(
        &message(ALICE, BOB, DATE),
        &alice(),
        now(),
        &smime::Options::default(),
        &mut rng(1),
    )
    .unwrap();
    (signed, [pki().root.cert.clone()])
}

/// A message signed with PGP/MIME, and the keys that check it.
fn pgp_signed() -> (Vec<u8>, openpgp::Keys) {
    let key = pgp_key();
    let signed = openpgp::sign(
        &message(ALICE, BOB, DATE),
        &Unlocking::new(key.clone(), ""),
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(41),
    )
    .unwrap();
    (
        signed,
        openpgp::Keys::new(vec![key.public()], Vec::new(), now()),
    )
}

fn is_good_smime(opened: &smime::Opened) -> bool {
    matches!(
        opened.verification,
        smime::Verification::Good {
            coverage: Coverage::Whole,
            ..
        }
    )
}

fn is_good_pgp(opened: &openpgp::Opened) -> bool {
    matches!(
        opened.verification,
        openpgp::Verification::Good {
            coverage: Coverage::Whole,
            ..
        }
    )
}

/// `raw` with its line breaks bare line feeds.
fn bare_lf(raw: &[u8]) -> Vec<u8> {
    String::from_utf8(raw.to_vec())
        .unwrap()
        .replace("\r\n", "\n")
        .into_bytes()
}

/// `raw` with the first line of its multipart preamble made a longer preamble of several lines.
fn long_preamble(raw: &[u8], first_line: &str) -> Vec<u8> {
    let text = String::from_utf8(raw.to_vec()).unwrap();
    assert!(text.contains(first_line), "the fixture has the preamble");
    text.replace(
        first_line,
        "A preamble\r\n\r\nof several lines,\r\n--not-the-boundary\r\nand more",
    )
    .into_bytes()
}

#[test]
fn the_bytes_an_smime_signature_covers_do_not_depend_on_the_line_breaks_or_the_preamble() {
    let (signed, anchors) = smime_signed();
    let keys = smime::Keys::new(&[], &[], &anchors, now());
    let open = |raw: &[u8]| read::open_smime(raw, &keys).unwrap();
    assert!(is_good_smime(&open(&signed)));
    assert!(is_good_smime(&open(&bare_lf(&signed))), "bare line feeds");
    let preamble = long_preamble(&signed, "This is an S/MIME signed message");
    assert!(
        is_good_smime(&open(&preamble)),
        "a preamble of several lines"
    );
    assert!(is_good_smime(&open(&bare_lf(&preamble))));
}

#[test]
fn the_bytes_a_pgp_signature_covers_do_not_depend_on_the_line_breaks_or_the_preamble() {
    let (signed, keys) = pgp_signed();
    let open = |raw: &[u8]| read::open_pgp(raw, &keys).unwrap();
    assert!(is_good_pgp(&open(&signed)));
    assert!(is_good_pgp(&open(&bare_lf(&signed))), "bare line feeds");
    let preamble = long_preamble(
        &signed,
        "This is an OpenPGP/MIME signed message (RFC 4880 and 3156)",
    );
    assert!(is_good_pgp(&open(&preamble)), "a preamble of several lines");
    assert!(is_good_pgp(&open(&bare_lf(&preamble))));
}

#[test]
fn a_changed_byte_inside_the_signed_part_is_still_a_bad_signature() {
    let (signed, anchors) = smime_signed();
    let keys = smime::Keys::new(&[], &[], &anchors, now());
    let text = String::from_utf8(signed).unwrap();
    let forged = text.replace("Meet at noon.", "Meet at one.. ").into_bytes();
    let opened = read::open_smime(&forged, &keys).unwrap();
    assert!(matches!(
        opened.verification,
        smime::Verification::Bad { .. }
    ));

    let (signed, keys) = pgp_signed();
    let forged = String::from_utf8(signed)
        .unwrap()
        .replace("Meet at noon.", "Meet at one.. ")
        .into_bytes();
    let opened = read::open_pgp(&forged, &keys).unwrap();
    assert!(matches!(
        opened.verification,
        openpgp::Verification::Bad { .. }
    ));
}

/// `inner` as a base64 `message/rfc822` attachment of a message from someone else.
fn forwarded(inner: &[u8]) -> Vec<u8> {
    let mut out = b"From: carol@example.test\r\nTo: bob@example.test\r\nSubject: Fwd\r\n\
                    MIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\
                    Content-Transfer-Encoding: base64\r\n\r\n"
        .to_vec();
    let encoded = base64::engine::general_purpose::STANDARD.encode(inner);
    for line in encoded.as_bytes().chunks(76) {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[test]
fn a_signed_message_inside_a_base64_message_part_verifies_in_place() {
    let limits = Limits::default();

    let (signed, anchors) = smime_signed();
    let keys = smime::Keys::new(&[], &[], &anchors, now());
    let outer = forwarded(&signed);
    let parsed = MessageParser::new().parse(&outer).unwrap();
    assert!(
        smime::open(parsed.root(), &keys, &limits)
            .unwrap()
            .is_none(),
        "the outer message is not itself S/MIME"
    );
    let nested = parsed
        .root()
        .root_part()
        .nested()
        .expect("a nested message");
    let opened = smime::open(nested, &keys, &limits).unwrap().unwrap();
    assert!(is_good_smime(&opened), "{:?}", opened.verification);

    let (signed, keys) = pgp_signed();
    let outer = forwarded(&signed);
    let parsed = MessageParser::new().parse(&outer).unwrap();
    assert!(
        openpgp::open(parsed.root(), &keys, &limits)
            .unwrap()
            .is_none()
    );
    let nested = parsed
        .root()
        .root_part()
        .nested()
        .expect("a nested message");
    let opened = openpgp::open(nested, &keys, &limits).unwrap().unwrap();
    assert!(is_good_pgp(&opened), "{:?}", opened.verification);
}

#[test]
fn a_nested_encrypted_message_is_opened_in_place_too() {
    let key = pgp_key();
    let sealed = openpgp::encrypt(
        &message(ALICE, BOB, DATE),
        &[key.public()],
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(42),
    )
    .unwrap();
    let keys = openpgp::Keys::new(Vec::new(), vec![Unlocking::new(key, "")], now());
    let outer = forwarded(&sealed);
    let parsed = MessageParser::new().parse(&outer).unwrap();
    let nested = parsed
        .root()
        .root_part()
        .nested()
        .expect("a nested message");
    let opened = openpgp::open(nested, &keys, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(opened.encryption, openpgp::Encryption::Decrypted);
    let text = String::from_utf8(opened.message).unwrap();
    assert!(text.contains("Meet at noon."), "{text}");
}

/// A parser whose forms for the fields this crate reads, and a few it does not, are unlike the
/// defaults.
fn unusual() -> MessageParser {
    MessageParser::new()
        .unknown_headers(HeaderForm::Text)
        .header(HeaderName::From, HeaderForm::Raw)
        .header(HeaderName::To, HeaderForm::Ignore)
        .header(HeaderName::Subject, HeaderForm::Raw)
        .header(HeaderName::Date, HeaderForm::Raw)
        .header(HeaderName::MessageId, HeaderForm::Raw)
        .header(HeaderName::MimeVersion, HeaderForm::Ignore)
        .header("Autocrypt", HeaderForm::Ignore)
        .header("Autocrypt-Gossip", HeaderForm::Ignore)
}

#[test]
fn the_header_forms_of_the_callers_parser_change_no_verdict() {
    let limits = Limits::default();

    let (signed, anchors) = smime_signed();
    let keys = smime::Keys::new(&[], &[], &anchors, now());
    let plain = MessageParser::new().parse(&signed).unwrap();
    let odd = unusual().parse(&signed).unwrap();
    let (a, b) = (
        smime::open(plain.root(), &keys, &limits).unwrap().unwrap(),
        smime::open(odd.root(), &keys, &limits).unwrap().unwrap(),
    );
    assert!(is_good_smime(&a));
    assert_eq!(a, b);

    let (signed, keys) = pgp_signed();
    let plain = MessageParser::new().parse(&signed).unwrap();
    let odd = unusual().parse(&signed).unwrap();
    let (a, b) = (
        openpgp::open(plain.root(), &keys, &limits)
            .unwrap()
            .unwrap(),
        openpgp::open(odd.root(), &keys, &limits).unwrap().unwrap(),
    );
    assert!(is_good_pgp(&a));
    assert_eq!(a, b);

    // Encrypted, with the subject and sender carried inside as protected headers.
    let key = pgp_key();
    let sealed = openpgp::encrypt(
        &message(ALICE, BOB, DATE),
        &[key.public()],
        now(),
        &openpgp::Options::default(),
        &mut StdRng::seed_from_u64(43),
    )
    .unwrap();
    let keys = openpgp::Keys::new(Vec::new(), vec![Unlocking::new(key, "")], now());
    let plain = MessageParser::new().parse(&sealed).unwrap();
    let odd = unusual().parse(&sealed).unwrap();
    let (a, b) = (
        openpgp::open(plain.root(), &keys, &limits)
            .unwrap()
            .unwrap(),
        openpgp::open(odd.root(), &keys, &limits).unwrap().unwrap(),
    );
    assert_eq!(a.encryption, openpgp::Encryption::Decrypted);
    assert_eq!(a, b);
}

#[test]
fn an_autocrypt_header_is_read_whatever_form_the_callers_parser_gave_it() {
    let key = pgp_key();
    let header = Header::new(ALICE, PreferEncrypt::Mutual, key.public());
    let raw = [header.to_field().unwrap(), message(ALICE, BOB, DATE)].concat();
    let limits = Limits::default();
    let from_plain = {
        let parsed = MessageParser::new().parse(&raw).unwrap();
        Header::from_message(parsed.headers(), ALICE, &limits)
    };
    let from_odd = {
        let parsed = unusual().parse(&raw).unwrap();
        Header::from_message(parsed.headers(), ALICE, &limits)
    };
    assert_eq!(from_plain.as_ref().map(|h| h.addr.as_str()), Some(ALICE));
    assert_eq!(from_plain, from_odd);
    // A bounce carries the original's headers and speaks for nobody.
    let report = [
        header.to_field().unwrap(),
        b"From: postmaster@example.test\r\nContent-Type: multipart/report; \
          report-type=delivery-status; boundary=r\r\n\r\n--r--\r\n"
            .to_vec(),
    ]
    .concat();
    let parsed = unusual().parse(&report).unwrap();
    assert_eq!(Header::from_message(parsed.headers(), ALICE, &limits), None);
}

#[test]
fn a_message_the_parser_cut_short_is_refused_not_read_as_whole() {
    let (signed, anchors) = smime_signed();
    let keys = smime::Keys::new(&[], &[], &anchors, now());
    let cut = MessageParser::new().max_parts(2).parse(&signed).unwrap();
    let refused = smime::open(cut.root(), &keys, &Limits::default()).unwrap_err();
    assert_eq!(
        refused.kind(),
        email_crypto::ErrorKind::LimitExceeded(email_crypto::Limit::Parts)
    );
}

#[test]
fn identifiers_are_made_from_raw_bytes_of_exactly_their_length() {
    assert!(openpgp::KeyId::try_from(&[1u8; 8][..]).is_ok());
    assert!(openpgp::KeyId::try_from(&[1u8; 9][..]).is_err());
    assert!(openpgp::Fingerprint::try_from(&[1u8; 20][..]).is_ok());
    assert!(openpgp::Fingerprint::try_from(&[1u8; 32][..]).is_ok());
    assert!(openpgp::Fingerprint::try_from(&[1u8; 25][..]).is_err());
    assert!(smime::Fingerprint::try_from(&[1u8; 32][..]).is_ok());
    assert!(smime::Fingerprint::try_from(&[1u8; 20][..]).is_err());
}

/// `raw` with `field` added after the first `after`.
fn add_after(raw: &[u8], after: &str, field: &str) -> Vec<u8> {
    let text = String::from_utf8(raw.to_vec()).unwrap();
    assert!(text.contains(after), "the fixture has {after:?}");
    text.replacen(after, &format!("{after}{field}"), 1)
        .into_bytes()
}

#[test]
fn a_part_with_two_content_types_or_two_transfer_encodings_is_refused() {
    let limits = Limits::default();
    let smime_refused = ErrorKind::Malformed(Format::Smime);
    let pgp_refused = ErrorKind::Malformed(Format::OpenPgp);

    let (signed, anchors) = smime_signed();
    let keys = smime::Keys::new(&[], &[], &anchors, now());
    let signed_type = "Content-Type: text/plain; charset=utf-8\r\n";
    let twice = add_after(&signed, signed_type, "Content-Type: text/html\r\n");
    let refused = read::open_smime_with(&twice, &keys, &limits).unwrap_err();
    assert_eq!(refused.kind(), smime_refused);
    let signature_encoding = "Content-Transfer-Encoding: base64\r\n";
    let twice = add_after(
        &signed,
        signature_encoding,
        "Content-Transfer-Encoding: 7bit\r\n",
    );
    let refused = read::open_smime_with(&twice, &keys, &limits).unwrap_err();
    assert_eq!(refused.kind(), smime_refused);
    assert!(
        read::open_smime_with(&signed, &keys, &limits)
            .unwrap()
            .is_some()
    );

    let (signed, keys) = pgp_signed();
    let twice = add_after(&signed, signed_type, "Content-Type: text/html\r\n");
    let refused = read::open_pgp_with(&twice, &keys, &limits).unwrap_err();
    assert_eq!(refused.kind(), pgp_refused);
    let description = "Content-Description: OpenPGP digital signature\r\n";
    let twice = add_after(
        &signed,
        description,
        "Content-Transfer-Encoding: 7bit\r\nContent-Transfer-Encoding: 7bit\r\n",
    );
    let refused = read::open_pgp_with(&twice, &keys, &limits).unwrap_err();
    assert_eq!(refused.kind(), pgp_refused);
    assert!(
        read::open_pgp_with(&signed, &keys, &limits)
            .unwrap()
            .is_some()
    );
}

#[test]
fn sealing_a_message_with_a_line_that_is_no_header_field_is_refused_not_trimmed() {
    let junk =
        b"From: a@example.test\r\nthis line is no header field\r\nSubject: x\r\n\r\nbody\r\n";
    let text_only = b"just some text with no header block and no blank line";
    let signer = Unlocking::new(pgp_key(), "");
    let pgp_options = openpgp::Options::default();
    for raw in [&junk[..], &text_only[..]] {
        let refused = openpgp::sign(
            raw,
            &signer,
            now(),
            &pgp_options,
            &mut StdRng::seed_from_u64(1),
        )
        .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Malformed(Format::OpenPgp));
        let refused = smime::sign(
            raw,
            &alice(),
            now(),
            &smime::Options::default(),
            &mut rng(2),
        )
        .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Malformed(Format::Smime));
    }
    // A header block with no body and no blank line is only headers, as it always was.
    let headers_only = b"From: a@example.test\r\nSubject: x\r\n";
    openpgp::sign(
        headers_only,
        &signer,
        now(),
        &pgp_options,
        &mut StdRng::seed_from_u64(3),
    )
    .unwrap();
    smime::sign(
        headers_only,
        &alice(),
        now(),
        &smime::Options::default(),
        &mut rng(4),
    )
    .unwrap();
}

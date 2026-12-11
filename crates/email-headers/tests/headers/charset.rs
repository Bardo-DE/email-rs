//! Raw 8-bit header fields, decoded by the charset the message declares or the detector guesses.

use email_headers::{Limits, decode_headers};
use encoding_rs::Encoding;

fn encode(label: &str, text: &str) -> Vec<u8> {
    let encoding = Encoding::for_label(label.as_bytes()).expect("a known charset");
    let (bytes, _, lossy) = encoding.encode(text);
    assert!(!lossy, "{text} is not representable in {label}");
    bytes.into_owned()
}

/// The sender's country, which the detector weighs when bytes are ambiguous (Big5 and GBK).
fn tld(label: &str) -> &'static str {
    match label {
        "big5" => "tw",
        "shift_jis" => "jp",
        "koi8-r" => "ru",
        _ => "cn",
    }
}

fn message(label: &str, subject: &[u8], extra: &str) -> Vec<u8> {
    let mut raw = format!("From: a@example.{}\r\nSubject: ", tld(label)).into_bytes();
    raw.extend_from_slice(subject);
    raw.extend_from_slice(format!("\r\n{extra}\r\nbody\r\n").as_bytes());
    raw
}

fn subject_of(decoded: &[u8]) -> String {
    let text = String::from_utf8(decoded.to_vec()).expect("the result is UTF-8");
    text.lines()
        .find_map(|line| line.strip_prefix("Subject: "))
        .expect("a subject")
        .to_owned()
}

/// A long enough sentence in each charset that the detector, when it has to guess, is sure.
const CASES: &[(&str, &str)] = &[
    (
        "gbk",
        "这是一封来自朋友的电子邮件，请查收附件中的季度报告和财务数据",
    ),
    (
        "big5",
        "這是一封來自朋友的電子郵件，請查收附件中的季度報告和財務資料",
    ),
    (
        "shift_jis",
        "これは友人からの電子メールです。添付の四半期報告書をご確認ください",
    ),
    (
        "koi8-r",
        "Это письмо от друга, пожалуйста, проверьте квартальный отчёт во вложении",
    ),
];

#[test]
fn a_declared_charset_decodes_the_raw_subject() {
    for (label, text) in CASES {
        let raw = message(
            label,
            &encode(label, text),
            &format!("Content-Type: text/plain; charset={label}\r\n"),
        );
        let decoded = decode_headers(&raw, &Limits::default()).expect(label);
        assert_eq!(subject_of(&decoded), *text, "declared {label}");
    }
}

#[test]
fn a_charset_nobody_declared_is_guessed() {
    for (label, text) in CASES {
        let raw = message(label, &encode(label, text), "");
        let decoded = decode_headers(&raw, &Limits::default()).expect(label);
        assert_eq!(subject_of(&decoded), *text, "guessed {label}");
    }
}

/// A declaration that cannot read the bytes is not believed: the field is guessed instead.
#[test]
fn a_declaration_that_does_not_fit_gives_way_to_the_guess() {
    let (label, text) = CASES.first().expect("a case");
    // GBK bytes declared as UTF-8, the commonest mislabel, and as US-ASCII.
    for declared in ["utf-8", "us-ascii"] {
        let raw = message(
            label,
            &encode(label, text),
            &format!("Content-Type: text/plain; charset={declared}\r\n"),
        );
        let decoded = decode_headers(&raw, &Limits::default()).expect("foreign bytes");
        assert_eq!(subject_of(&decoded), *text, "declared {declared}");
    }
}

#[test]
fn the_body_and_the_ascii_fields_are_carried_over_as_they_were() {
    let (label, text) = CASES.first().expect("a case");
    let mut raw = message(label, &encode(label, text), "");
    raw.extend_from_slice(&[0xE9, 0xFF]);
    let decoded = decode_headers(&raw, &Limits::default()).expect("foreign bytes");
    assert!(decoded.starts_with(b"From: a@example.cn\r\n"));
    assert!(decoded.ends_with(b"\r\nbody\r\n\xE9\xFF"));
}

#[test]
fn only_the_header_block_up_to_its_limit_is_read() {
    let (label, text) = CASES.first().expect("a case");
    let raw = message(label, &encode(label, text), "");
    let limits = Limits::default().with_max_headers(10);
    // The foreign field lies past the bound: it is carried over unread, so nothing changes.
    assert!(decode_headers(&raw, &limits).is_none());
    assert!(decode_headers(&raw, &Limits::default()).is_some());
}

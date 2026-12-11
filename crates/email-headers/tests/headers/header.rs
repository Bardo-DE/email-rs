//! Header fields as bytes.

use email_headers::header::{field_name, is_named, name};

#[test]
fn only_an_rfc_5322_field_name_is_a_name() {
    for (field, expected) in [
        (&b"Subject: hi\r\n"[..], Some(&b"Subject"[..])),
        (b"Subject : hi\r\n", Some(b"Subject")),
        (b"X-Odd.Name_1: v\r\n", Some(b"X-Odd.Name_1")),
        (b"Foo Bar: v\r\n", None),
        (b"Foo\tBar: v\r\n", None),
        (b": v\r\n", None),
        (b"no colon\r\n", None),
        ("Fr\u{f6}m: v\r\n".as_bytes(), None),
    ] {
        assert_eq!(name(field), expected, "{}", String::from_utf8_lossy(field));
    }
    assert!(!is_named(b"Foo Bar: v\r\n", "Foo"));
    assert_eq!(field_name(b"Foo Bar: v\r\n"), b"Foo Bar: v");
}

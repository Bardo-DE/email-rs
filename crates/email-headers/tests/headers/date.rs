//! `date::replace` and `date::is_resent`.

use email_headers::date::{is_resent, replace};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 2026-09-25T09:00:00Z.
fn leaving() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_790_326_800)
}

const STAMP: &str = "Fri, 25 Sep 2026 09:00:00 +0000";

fn stamped(message: &str) -> String {
    String::from_utf8(replace(message.as_bytes(), leaving())).unwrap()
}

#[test]
fn a_message_with_bare_line_feeds_gets_no_carriage_return() {
    assert_eq!(
        stamped("Subject: hi\n\nbody\n"),
        format!("Date: {STAMP}\nSubject: hi\n\nbody\n")
    );
    assert_eq!(
        stamped("Subject: hi\r\n\r\nbody\r\n"),
        format!("Date: {STAMP}\r\nSubject: hi\r\n\r\nbody\r\n")
    );
    // A redirect's new line follows the same rule.
    assert_eq!(
        stamped("Resent-From: me@example.test\nDate: theirs\n\nbody\n"),
        format!("Resent-Date: {STAMP}\nResent-From: me@example.test\nDate: theirs\n\nbody\n")
    );
}

#[test]
fn a_time_this_field_cannot_say_is_clamped() {
    let before = UNIX_EPOCH - Duration::from_secs(86_400);
    let out = String::from_utf8(replace(b"Subject: x\r\n\r\n", before)).unwrap();
    assert!(
        out.starts_with("Date: Thu, 1 Jan 1970 00:00:00 +0000\r\n"),
        "{out}"
    );
    let far = UNIX_EPOCH + Duration::from_secs(u64::MAX / 2);
    let out = String::from_utf8(replace(b"Subject: x\r\n\r\n", far)).unwrap();
    assert!(
        out.starts_with("Date: Fri, 31 Dec 9999 23:59:59 +0000\r\n"),
        "{out}"
    );
}

#[test]
fn a_redirect_is_one_wherever_its_block_is() {
    for (case, message, resent) in [
        ("no Resent- field", "From: a@example.test\r\n\r\n", false),
        (
            "block first",
            "Resent-From: a@example.test\r\nFrom: b@example.test\r\n\r\n",
            true,
        ),
        (
            "trace fields above the block",
            "Return-Path: <x@example.test>\r\nReceived: from a by b\r\nResent-From: a@example.test\r\n\r\n",
            true,
        ),
        (
            "a name that only starts like it",
            "Resent-: x\r\n\r\n",
            false,
        ),
        (
            "in the body",
            "From: a@example.test\r\n\r\nResent-From: x\r\n",
            false,
        ),
    ] {
        assert_eq!(is_resent(message.as_bytes()), resent, "{case}");
    }
}

#[test]
fn a_redirect_under_trace_fields_is_stamped_on_its_newest_block() {
    let input = "Return-Path: <x@example.test>\r\nReceived: from a by b\r\n\
                 Resent-Date: old\r\nResent-From: me@example.test\r\n\
                 Resent-Date: older\r\nResent-From: first@example.test\r\n\
                 Date: theirs\r\n\r\nbody\r\n";
    assert_eq!(
        stamped(input),
        format!(
            "Return-Path: <x@example.test>\r\nReceived: from a by b\r\n\
             Resent-Date: {STAMP}\r\nResent-From: me@example.test\r\n\
             Resent-Date: older\r\nResent-From: first@example.test\r\n\
             Date: theirs\r\n\r\nbody\r\n"
        )
    );
}

#[test]
fn a_newest_block_without_a_date_does_not_take_an_older_blocks() {
    let input = "Received: from a by b\r\nResent-From: me@example.test\r\n\
                 Resent-From: first@example.test\r\nResent-Date: older\r\n\r\nbody\r\n";
    assert_eq!(
        stamped(input),
        format!(
            "Received: from a by b\r\nResent-Date: {STAMP}\r\nResent-From: me@example.test\r\n\
             Resent-From: first@example.test\r\nResent-Date: older\r\n\r\nbody\r\n"
        )
    );
}

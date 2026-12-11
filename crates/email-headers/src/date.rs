//! Setting a message's `Date` to the moment it is submitted.
//!
//! RFC 5322 §3.6.1 makes `Date` the moment the message was ready to enter the mail system. A
//! client that builds a message's bytes ahead of time (to queue it, or to send it later) has a
//! `Date` from when it was built, and [`replace`] sets it to the moment it actually goes.
//!
//! Only `Date` (or a redirect's newest `Resent-Date`) changes. A signature over the header, such
//! as DKIM, covers `Date`, so sign after this, never before.

use crate::header::{self, fields, split_head};
use crate::wire::{CR_BYTE, CRLF, LF, LF_BYTE};
use mail_parser::{DateTime, HeaderName};
use std::time::{SystemTime, UNIX_EPOCH};

/// The last second RFC 5322 can write, 9999-12-31T23:59:59Z: a year has four digits.
const LAST: i64 = 253_402_300_799;

/// `message` with its `Date` header field saying `at` ([RFC 5322 §3.6.1](https://www.rfc-editor.org/rfc/rfc5322#section-3.6.1)),
/// and every other byte as it was.
///
/// The date is written in UTC (`+0000`), to the second. A moment before 1970-01-01T00:00:00Z
/// is written as that instant, and one after 9999-12-31T23:59:59Z (the last second a four-digit
/// year holds) as that one: a date this field cannot say is clamped, never wrong. A new line
/// is ended the way the message's own first one is, CRLF or a bare LF, and with CRLF when the
/// header block has no line end at all.
///
/// Exactly one `Date` comes out: the first one in the header is replaced in place, any later
/// duplicate is dropped (RFC 5322 §3.6 allows one), and a message with none gains one at the top.
/// A folded `Date` is replaced whole, continuation lines included. The field name is compared as
/// a token, so `X-Date` and `Date-Sent` are other fields and stay; the body is never read, so a
/// line in it that happens to begin `Date:` is text.
///
/// A redirected message (one [`is_resent`] says yes to) is the exception: its `Date` is its author's
/// and goes out unchanged, and the moment it leaves is its newest `Resent-Date` (RFC 5322
/// §3.6.6). The newest block of `Resent-` fields is the topmost one, and a block holds each of
/// `Resent-Date`, `Resent-From`, `Resent-Sender` and `Resent-Message-ID` once, so the block ends
/// where one of them comes a second time. Its `Resent-Date` is replaced in place, or put before
/// its first field when it has none; an older block's, from an earlier redirect, is history and
/// stays. Fields above the block (`Received`, `Return-Path`) are not part of it and do not hide it.
///
/// ```
/// use std::time::{Duration, UNIX_EPOCH};
///
/// let at = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
/// let out = email_headers::date::replace(b"Date: old\r\nSubject: hi\r\n\r\nbody", at);
/// assert_eq!(out, b"Date: Mon, 21 Sep 2026 14:13:20 +0000\r\nSubject: hi\r\n\r\nbody");
/// ```
#[must_use]
pub fn replace(message: &[u8], at: SystemTime) -> Vec<u8> {
    let date = rfc5322(at);
    let (head, body) = split_head(message);
    let eol = line_ending(head);
    if is_resent(message) {
        return replace_resent(head, body, &format!("Resent-Date: {date}{eol}"));
    }
    let stamped = format!("Date: {date}{eol}");

    let all = fields(head);
    // The first `Date` is replaced where it stands, any later one is dropped, and a message with
    // none gains one at the top.
    let first = all.iter().position(|field| is_date(field));
    let kept = all.iter().enumerate().filter_map(|(at, field)| {
        if Some(at) == first {
            Some(stamped.as_bytes())
        } else if is_date(field) {
            None
        } else {
            Some(*field)
        }
    });
    first
        .is_none()
        .then_some(stamped.as_bytes())
        .into_iter()
        .chain(kept)
        .chain([body])
        .collect::<Vec<&[u8]>>()
        .concat()
}

/// `at` as an RFC 5322 `date-time` in UTC, clamped to what a four-digit year holds.
fn rfc5322(at: SystemTime) -> String {
    let secs = match at.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(LAST).min(LAST),
        Err(_) => 0,
    };
    DateTime::from_timestamp(secs).to_rfc822()
}

/// The line ending of the first line of `head`: LF when it has no CR before it, else CRLF, and
/// CRLF when `head` has no line at all.
fn line_ending(head: &[u8]) -> &'static str {
    match head.iter().position(|&b| b == LF_BYTE) {
        Some(at) if at > 0 && head.get(at - 1) != Some(&CR_BYTE) => LF,
        Some(0) => LF,
        _ => CRLF,
    }
}

/// Whether this field is `Date`, by its name and nothing else.
fn is_date(field: &[u8]) -> bool {
    header::name(field) == Some(HeaderName::Date)
}

/// What every `Resent-` field's name begins with (RFC 5322 §3.6.6). A field is one whatever
/// follows, so a `Resent-` name no [`HeaderName`] variant knows counts too.
const RESENT_PREFIX: &str = "Resent-";

/// Whether the field is one of the `Resent-` fields (RFC 5322 §3.6.6).
fn is_resent_field(field: &[u8]) -> bool {
    header::name(field).is_some_and(|name| {
        let name = name.as_str();
        name.len() > RESENT_PREFIX.len()
            && name
                .get(..RESENT_PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(RESENT_PREFIX))
    })
}

/// Whether `message` is a redirect ([RFC 5322 §3.6.6](https://www.rfc-editor.org/rfc/rfc5322#section-3.6.6)):
/// its header has a `Resent-` field.
///
/// Fields of other names above it, such as `Received` and `Return-Path`, which a mail system
/// adds on top of the redirect's own, do not matter.
///
/// ```
/// assert!(email_headers::date::is_resent(b"Received: x\r\nResent-From: a@example.test\r\n\r\n"));
/// assert!(!email_headers::date::is_resent(b"From: a@example.test\r\n\r\n"));
/// ```
#[must_use]
pub fn is_resent(message: &[u8]) -> bool {
    let (head, _) = split_head(message);
    fields(head).into_iter().any(is_resent_field)
}

/// The `Resent-` fields a block holds once each, by name.
static ONCE: [HeaderName<'static>; 4] = [
    HeaderName::ResentDate,
    HeaderName::ResentFrom,
    HeaderName::ResentSender,
    HeaderName::ResentMessageId,
];

/// Where a walk down the header is in the newest block of `Resent-` fields.
#[derive(Debug, Clone, Copy, Default)]
struct Block {
    /// Which of [`ONCE`] the block has had so far, one bit each.
    seen: u8,
    /// Whether the block is over: one of [`ONCE`] has come a second time.
    over: bool,
    /// Whether the block's `Resent-Date` has been found, and so replaced.
    placed: bool,
}

impl Block {
    /// Where the walk is after `field`, and whether `field` is the block's `Resent-Date` to be
    /// replaced.
    fn step(self, field: &[u8]) -> (Block, bool) {
        if !is_resent_field(field) {
            return (self, false);
        }
        let once = header::name(field).and_then(|n| ONCE.iter().position(|name| *name == n));
        let bit = once.map_or(0, |at| 1_u8 << at);
        let over = self.over || (self.seen & bit) != 0;
        let stamp = once == Some(0) && !over && !self.placed;
        let next = Block {
            seen: self.seen | bit,
            over,
            placed: self.placed || stamp,
        };
        (next, stamp)
    }
}

/// [`replace`] for a redirected message, `stamped` being the whole `Resent-Date` line.
fn replace_resent(head: &[u8], body: &[u8], stamped: &str) -> Vec<u8> {
    let all = fields(head);
    let block_start = all.iter().position(|field| is_resent_field(field));
    let marked: Vec<(&[u8], bool)> = all
        .iter()
        .scan(Block::default(), |block, field| {
            let (next, stamp) = block.step(field);
            *block = next;
            Some((*field, stamp))
        })
        .collect();
    let placed = marked.iter().any(|&(_, stamp)| stamp);
    let pieces: Vec<&[u8]> = marked
        .iter()
        .map(|&(field, stamp)| if stamp { stamped.as_bytes() } else { field })
        .collect();
    // With no `Resent-Date` in the block, one goes before the block's first field (every field
    // above it stays where it was), or at the top when there is no block.
    let (before, after) = pieces.split_at(block_start.unwrap_or(0));
    before
        .iter()
        .copied()
        .chain((!placed).then_some(stamped.as_bytes()))
        .chain(after.iter().copied())
        .chain([body])
        .collect::<Vec<&[u8]>>()
        .concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn leaving() -> SystemTime {
        // 2026-09-25T09:00:00Z.
        UNIX_EPOCH + Duration::from_secs(1_790_326_800)
    }

    const STAMP: &str = "Date: Fri, 25 Sep 2026 09:00:00 +0000\r\n";

    fn stamped(message: &str) -> String {
        String::from_utf8(replace(message.as_bytes(), leaving())).unwrap()
    }

    #[test]
    fn the_date_says_when_it_left_and_nothing_else_moves() {
        const CASES: &[(&str, &str, &str)] = &[
            (
                "in the middle",
                "From: a@example.test\r\nDate: Thu, 24 Sep 2026 17:00:00 +0000\r\nSubject: hi\r\n\r\nbody\r\n",
                "From: a@example.test\r\n{STAMP}Subject: hi\r\n\r\nbody\r\n",
            ),
            (
                "folded over two lines",
                "Date: Thu, 24 Sep 2026\r\n 17:00:00 +0000\r\nSubject: hi\r\n\r\nbody\r\n",
                "{STAMP}Subject: hi\r\n\r\nbody\r\n",
            ),
            (
                "spelled in another case, with space before the colon",
                "DATE : Thu, 24 Sep 2026 17:00:00 +0000\r\nSubject: hi\r\n\r\nbody\r\n",
                "{STAMP}Subject: hi\r\n\r\nbody\r\n",
            ),
            (
                "missing",
                "From: a@example.test\r\n\r\nbody\r\n",
                "{STAMP}From: a@example.test\r\n\r\nbody\r\n",
            ),
            (
                "twice",
                "Date: one\r\nSubject: hi\r\nDate: two\r\n\r\nbody\r\n",
                "{STAMP}Subject: hi\r\n\r\nbody\r\n",
            ),
            (
                "beside fields whose names only start or end with it",
                "X-Date: keep\r\nDate-Sent: keep\r\nDate: old\r\n\r\nbody\r\n",
                "X-Date: keep\r\nDate-Sent: keep\r\n{STAMP}\r\nbody\r\n",
            ),
            (
                "and a body line that looks like one",
                "Date: old\r\n\r\nDate: this is the body\r\n",
                "{STAMP}\r\nDate: this is the body\r\n",
            ),
            (
                "with bare line feeds",
                "Date: old\nSubject: hi\n\nbody\n",
                "Date: Fri, 25 Sep 2026 09:00:00 +0000\nSubject: hi\n\nbody\n",
            ),
        ];
        for (case, input, expected) in CASES {
            assert_eq!(
                stamped(input),
                expected.replace("{STAMP}", STAMP),
                "a Date {case}"
            );
        }
    }

    /// A redirect keeps its author's `Date`: the moment it leaves is its own `Resent-Date`, and an
    /// earlier redirect's stays as it was.
    #[test]
    fn a_redirect_is_stamped_on_its_resent_date_and_its_date_is_left() {
        const CASES: &[(&str, &str, &str)] = &[
            (
                "one redirect",
                "Resent-Date: old\r\nResent-From: me@example.test\r\nDate: theirs\r\n\r\nbody\r\n",
                "Resent-Date: Fri, 25 Sep 2026 09:00:00 +0000\r\nResent-From: me@example.test\r\nDate: theirs\r\n\r\nbody\r\n",
            ),
            (
                "over an earlier one",
                "Resent-From: me@example.test\r\nResent-Date: new\r\nResent-Date: earlier\r\nDate: theirs\r\n\r\nbody\r\n",
                "Resent-From: me@example.test\r\nResent-Date: Fri, 25 Sep 2026 09:00:00 +0000\r\nResent-Date: earlier\r\nDate: theirs\r\n\r\nbody\r\n",
            ),
        ];
        for (case, input, expected) in CASES {
            assert_eq!(stamped(input), *expected, "{case}");
        }
    }

    #[test]
    fn stamping_twice_is_stamping_once() {
        let once = replace(b"Date: old\r\nSubject: hi\r\n\r\nbody\r\n", leaving());
        assert_eq!(replace(&once, leaving()), once);
    }
}

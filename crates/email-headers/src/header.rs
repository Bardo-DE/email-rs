//! A message's header block as bytes: where it ends, its fields, what one is named.
//!
//! Private, and only for the two places that rewrite a message byte for byte before or without
//! any parse: [`crate::charset`] repairs the bytes a parser would turn into U+FFFD, and
//! [`crate::date`] replaces one field of a message nobody has parsed. There is no parse to take
//! offsets from there; the readers of the other modules take mail-parser's views instead.

use crate::wire::{CR_BYTE, CRLF, FOLDING_WHITE_SPACE, LF, LF_BYTE};
use mail_parser::HeaderName;

/// The header block, and everything from the blank line that ends it (CRLF or a bare LF).
///
/// A message with no blank line is all header, which is what a reader would make of it too.
#[must_use]
pub(crate) fn split_head(message: &[u8]) -> (&[u8], &[u8]) {
    let start = lines(message)
        .find_map(|(start, line)| {
            (line == CRLF.as_bytes() || line == LF.as_bytes()).then_some(start)
        })
        .unwrap_or(message.len());
    message.split_at(start)
}

/// The lines of `bytes`, each with its terminator and the offset it starts at.
fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    bytes
        .split_inclusive(|&b| b == LF_BYTE)
        .scan(0, |start, line| {
            let at = *start;
            *start += line.len();
            Some((at, line))
        })
}

/// Each header field, with its continuation lines and line endings, so that concatenating them
/// gives back the block exactly.
#[must_use]
pub(crate) fn fields(head: &[u8]) -> Vec<&[u8]> {
    // A line that opens with white space continues the field above it (RFC 5322 §2.2.3); any
    // other line but the first starts a field.
    let cuts: Vec<usize> = lines(head)
        .filter(|&(start, line)| {
            start > 0
                && !line
                    .first()
                    .is_some_and(|b| FOLDING_WHITE_SPACE.contains(b))
        })
        .map(|(start, _)| start)
        .collect();
    let starts = std::iter::once(0).chain(cuts.iter().copied());
    let ends = cuts.iter().copied().chain(std::iter::once(head.len()));
    starts
        .zip(ends)
        .filter_map(|(start, end)| head.get(start..end))
        .filter(|field| !field.is_empty())
        .collect()
}

/// A field's name, without the space some senders put before the colon; `None` for a line with
/// no colon, or whose name is not an RFC 5322 field name (§3.6.8: printable US-ASCII, 33 to 126,
/// except the colon), such as `Foo Bar`: that line names nothing.
///
/// A name this crate knows is one of mail-parser's [`HeaderName`] variants, which compare without
/// regard to case; any other is [`HeaderName::Other`], as written.
#[must_use]
pub(crate) fn name(field: &[u8]) -> Option<HeaderName<'_>> {
    let colon = field.iter().position(|&b| b == b':')?;
    let name = field.get(..colon)?.trim_ascii();
    // Printable US-ASCII is UTF-8, so the conversion refuses nothing the check above let by.
    HeaderName::parse(std::str::from_utf8(name).ok()?)
}

/// A field's value as text: the bytes after the colon with the line breaks of its folding taken
/// out, trimmed; bytes that are not UTF-8 are replaced.
#[must_use]
pub(crate) fn value_text(value: &[u8]) -> String {
    let unfolded: Vec<u8> = value
        .iter()
        .copied()
        .filter(|&b| b != CR_BYTE && b != LF_BYTE)
        .collect();
    String::from_utf8_lossy(&unfolded).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_block_ends_at_the_blank_line() {
        let (head, rest) = split_head(b"A: 1\r\n\r\nbody");
        assert_eq!((head, rest), (&b"A: 1\r\n"[..], &b"\r\nbody"[..]));
        assert_eq!(split_head(b"A: 1\n\nbody").0, b"A: 1\n");
        assert_eq!(split_head(b"A: 1\r\n"), (&b"A: 1\r\n"[..], &b""[..]));
    }

    #[test]
    fn fields_reassemble_to_the_block() {
        let head = b"A: 1\r\nB: 2\r\n  more\r\n\tand more\r\nC: 3";
        let split = fields(head);
        assert_eq!(split.len(), 3);
        assert_eq!(split.concat(), head.to_vec());
    }

    #[test]
    fn a_name_is_what_comes_before_the_colon() {
        assert_eq!(name(b"Date : x\r\n"), Some(HeaderName::Date));
        assert_eq!(name(b"Date\r\n"), None);
        assert_eq!(name(b"Foo Bar: x\r\n"), None);
        assert_eq!(name(b": x\r\n"), None);
        assert_eq!(name("Fr\u{f6}m: x".as_bytes()), None);
        assert_eq!(name(b"Foo\tBar: v\r\n"), None);
        assert_eq!(
            name(b"X-Odd.Name_1: v\r\n"),
            Some(HeaderName::Other("X-Odd.Name_1".into()))
        );
    }

    #[test]
    fn a_value_is_unfolded_and_trimmed() {
        assert_eq!(value_text(b" one\r\n two\r\n"), "one two");
    }
}

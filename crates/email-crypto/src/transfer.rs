//! A part's Content-Transfer-Encoding removed, to the exact bytes it carried.
//!
//! What a signature or an encryption covers is bytes, so the decoding here never converts a
//! character set, never re-folds a line and never normalizes: `7bit`, `8bit` and `binary` are the
//! body as it is, `base64` is RFC 2045 section 6.8, and `quoted-printable` is section 6.7. A
//! text part in Latin-1 comes out as the Latin-1 bytes it was written in.

use crate::entity::Entity;
use mail_parser::Encoding;

/// The body of `entity` with its Content-Transfer-Encoding removed.
///
/// A mechanism this does not know is read as `binary` (RFC 2045 section 6.4 says what cannot be
/// decoded is not to be guessed at): the bytes are handed on untouched, and whatever reads them
/// next finds they are not what it wanted.
pub(crate) fn decoded(entity: Entity<'_>) -> Vec<u8> {
    encoding(entity).decode(entity.body).into_owned()
}

fn encoding(entity: Entity<'_>) -> Encoding {
    let Some(value) = entity.header("Content-Transfer-Encoding") else {
        return Encoding::None;
    };
    // A comment may follow the mechanism (RFC 2045 section 6.1 allows RFC 822 comments).
    let token = value.split('(').next().unwrap_or_default().trim();
    if token.eq_ignore_ascii_case("base64") {
        Encoding::Base64
    } else if token.eq_ignore_ascii_case("quoted-printable") {
        Encoding::QuotedPrintable
    } else {
        Encoding::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded_entity(raw: &[u8]) -> Vec<u8> {
        decoded(Entity::of(raw))
    }

    #[test]
    fn a_latin_1_text_part_keeps_its_bytes() {
        // "café" in Latin-1 is 63 61 66 E9; neither encoding may turn the E9 into UTF-8.
        let qp = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
                   Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9 =\r\nau lait\r\n";
        assert_eq!(decoded_entity(qp), b"caf\xE9 au lait\r\n");
        let b64 = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
                    Content-Transfer-Encoding: Base64 (a comment)\r\n\r\nY2Fm6Q==\r\n";
        assert_eq!(decoded_entity(b64), b"caf\xE9");
        let raw = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
                    Content-Transfer-Encoding: 8bit\r\n\r\ncaf\xE9\r\n";
        assert_eq!(decoded_entity(raw), b"caf\xE9\r\n");
    }

    #[test]
    fn no_encoding_and_an_unknown_one_leave_the_body_alone() {
        assert_eq!(decoded_entity(b"Subject: x\r\n\r\na=3Db\r\n"), b"a=3Db\r\n");
        let unknown = b"Content-Transfer-Encoding: x-uuencode\r\n\r\nabc\r\n";
        assert_eq!(decoded_entity(unknown), b"abc\r\n");
    }
}

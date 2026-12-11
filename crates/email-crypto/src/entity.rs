//! MIME entities as the caller's parser read them: what a part says it is, which bytes a signature
//! covers, and the header fields of a message as they were written.
//!
//! A signature covers exact bytes, so everything that is signed, verified or put back together
//! is a slice of the message as it came, never a re-folded or normalized copy. The structure
//! comes from `mail-parser`: the caller parses a message once and hands over a
//! [`MessageRef`](mail_parser::MessageRef), and the bytes a `multipart/signed` covers are
//! [`MessagePart::raw`]: the part's headers and body without the line break before the next
//! delimiter (RFC 1847 section 2.1, RFC 3156 section 5). New bytes, the decrypted plaintext and
//! the content of a signed part, are read with the one [`parser`] this crate configures.

use crate::wire::{
    AUTOCRYPT_GOSSIP, CRLF, MIME_VERSION_FIELD, PLAIN, PROTOCOL, REPLACEABLE_FIELDS, TEXT,
};
use crate::{Error, Format, Limit, Limits, Result};
use mail_parser::{
    Header, HeaderForm, HeaderName, Headers, MessageParser, MessagePart, MessageRef, PartFlags,
};

/// Deepest nesting walked when looking for a signed or encrypted part. Real mail nests a few
/// levels; a message nested thousands deep is an attack on the stack, not a message.
pub(crate) const MAX_DEPTH: usize = 16;

/// How deep the [`parser`] opens containers: a few levels past [`MAX_DEPTH`], so that what is
/// walked is never what the parser stopped at.
const PARSE_DEPTH: usize = MAX_DEPTH + 4;

/// The parser for bytes this crate reads itself: the decrypted plaintext, the content of a signed
/// part, a message it was handed to seal. Bounded by `limits`: at most [`Limits::max_parts`]
/// parts and a fixed depth, past which a part is flagged as cut short and refused by
/// [`check_parts`].
///
/// The header forms are the parser's defaults and do not matter: this crate reads header fields
/// as the bytes they were written in, and the fields it needs as text it parses itself.
pub(crate) fn parser(limits: &Limits) -> MessageParser {
    MessageParser::new()
        .max_depth(PARSE_DEPTH)
        .max_parts(limits.max_parts().saturating_add(2))
}

/// Refuse a message with more than [`Limits::max_parts`] parts in all, counting every multipart
/// in it down to [`MAX_DEPTH`], or that its parser cut short at its own part or depth limit
/// ([`PartFlags::LIMIT_REACHED`]): what was not parsed cannot be said not to hold a signature.
///
/// Parts below [`MAX_DEPTH`] are not looked into, here or by any reader in this crate.
pub(crate) fn check_parts(message: MessageRef<'_>, limits: &Limits) -> Result<()> {
    /// How many parts of the budget are left once `part` and everything below it is counted.
    fn walk(part: MessagePart<'_>, depth: usize, remaining: usize) -> Result<usize> {
        if depth > MAX_DEPTH {
            return Ok(remaining);
        }
        if part.flags().contains(PartFlags::LIMIT_REACHED) {
            return Err(Error::limit(Limit::Parts));
        }
        part.children().try_fold(remaining, |left, child| {
            let left = left
                .checked_sub(1)
                .ok_or_else(|| Error::limit(Limit::Parts))?;
            walk(child, depth + 1, left)
        })
    }
    walk(message.root_part(), 0, limits.max_parts()).map(|_| ())
}

/// Whether the part's media type is `kind/subtype`, compared whole and without regard to case. A
/// part with no usable `Content-Type` is `text/plain` (RFC 2045 section 5.2).
pub(crate) fn is_type(part: MessagePart<'_>, kind: &str, subtype: &str) -> bool {
    match part.content_type() {
        Some(_) => part.is_content_type(kind, subtype),
        None => kind == TEXT && subtype == PLAIN,
    }
}

/// Whether the part's `protocol` parameter names `protocol`, compared whole and without regard
/// to case.
pub(crate) fn has_protocol(part: MessagePart<'_>, protocol: &str) -> bool {
    part.content_type()
        .and_then(|kind| kind.attribute(PROTOCOL))
        .is_some_and(|found| found.eq_ignore_ascii_case(protocol))
}

/// Refuse a part that more than one reader could read differently: `part`, or either of its first
/// two children (a `multipart/signed`'s content and signature, a `multipart/encrypted`'s version
/// and payload), with more than one `Content-Type` or more than one `Content-Transfer-Encoding`
/// field. `mail-parser` takes the last of them, other readers the first, and a forger chooses
/// which one the signature or the decryption is judged by and which one the reader sees.
pub(crate) fn check_unambiguous(part: MessagePart<'_>, format: Format) -> Result<()> {
    let single = |part: MessagePart<'_>| {
        let headers = part.headers();
        headers.all(HeaderName::ContentType).count() <= 1
            && headers.all(HeaderName::ContentTransferEncoding).count() <= 1
    };
    if single(part) && part.children().take(2).all(single) {
        Ok(())
    } else {
        Err(Error::malformed(
            format,
            "a part with more than one Content-Type or Content-Transfer-Encoding field",
        ))
    }
}

/// The two parts of a `multipart/signed` — what is signed, and the signature — when it has them:
/// exactly two (RFC 1847 section 2.1). One with a third part is not split, because readers that
/// take the first two and readers that take the last two would verify different bytes; a caller
/// that wants to refuse it says so with [`has_two_parts`].
///
/// A multipart whose delimiter, or one of those two parts' ends, was only found in the middle of
/// a line ([`PartFlags::FALLBACK_DELIMITER`]) is not split: a signature is checked over the
/// parts as a strict reader of RFC 2046 finds them, never over a guess at where they end.
pub(crate) fn signed_pair(part: MessagePart<'_>) -> Option<(MessagePart<'_>, MessagePart<'_>)> {
    let strict = |part: &MessagePart<'_>| !part.flags().intersects(PartFlags::FALLBACK_DELIMITER);
    if !part.is_multipart() || !strict(&part) {
        return None;
    }
    let [signed, signature] =
        <[MessagePart<'_>; 2]>::try_from(part.children().take(3).collect::<Vec<_>>()).ok()?;
    (strict(&signed) && strict(&signature)).then_some((signed, signature))
}

/// Whether the multipart `part` has exactly two parts, as a `multipart/signed` must (RFC 1847
/// section 2.1).
#[cfg_attr(
    not(feature = "smime"),
    allow(dead_code, reason = "the S/MIME reader uses it; the OpenPGP one may")
)]
pub(crate) fn has_two_parts(part: MessagePart<'_>) -> bool {
    part.children().take(3).count() == 2
}

/// Refuse a message with more than one `From` field: `mail-parser` takes the last of them and
/// other readers the first, so the address a signature is judged against and the one the reader
/// shows could differ, and a forger chooses which is which.
#[cfg_attr(
    not(feature = "smime"),
    allow(dead_code, reason = "the S/MIME reader uses it; the OpenPGP one may")
)]
pub(crate) fn check_single_from(message: MessageRef<'_>, format: Format) -> Result<()> {
    if message.headers().all(HeaderName::From).take(2).count() > 1 {
        return Err(Error::malformed(
            format,
            "a message with more than one From field",
        ));
    }
    Ok(())
}

/// The addresses of a header field read as an address list, lower-cased and trimmed, every
/// mailbox of it and groups flattened.
fn header_addresses(header: &Header<'_>) -> Vec<String> {
    header
        .parse_as(HeaderForm::Addresses)
        .value()
        .as_address()
        .into_iter()
        .flat_map(|list| list.mailboxes().collect::<Vec<_>>())
        .filter_map(|mailbox| mailbox.address().map(|a| a.trim().to_ascii_lowercase()))
        .collect()
}

/// The addresses in the `From` field of `message`, every mailbox of it: empty when there is no
/// usable one. Read as addresses whatever form the caller's parser gave the field.
#[cfg_attr(
    not(feature = "smime"),
    allow(dead_code, reason = "the S/MIME reader uses it; the OpenPGP one may")
)]
pub(crate) fn from_addresses(message: MessageRef<'_>) -> Vec<String> {
    message
        .headers()
        .get(HeaderName::From)
        .map(|header| header_addresses(&header))
        .unwrap_or_default()
}

/// The addresses in one header field as written (its name, colon, value and line ending).
fn field_addresses(field: &Field<'_>, limits: &Limits) -> Vec<String> {
    parser(limits)
        .parse_headers(field.bytes)
        .and_then(|parsed| {
            parsed
                .root()
                .headers()
                .iter()
                .next()
                .map(|header| header_addresses(&header))
        })
        .unwrap_or_default()
}

/// One header field as written: its name, and every byte of it with its continuation lines and
/// line ending, so that the fields of a block put side by side give the block back.
#[derive(Debug, Clone)]
pub(crate) struct Field<'a> {
    /// The whole field.
    pub bytes: &'a [u8],
    name: String,
    /// Where the value starts in `bytes`: the byte after the colon.
    value_at: usize,
}

impl Field<'_> {
    /// Whether the field is named `name`, compared whole and without regard to case.
    pub fn is_named(&self, name: &HeaderName<'_>) -> bool {
        self.is_called(name.as_str())
    }

    /// Whether the field's name is `name` as text, for a name `mail-parser` has no variant for
    /// or one a caller chose, compared whole and without regard to case.
    pub fn is_called(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// The field's name as it was written, without the space some senders put before the colon.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the field describes the content rather than the message: `Content-*` and
    /// `MIME-Version`. These are what move into the signed or encrypted part.
    pub fn is_content(&self) -> bool {
        let name = self.name.as_bytes();
        name.len() > 8
            && name
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"content-"))
            || self.is_named(&HeaderName::MimeVersion)
    }

    /// The value, continuation lines joined and trimmed; bytes that are not UTF-8 are replaced.
    pub fn value(&self) -> String {
        unfolded(self.bytes.get(self.value_at..).unwrap_or_default())
    }
}

/// A field's raw value (`mail_parser::Header::raw_value`), line breaks taken out, trimmed; bytes
/// that are not UTF-8 are replaced.
pub(crate) fn unfolded(raw_value: &[u8]) -> String {
    let joined: Vec<u8> = raw_value
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect();
    String::from_utf8_lossy(&joined).trim().to_owned()
}

/// The fields of `headers`, each with its bytes cut from `source`, the buffer their offsets refer
/// to ([`MessageRef::source_bytes`]).
fn fields<'a>(headers: Headers<'_>, source: &'a [u8]) -> Vec<Field<'a>> {
    headers
        .iter()
        .filter_map(|header| {
            let start = usize::try_from(header.offset_field()).ok()?;
            let end = usize::try_from(header.offset_end()).ok()?;
            let value_at = usize::try_from(header.offset_start()).ok()?;
            Some(Field {
                bytes: source.get(start..end)?,
                name: header.raw_name().to_owned(),
                value_at: value_at.saturating_sub(start),
            })
        })
        .collect()
}

/// The header fields of a message the caller parsed, as written.
pub(crate) fn fields_of(message: MessageRef<'_>) -> Vec<Field<'_>> {
    fields(message.headers(), message.source_bytes())
}

/// One entity of new bytes: its header fields, and its body after the blank line.
#[derive(Debug, Clone)]
pub(crate) struct Entity<'a> {
    pub fields: Vec<Field<'a>>,
    pub body: &'a [u8],
    /// Whether some bytes of the header block belong to no field: a line the parser does not take
    /// as a header field, which `fields` and `body` leave out.
    pub unread: bool,
}

/// `bytes` split into header fields and body, read with the crate's [`parser`]. Bytes with no
/// header block at all have no fields and no body, and are [`Entity::unread`] unless empty. A
/// header block with no blank line after it is all fields, with an empty body.
pub(crate) fn entity<'a>(bytes: &'a [u8], limits: &Limits) -> Entity<'a> {
    let Some(parsed) = parser(limits).parse_headers(bytes) else {
        return Entity {
            fields: Vec::new(),
            body: &[],
            unread: !bytes.is_empty(),
        };
    };
    let root = parsed.root();
    let part = root.root_part();
    let body_at = usize::try_from(part.offset_body()).unwrap_or(bytes.len());
    let fields = fields(root.headers(), bytes);
    // The block is the fields one after the other, then the blank line, then the body.
    let (cursor, contiguous) =
        root.headers()
            .iter()
            .fold((0, true), |(cursor, contiguous), header| {
                let start = usize::try_from(header.offset_field()).ok();
                let end = usize::try_from(header.offset_end()).ok();
                match (start, end) {
                    (Some(start), Some(end)) if start == cursor => (end, contiguous),
                    _ => (cursor, false),
                }
            });
    let blank = if part.flags().contains(PartFlags::NO_BLANK_LINE) {
        0
    } else if bytes
        .get(..body_at)
        .is_some_and(|head| head.ends_with(CRLF.as_bytes()))
    {
        2
    } else {
        1
    };
    Entity {
        fields,
        body: bytes.get(body_at..).unwrap_or_default(),
        unread: !contiguous || cursor + blank != body_at,
    }
}

/// The bytes of `fields`, one after the other.
pub(crate) fn concat(fields: &[Field<'_>]) -> Vec<u8> {
    fields
        .iter()
        .flat_map(|field| field.bytes)
        .copied()
        .collect()
}

/// The message to show, and the header fields its content carried itself.
pub(crate) struct Shown {
    pub message: Vec<u8>,
    /// Each field, as its name and its unfolded value.
    pub protected: Vec<(String, String)>,
}

/// The message to show: the `outer` message's own header fields, then the `content` entity under
/// them.
///
/// `signer` is `Some` only under a good signature that covers `content`, and holds the addresses
/// (lower-case) the signer's certificate or key names. A field the content entity carries (a
/// protected header) replaces the outer one of the same name only then, only for the fields in
/// [`REPLACEABLE_FIELDS`] (never trace or policy fields such as `Received`,
/// `Authentication-Results` or `List-*`), and for the fields that
/// name people (`From`, `Sender`, `Reply-To`, `To`, `Cc`) only when the content's `From` is one
/// field of one mailbox that is among those addresses: a good signature proves who signed, not
/// that the headers the signed content claims are theirs, so a signer who can name only
/// themselves cannot make the reader see another sender or other recipients. `Subject` also
/// replaces without a signature: it names nobody and is what the outer header hides on purpose.
/// What does not replace stays as the outer message had it, and the content's fields are all
/// reported in [`Shown::protected`]. `Content-*` and `MIME-Version` always come from the entity:
/// they describe it. `Autocrypt-Gossip` is for the program, not the reader, and is left out of
/// both.
pub(crate) fn shown(
    outer: MessageRef<'_>,
    content: &[u8],
    signer: Option<&[String]>,
    limits: &Limits,
) -> Shown {
    let inner = entity(content, limits);
    let inner_fields: Vec<&Field<'_>> = inner
        .fields
        .iter()
        .filter(|field| !field.is_called(AUTOCRYPT_GOSSIP))
        .collect();
    let identity = |field: &Field<'_>| {
        [
            HeaderName::From,
            HeaderName::Sender,
            HeaderName::ReplyTo,
            HeaderName::To,
            HeaderName::Cc,
        ]
        .iter()
        .any(|name| field.is_named(name))
    };
    // The content's own `From`: one field, one mailbox, one the signer is.
    let from_named = signer.is_some_and(|addresses| {
        match inner_fields
            .iter()
            .filter(|field| field.is_named(&HeaderName::From))
            .collect::<Vec<_>>()
            .as_slice()
        {
            [only] => match field_addresses(only, limits).as_slice() {
                [address] => addresses.iter().any(|a| a.eq_ignore_ascii_case(address)),
                _ => false,
            },
            _ => false,
        }
    });
    let replaces = |field: &Field<'_>| {
        field.is_content()
            || field.is_named(&HeaderName::Subject)
            || (signer.is_some()
                && if identity(field) {
                    from_named
                } else {
                    REPLACEABLE_FIELDS.iter().any(|name| field.is_called(name))
                })
    };
    let carried: Vec<&str> = inner_fields
        .iter()
        .copied()
        .filter(|&field| replaces(field))
        .map(Field::name)
        .collect();
    let outer_fields = fields_of(outer);
    let kept = outer_fields
        .iter()
        .filter(|field| {
            !(field.is_content() || carried.iter().any(|c| c.eq_ignore_ascii_case(field.name())))
        })
        .map(|field| field.bytes);
    let replacing = inner_fields
        .iter()
        .copied()
        .filter(|&field| replaces(field))
        .map(|field| field.bytes);
    let message = kept
        .chain([MIME_VERSION_FIELD.as_bytes()])
        .chain(replacing)
        .chain([CRLF.as_bytes(), inner.body])
        .collect::<Vec<&[u8]>>()
        .concat();
    let protected = inner_fields
        .iter()
        .filter(|field| !field.is_content())
        .map(|field| (field.name().to_owned(), field.value()))
        .collect();
    Shown { message, protected }
}

/// `bytes` with every line ending a CRLF: the canonical form RFC 3156 signs.
pub(crate) fn crlf(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .flat_map(|(at, &b)| {
            let before = at.checked_sub(1).and_then(|before| bytes.get(before));
            (b == b'\n' && before != Some(&b'\r'))
                .then_some(b'\r')
                .into_iter()
                .chain([b])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire;

    /// A `multipart/signed` message, `boundary=b`, around `body`.
    fn signed_around(body: &str, eol: &str) -> Vec<u8> {
        format!(
            "Content-Type: multipart/signed; boundary=b; protocol=\"application/pgp-signature\"{eol}{eol}{body}"
        )
        .into_bytes()
    }

    /// The two parts of the signed multipart in `raw`, as the verifier is handed them.
    fn pair(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let parsed = parser(&Limits::default()).parse(raw).unwrap();
        let (signed, signature) = signed_pair(parsed.root().root_part()).unwrap();
        (signed.raw().to_vec(), signature.raw().to_vec())
    }

    #[test]
    fn the_bytes_a_signature_covers_stop_before_the_break_that_belongs_to_the_boundary() {
        // With a preamble before the first boundary and an epilogue after the last, CRLF.
        let crlf_body = "preamble\r\n--b\r\nContent-Type: text/plain\r\n\r\none\r\ntwo\r\n\
                         --b\r\nContent-Type: application/pgp-signature\r\n\r\nSIG\r\n--b--\r\nepilogue\r\n";
        let (signed, signature) = pair(&signed_around(crlf_body, "\r\n"));
        assert_eq!(signed, b"Content-Type: text/plain\r\n\r\none\r\ntwo");
        assert_eq!(
            signature,
            b"Content-Type: application/pgp-signature\r\n\r\nSIG"
        );
        // The same with bare line feeds: the break stripped is the one the message used.
        let lf_body = crlf_body.replace("\r\n", "\n");
        let (signed, signature) = pair(&signed_around(&lf_body, "\n"));
        assert_eq!(signed, b"Content-Type: text/plain\n\none\ntwo");
        assert_eq!(signature, b"Content-Type: application/pgp-signature\n\nSIG");
    }

    #[test]
    fn only_one_line_break_before_a_boundary_is_the_boundarys() {
        // The old splitter's own fixture: a boundary line with transport padding, a part that
        // starts with the blank line (no header fields), and a blank line before the close.
        let body = "preamble\r\n--b\r\nContent-Type: text/plain\r\n\r\none\r\n--b \r\n\r\ntwo\r\n\r\n--b--\r\nepilogue\r\n";
        let (signed, signature) = pair(&signed_around(body, "\r\n"));
        assert_eq!(signed, b"Content-Type: text/plain\r\n\r\none");
        assert_eq!(signature, b"\r\ntwo\r\n");
    }

    #[test]
    fn a_multipart_signed_is_split_only_into_exactly_two_parts() {
        let two = "--b\r\nX: 1\r\n\r\nx\r\n--b\r\nX: 2\r\n\r\nz\r\n--b--\r\n";
        let three =
            "--b\r\nX: 1\r\n\r\nx\r\n--b\r\nX: 2\r\n\r\nz\r\n--b\r\nX: 3\r\n\r\nw\r\n--b--\r\n";
        let one = "--b\r\nX: 1\r\n\r\nx\r\n--b--\r\n";
        for (body, parts) in [(two, true), (three, false), (one, false)] {
            let raw = signed_around(body, "\r\n");
            let parsed = parser(&Limits::default()).parse(&raw).unwrap();
            let root = parsed.root().root_part();
            assert_eq!(signed_pair(root).is_some(), parts, "{body}");
            assert_eq!(has_two_parts(root), parts, "{body}");
        }
    }

    #[test]
    fn two_from_fields_are_one_too_many() {
        let one = b"From: a@example.test\r\nSubject: x\r\n\r\nhi\r\n";
        let two = b"From: a@example.test\r\nFrom: b@example.test\r\n\r\nhi\r\n";
        let check = |raw: &[u8]| {
            let parsed = MessageParser::new().parse(raw).unwrap();
            check_single_from(parsed.root(), Format::Smime)
        };
        assert!(check(one).is_ok());
        assert!(check(two).is_err());
    }

    #[test]
    fn the_from_addresses_are_every_mailbox_lower_cased() {
        let raw = b"From: Ann <ANN@Example.test>, Bob <bob@example.test>\r\n\r\nhi\r\n";
        let parsed = MessageParser::new().parse(raw).unwrap();
        assert_eq!(
            from_addresses(parsed.root()),
            ["ann@example.test", "bob@example.test"]
        );
    }

    #[test]
    fn a_line_that_only_begins_like_a_boundary_is_content() {
        let body = "--b\r\nX: 1\r\n\r\nx\r\n--bb\r\ny\r\n--b\r\nX: 2\r\n\r\nz\r\n--b--\r\n";
        let (signed, signature) = pair(&signed_around(body, "\r\n"));
        assert_eq!(signed, b"X: 1\r\n\r\nx\r\n--bb\r\ny");
        assert_eq!(signature, b"X: 2\r\n\r\nz");
    }

    #[test]
    fn a_media_type_and_its_parameters_are_read_with_quotes_and_case() {
        let raw = b"Content-Type: Multipart/Signed; micalg=pgp-sha256;\r\n PROTOCOL=\"application/pgp-signature\"; boundary=\"a;b\"\r\n\r\n--a;b--\r\n";
        let parsed = parser(&Limits::default()).parse(raw).unwrap();
        let part = parsed.root().root_part();
        assert!(is_type(part, wire::MULTIPART, wire::SIGNED));
        assert!(has_protocol(part, "Application/PGP-Signature"));
        assert!(!has_protocol(part, wire::PKCS7_SIGNATURE));
        assert_eq!(
            part.content_type()
                .and_then(|kind| kind.attribute("boundary")),
            Some("a;b")
        );
    }

    #[test]
    fn a_part_with_no_media_type_is_plain_text() {
        let parsed = parser(&Limits::default())
            .parse(b"Subject: x\r\n\r\nbody")
            .unwrap();
        let part = parsed.root().root_part();
        assert!(is_type(part, wire::TEXT, wire::PLAIN));
        assert!(!is_type(part, wire::TEXT, "html"));
    }

    #[test]
    fn counting_stops_one_part_past_the_limit() {
        let body = "--b\r\nX: 1\r\n\r\nx\r\n".repeat(50) + "--b--\r\n";
        let raw = signed_around(&body, "\r\n");
        let parsed = parser(&Limits::default()).parse(&raw).unwrap();
        let at =
            |parts: usize| check_parts(parsed.root(), &Limits::default().with_max_parts(parts));
        assert!(at(50).is_ok());
        assert_eq!(
            at(49).unwrap_err().kind(),
            crate::ErrorKind::LimitExceeded(Limit::Parts)
        );
    }

    #[test]
    fn a_parser_that_stopped_at_its_own_limit_is_refused() {
        let body = "--b\r\nX: 1\r\n\r\nx\r\n".repeat(50) + "--b--\r\n";
        let raw = signed_around(&body, "\r\n");
        let cut = MessageParser::new().max_parts(10).parse(&raw).unwrap();
        assert!(check_parts(cut.root(), &Limits::default()).is_err());
    }

    #[test]
    fn fields_are_cut_whole_from_the_message() {
        let raw = b"A: 1\r\nSubject : two\r\n  folded\r\n\tand more\r\nX-Last: end\r\n\r\nbody\r\n";
        let split = entity(raw, &Limits::default());
        let names: Vec<&str> = split.fields.iter().map(Field::name).collect();
        assert_eq!(names, ["A", "Subject", "X-Last"]);
        assert_eq!(
            concat(&split.fields),
            b"A: 1\r\nSubject : two\r\n  folded\r\n\tand more\r\nX-Last: end\r\n"
        );
        assert_eq!(split.fields[1].value(), "two  folded\tand more");
        assert_eq!(split.body, b"body\r\n");
    }

    #[test]
    fn content_fields_are_the_content_and_mime_version() {
        let raw = b"Content-Type: text/plain\r\nmime-version: 1.0\r\nContent-Language: en\r\nSubject: s\r\n\r\n";
        let split = entity(raw, &Limits::default());
        let content: Vec<bool> = split.fields.iter().map(Field::is_content).collect();
        assert_eq!(content, [true, true, true, false]);
    }

    fn decoded_body(raw: &[u8]) -> Vec<u8> {
        parser(&Limits::default())
            .parse(raw)
            .unwrap()
            .root()
            .root_part()
            .decoded()
            .into_owned()
    }

    #[test]
    fn a_latin_1_text_part_keeps_its_bytes() {
        // "café" in Latin-1 is 63 61 66 E9; neither encoding may turn the E9 into UTF-8.
        let qp = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
                   Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9 =\r\nau lait\r\n";
        assert_eq!(decoded_body(qp), b"caf\xE9 au lait\r\n");
        let b64 = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
                    Content-Transfer-Encoding: Base64 (a comment)\r\n\r\nY2Fm6Q==\r\n";
        assert_eq!(decoded_body(b64), b"caf\xE9");
        let raw = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
                    Content-Transfer-Encoding: 8bit\r\n\r\ncaf\xE9\r\n";
        assert_eq!(decoded_body(raw), b"caf\xE9\r\n");
    }

    #[test]
    fn no_encoding_and_an_unknown_one_leave_the_body_alone() {
        assert_eq!(decoded_body(b"Subject: x\r\n\r\na=3Db\r\n"), b"a=3Db\r\n");
        let unknown = b"Content-Transfer-Encoding: x-uuencode\r\n\r\nabc\r\n";
        assert_eq!(decoded_body(unknown), b"abc\r\n");
    }

    #[test]
    fn bare_line_feeds_become_crlf_and_crlf_stays() {
        assert_eq!(crlf(b"a\nb\r\nc\n"), b"a\r\nb\r\nc\r\n");
    }
}

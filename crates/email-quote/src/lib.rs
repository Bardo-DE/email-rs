#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

mod attribution;
mod html;
mod limits;
mod text;

pub use attribution::{Language, is_attribution, languages};
pub use limits::Limits;

use std::ops::Range;

/// Where the quoted tail of the markup `html` starts and ends, as a byte range: the quote, a
/// `<blockquote>`, a mail client's quote container or an Outlook reply header and what follows
/// it, with the line that introduces it ("On ... wrote:") when there is one, to the end of what
/// holds it.
///
/// Only a tail is found: the last thing the message holds. A quote with the reply written under
/// or between its parts is not a tail, and neither is a message that is nothing but a quote.
/// The range starts and ends at a tag boundary (or at the start or end of a text), so wrapping
/// it keeps the markup well formed.
///
/// Read with [`Limits::default`]; markup past it has no tail.
///
/// ```
/// let html = "<p>Yes.</p><blockquote>Ten?</blockquote>";
/// let tail = email_quote::html_tail(html).expect("a quoted tail");
/// assert_eq!(&html[tail], "<blockquote>Ten?</blockquote>");
/// ```
#[must_use]
pub fn html_tail(html: &str) -> Option<Range<usize>> {
    html_tail_with(html, &Limits::default())
}

/// [`html_tail`] with `limits`.
#[must_use]
pub fn html_tail_with(html: &str, limits: &Limits) -> Option<Range<usize>> {
    html::tail(html, limits)
}

/// Where the quoted tail of the plain `text` starts, as a byte range to its end, at the start of
/// a line: a run of `>` lines at the end (blank lines among and after them), with the line or
/// two before it that introduce it, or Outlook's divider and everything under it. `None` when
/// there is no such tail or nothing above it.
///
/// Read with [`Limits::default`]; text past it has no tail.
///
/// ```
/// let text = "Sounds good.\n\nOn Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n";
/// let tail = email_quote::text_tail(text).expect("a quoted tail");
/// assert_eq!(&text[tail], "On Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n");
/// ```
#[must_use]
pub fn text_tail(text: &str) -> Option<Range<usize>> {
    text_tail_with(text, &Limits::default())
}

/// [`text_tail`] with `limits`.
#[must_use]
pub fn text_tail_with(text: &str, limits: &Limits) -> Option<Range<usize>> {
    text::tail(text, limits)
}

#[cfg(test)]
mod tests {
    use super::{Limits, text_tail, text_tail_with};

    /// Where each plain text's fold starts, as the text from there.
    #[test]
    fn a_plain_reply_has_its_quoted_tail_and_the_line_that_introduces_it() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("no quote", "Thanks, see you then.\n", None),
            (
                "a quoted tail",
                "Sounds good.\n\n> Shall we meet at ten?\n> Ada\n",
                Some("> Shall we meet at ten?\n> Ada\n"),
            ),
            (
                "introduced",
                "Sounds good.\n\nOn Mon, 3 Jun 2026, Ada <ada@example.test> wrote:\n> Ten?\n",
                Some("On Mon, 3 Jun 2026, Ada <ada@example.test> wrote:\n> Ten?\n"),
            ),
            (
                "introduced over two lines",
                "Yes.\n\nOn Mon, 3 Jun 2026 at 10:00, Ada Lovelace\n<ada@example.test> wrote:\n\n> Ten?\n\n",
                Some(
                    "On Mon, 3 Jun 2026 at 10:00, Ada Lovelace\n<ada@example.test> wrote:\n\n> Ten?\n\n",
                ),
            ),
            (
                "in German",
                "Ja.\nAm 3. Juni 2026 schrieb Ada:\n> Zehn?\n",
                Some("Am 3. Juni 2026 schrieb Ada:\n> Zehn?\n"),
            ),
            (
                "answered between the quotes: not a tail",
                "> Ten?\nYes, ten.\n> And lunch?\nNo.\n",
                None,
            ),
            ("nothing but a quote", "> Ten?\n> Ada\n", None),
            (
                "Outlook's divider",
                "Fine by me.\n\n-----Original Message-----\nFrom: Ada\nSubject: Ten?\n\nTen?\n",
                Some("-----Original Message-----\nFrom: Ada\nSubject: Ten?\n\nTen?\n"),
            ),
            (
                "a colon that is not an introduction",
                "The plan:\n> step one\n",
                Some("> step one\n"),
            ),
        ];
        for (case, text, want) in cases {
            let got = text_tail(text).map(|range| &text[range]);
            assert_eq!(got, *want, "{case}");
        }
    }

    #[test]
    fn text_past_the_input_limit_has_no_tail() {
        let limits = Limits::default().with_max_input(8);
        assert_eq!(text_tail_with("Yes.\n> Ten?\n", &limits), None);
    }

    /// An introduction ends in a colon: a line that only mentions what someone wrote is text.
    #[test]
    fn a_line_without_the_colon_does_not_introduce_a_quote() {
        let text = "Yes.\n\nSee what Ada wrote below\n> Ten?\n";
        let tail = text_tail(text).map(|range| &text[range]);
        assert_eq!(tail, Some("> Ten?\n"));
        let text = "Yes.\n\nOn Mon, Ada wrote:\n> Ten?\n";
        let tail = text_tail(text).map(|range| &text[range]);
        assert_eq!(tail, Some("On Mon, Ada wrote:\n> Ten?\n"));
        let text = "Yes.\n\nAda 写道：\n> Ten?\n";
        let tail = text_tail(text).map(|range| &text[range]);
        assert_eq!(tail, Some("Ada 写道：\n> Ten?\n"));
    }

    /// Outlook's divider is written in the language of the client, and is data.
    #[test]
    fn the_divider_is_found_in_other_languages() {
        for title in [
            "Ursprüngliche Nachricht",
            "Message d'origine",
            "Mensaje original",
            "Messaggio originale",
            "Oorspronkelijk bericht",
            "Исходное сообщение",
        ] {
            let text = format!("Fine by me.\n\n-----{title}-----\nVon: Ada\n\nTen?\n");
            let tail = text_tail(&text).map(|range| &text[range]);
            assert_eq!(
                tail,
                Some(format!("-----{title}-----\nVon: Ada\n\nTen?\n").as_str()),
                "{title}"
            );
        }
    }

    /// Sixteen MiB of newlines is no memory beyond the text itself, and no tail.
    #[test]
    fn many_lines_are_read_without_collecting_them() {
        let limits = Limits::default().with_max_input(usize::MAX);
        let newlines = "\n".repeat(16 * 1024 * 1024);
        assert_eq!(text_tail_with(&newlines, &limits), None);
        let quoted = format!("Yes.\n{}", ">\n".repeat(2 * 1024 * 1024));
        assert_eq!(text_tail_with(&quoted, &limits), Some(5..quoted.len()));
        assert_eq!(text_tail(&quoted), None);
    }

    /// Everything a person might paste: none of it panics, and a range is always a slice.
    #[test]
    fn hostile_text_never_panics() {
        for text in [
            "",
            "\n",
            ">",
            "wrote:\n>",
            "\u{1f600}\n> \u{1f600}\n",
            "é wrote:\n>é\n",
            &"> x\n".repeat(100_000),
            &"a wrote:\n".repeat(100_000),
        ] {
            if let Some(range) = text_tail(text) {
                assert!(text.get(range).is_some());
            }
        }
    }
}

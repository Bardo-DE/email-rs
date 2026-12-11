//! Where the quoted tail of an email reply starts, in plain text and in HTML, and the line that
//! introduces it ("On Monday, Ada wrote:", "Am Dienstag schrieb Cy:") in the languages of its
//! word list.
//!
//! A program that shows a thread calls [`text_tail`] or [`html_tail`] with a message body and
//! gets back the byte range of the quoted part at its end, to fold behind a toggle, strip or
//! count. [`is_attribution`] is the matcher for the introducing line, for a program that reads
//! quotes itself.
//!
//! # Design claims
//!
//! - **No I/O, no `unsafe`, no runtime dependencies.** The functions are pure; the crate is
//!   `#![forbid(unsafe_code)]`. The word lists are read when the crate is built (`build.rs`
//!   reads `attribution.toml` and `clients.toml` with the `toml` build-dependency and writes them
//!   out as tables), so nothing is parsed when it runs and `toml` is not a dependency of yours.
//!   The build fails on a key it does not know, a phrase that is not lower case, is listed twice,
//!   ends in a colon or has more than one space between words, and on a language whose example
//!   holds none of its phrases.
//! - **No panic on any input.** The crate denies `unwrap`, `expect`, `panic!` and indexing in
//!   its own code, and tests run hostile text and markup through both readers.
//! - **Bounded work.** Input size and markup nesting are held to [`Limits`]; see
//!   [Untrusted input](#untrusted-input).
//! - **`None` is always the safe answer.** Finding a quote is a heuristic; when the input is not
//!   clearly a reply with a quoted tail, nothing is found and nothing should be folded. There is
//!   no error to return.
//! - **A range is a slice.** The range starts at the start of a line (text) or at a tag boundary
//!   (HTML), and runs to the end of the input (text) or of the element that holds it (HTML), so
//!   wrapping it keeps markup well formed.
//!
//! # Getting started
//!
//! Plain text: the quote, and the line that introduces it.
//!
//! ```
//! use email_quote::{Limits, text_tail};
//!
//! let text = "Sounds good.\n\nOn Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n";
//! let tail = text_tail(text, &Limits::default()).expect("a quoted tail");
//! assert_eq!(&text[tail], "On Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n");
//! ```
//!
//! HTML: a client's quote container, with its introduction.
//!
//! ```
//! use email_quote::{Limits, html_tail};
//!
//! let html = "<p>Sounds good.</p>\
//!             <div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Ada wrote:</div>\
//!             <blockquote>Ten?</blockquote></div>";
//! let tail = html_tail(html, &Limits::default()).expect("a quoted tail");
//! assert!(html[tail].starts_with("<div class=\"gmail_quote\">"));
//! ```
//!
//! The introducing line, in any language of the list:
//!
//! ```
//! use email_quote::{is_attribution, languages};
//!
//! assert!(is_attribution("Le 3 mars, Bea a écrit :"));
//! assert!(!is_attribution("See what Ada wrote below"));
//! assert!(languages().iter().any(|language| language.name() == "German"));
//! ```
//!
//! # What is a tail
//!
//! Only a tail: the last thing a message holds, when it is a quote. A quote with the reply
//! written under it or between its parts is not a tail, and a message that is nothing but a quote
//! has nothing above it to read, so neither is found.
//!
//! **Plain text** ([`text_tail`]). The tail is the earliest of:
//!
//! - a run of lines starting with `>` (after leading white space) at the end of the text, with
//!   blank lines among and after them, together with the line above it when that line is an
//!   introduction ([`is_attribution`]), or the two lines above it when a client wrapped the
//!   introduction (the line above starts with `<` or a lower-case letter, and the line before it
//!   is unfinished: it does not end in `.`, `!`, `?` or a colon, and it holds a date or a time,
//!   so that a line the sender wrote ("Thanks") is not taken for the start of one);
//! - Outlook's divider line (`-----Original Message-----`, with its title in the language of the
//!   client, taken from the `dividers` of the word list) and everything under it, wherever the
//!   first one is, **when the header block of the quoted message follows it** (a line starting
//!   with `From:`, `Sent:`, `To:`, `Subject:` or the like, in the `headers` of the word list;
//!   blank lines between are skipped) **and every non-blank line under the block starts with
//!   `>`**, or there is none. Without a header block the line is a line someone typed. Outlook
//!   marks no line of the message it quotes, so under an unmarked message an answer cannot be
//!   told from the quote: the crate reads mail from strangers and folds a tail only when all of
//!   it is known to be quoted, so that divider folds nothing (a run of `>` lines at the end is
//!   still a tail by the first rule).
//!
//! A forwarded message is the payload of the mail, not a quote of an earlier one, and has no
//! tail: in text, when an unquoted line above the start of the tail is the one Gmail, Thunderbird
//! or Apple Mail write over a forward (`---------- Forwarded message ---------`,
//! `Begin forwarded message:`; `forward_titles` and `forward_lines` of `clients.toml`). Outlook
//! writes the same divider over a reply and a forward, and is not told apart; its divider folds
//! only a marked message, which a forward does not become.
//!
//! Text is read with every kind of white space as one space (a no-break space between the two
//! words of a phrase is no obstacle), and without the marks that show nothing (zero-width spaces,
//! bidirectional marks) at the ends of a line or anywhere in it.
//!
//! **HTML** ([`html_tail`]). The last thing said in the markup (blank lines, `<br>`, zero-width
//! characters, elements that render nothing (`meta`, `link`, `style`, `script`, `title`, `base`,
//! `head`, `template`, an `img` without a `src`), and empty `a`, `div`, `p`, `span`, `font` and
//! `center` elements do not count as saying anything, so a message that is nothing but a quote
//! has no tail whatever the markup before it holds), looked for
//! down through the blocks that hold blocks (`body`, `div`, `section`, `article`, `main`,
//! `center`, `font`). The tail is one of:
//!
//! - a `<blockquote>`, or an element whose `class` is one of `quote_classes` in `clients.toml`
//!   (unless it is a forwarded message: an element of the `forward_classes`, or one whose first
//!   line is the one Gmail writes over a forward, or a quote that follows the line Apple Mail
//!   writes, is the payload and has no tail);
//! - Outlook's reply header, an element whose `id` is one of `outlook_ids`, with the `<hr>` rule
//!   drawn just above it, and what follows it as siblings, **only when everything that follows
//!   is marked as a quote** (a `<blockquote>` or an element of `quote_classes`; blank nodes
//!   aside), or nothing follows. Outlook puts the message it quotes after its header as plain
//!   siblings in no container, so no structure tells where it ends, and an answer written
//!   under it could not be told from it: such a header folds nothing, and the rules above still
//!   apply to a marked quote further down.
//!
//! The introduction goes with a quote when the sibling before it is either marked by one of
//! `attribution_classes`, or is a line that [`is_attribution`] accepts. The text of an element
//! is read up to what an introduction can be long, with a line for each `<br>` and each block
//! (`div`, `p`, ...), and only its last line is the candidate: it must be the only line of the
//! element, or the second half of two that a client wrapped (the same rule as in text). An
//! element that holds something else above the introduction ("Yes, ten.<br>On Mon, Bob wrote:")
//! is a paragraph, and is not folded with the quote, since a fold cannot start inside it.
//! Introductions that are text between tags, siblings of the quote, are folded from their own
//! start. The readable entities are
//! `&nbsp;`, `&#160;`, `&amp;`, `&lt;`, `&gt;`, `&quot;` and `&#39;` (`&amp;` is read last, so
//! `&amp;lt;` is the text `&lt;`); an introduction written with another entity is not recognized.
//!
//! The HTML is read as [ammonia](https://docs.rs/ammonia) serializes it: attributes quoted with
//! `"`, elements closed, no comments. Run `email-sanitize` first, as a program showing mail
//! should anyway. Other markup is read as well as it can be: an element left open ends where the
//! markup does, a stray end tag closes nothing, comments and declarations are skipped, and the
//! text of `style`, `script`, `textarea` and `title` is not read as markup. An attribute that is
//! unquoted or single-quoted is not seen, so a `class` written that way does not mark a quote.
//!
//! # Standards
//!
//! There is no standard for where a quote starts; this crate follows what mail clients write.
//!
//! | Specification | What this crate does with it | Status |
//! |---|---|---|
//! | [RFC 3676](https://www.rfc-editor.org/rfc/rfc3676#section-4.5) §4.5, quoting in `format=flowed` | A line starting with `>` is a quoted line, as the RFC's quote marker is. The RFC recognises the marker only at the start of the line (column 0); this crate is more lenient on purpose and takes a `>` after leading white space as one too, since clients and mail lists indent quotes. The text is not otherwise read as flowed: soft line breaks (trailing space), space stuffing, quote depth (`>>`) and the `-- ` signature separator are not looked at. The reader works on the decoded body as it is. | partial: the `>` convention only |
//! | [HTML Living Standard](https://html.spec.whatwg.org/) §4.4.4 `<blockquote>`; [void elements](https://html.spec.whatwg.org/#void-elements) | A `<blockquote>` is a quote. Void elements have no content and no end tag. The five legacy void elements html5ever knows (`basefont`, `bgsound`, `frame`, `keygen`, `param`) are not taken as void: the markup a sanitizer's allowlist keeps holds none. No HTML parsing rules are implemented. | partial: tags only |
//! | Mail client conventions (`clients.toml`, `attribution.toml`) | The introducing line, Outlook's `-----Original Message-----` divider and its translations, and the `class` and `id` values Gmail (`gmail_quote`, `gmail_attr`), Yahoo (`yahoo_quoted`), Proton Mail (`protonmail_quote`), Thunderbird (`moz-cite-prefix`, `moz-forward-container`) and Outlook (`divRplyFwdMsg`, `appendonsend`) write. These are heuristics read from what clients do, not a specification, and a client may change what it writes. | implemented as heuristics |
//!
//! ## Not supported, and why
//!
//! - **A quote with the reply written under or between its parts** (bottom-posting, interleaved
//!   replies). There is no tail to fold: the reply is part of it. This is deliberate; folding it
//!   would hide the answer.
//! - **A message that is nothing but a quote.** There is nothing above the quote to read.
//! - **Signatures, `-- ` separators and footers.** They are not quotes.
//! - **Nested quote depth (`>>`) and per-level ranges.** The whole tail is returned as one range.
//! - **Quote starts that have no marker.** A client that writes the date and sender with no verb
//!   at all (Gmail in some languages) has nothing for the matcher to read, and is recognized
//!   only by its HTML class. The word list holds forms real clients write, not every language.
//! - **Outlook's divider in HTML.** In HTML Outlook is found by its header's `id`, not by the
//!   divider's words.
//! - **Telling an Outlook reply from an Outlook forward.** Both are written with the same divider
//!   and header; a forward from Outlook is folded like a reply.
//! - **Entities beyond the seven above, and unquoted attributes.** See above.
//! - **Rewriting or removing the quote.** The crate gives a range; what to do with it is the
//!   caller's.
//!
//! # Untrusted input
//!
//! Every byte reaching this crate is a stranger's. The bounds are the fields of [`Limits`]:
//!
//! | Field | Bounds | Default | When it is hit |
//! |---|---|---|---|
//! | [`max_input`](Limits::max_input) | bytes of text or markup read | 4 MiB | `text_tail` and `html_tail` return `None` without reading it |
//! | [`max_depth`](Limits::max_depth) | open elements the markup reader follows | 256, at most 512 | `html_tail` returns `None`; has no effect on `text_tail` |
//!
//! Time is linear in the input size for the text reader. The markup reader is linear in the
//! number of tags and text runs: one pass to build a node for each, one pass to find the nodes
//! that say nothing, and one descent through the last blocks. Each closing tag searches the open
//! elements, so the worst case is the input size times `max_depth`. Raw-text elements (`style`, `script`, `textarea`,
//! `title`) are scanned for their end tag once, and an unclosed one runs to the end. The matcher
//! reads at most 400 characters of a line and a few words after a phrase, so a very long line is
//! a paragraph and costs little.
//!
//! Memory: the text reader keeps nothing per line (it reads lines from the end, without
//! collecting them), and lower-cases at most 400 characters of a line to decide about it. The markup reader
//! keeps a node of about 100 bytes for each tag and text run, and a node can be as little as one
//! byte of input (a `<` that opens nothing is a text run of its own), so its memory is bounded
//! by about 120 bytes for each byte of input, and at the default limit by about 500 MB however
//! hostile the input; markup a person writes is a node for some tens of bytes. Lower
//! [`max_input`](Limits::max_input) to bound it tighter. The reader recurses with the nesting
//! only in the final descent, which `max_depth` bounds, and which is held to 512 whatever is
//! asked of [`with_max_depth`](Limits::with_max_depth), so that the stack cannot overflow.
//!
//! No input panics. A range returned is always at a character boundary of the input.
//!
//! # Defaults and why
//!
//! - **`max_input` is 4 MiB.** A reply a person reads is some tens of kilobytes, and a long
//!   thread quoted in full a few hundred; 4 MiB is past all of them, and it keeps the markup
//!   reader's memory bounded.
//! - **`max_depth` is 256, and never more than 512.** The reader recurses with depth, so the
//!   bound protects the stack, and is far past the nesting of the markup a mail client writes.
//!   A larger value asked for is held to 512.
//! - **An introduction ends in a colon.** A line that only mentions what someone wrote ("See what
//!   Ada wrote below") is text, and folding it would hide the sender's own words. The colon is
//!   `:` or the full-width `：`.
//! - **A phrase is matched as a whole word, outside a URL.** `rewrote` is not `wrote`, and a link
//!   such as `https://example.test/wrote` is not an introduction. The words after the phrase are
//!   at most four (the name German puts after its verb), and a line past 400 characters is a
//!   paragraph.
//! - **Folding needs something above.** Text or markup that starts with the quote has no tail,
//!   so a message is never folded away to nothing.
//!
//! # The languages
//!
//! The phrases that end an introduction, and the titles of Outlook's divider, are in
//! `attribution.toml`, one entry per language: English, French, German, Spanish, Italian,
//! Swedish/Danish/Norwegian, Dutch, Polish, Portuguese, Finnish, Chinese, Russian, Japanese,
//! Korean, Turkish, Czech, Slovak, Slovenian, Catalan, Romanian, Greek, Indonesian/Malay and
//! Vietnamese. [`languages`] lists them as [`Language`] values, read through getters: the phrases,
//! the dividers, the names of the header block under Outlook's divider and an example line of
//! each. Adding a language is a change to the file, and every reader of a quote knows it at once.
//! The classes and ids clients mark quotes with, and the lines they write over a forwarded
//! message, are in `clients.toml`.
//!
//! # Crate features
//!
//! None.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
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
mod clients;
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
/// Markup past [`Limits::max_input`], or nested past [`Limits::max_depth`], has no tail.
///
/// ```
/// use email_quote::Limits;
///
/// let html = "<p>Yes.</p><blockquote>Ten?</blockquote>";
/// let tail = email_quote::html_tail(html, &Limits::default()).expect("a quoted tail");
/// assert_eq!(&html[tail], "<blockquote>Ten?</blockquote>");
/// ```
#[must_use]
pub fn html_tail(html: &str, limits: &Limits) -> Option<Range<usize>> {
    html::tail(html, limits)
}

/// Where the quoted tail of the plain `text` starts, as a byte range to its end, at the start of
/// a line: a run of `>` lines at the end (blank lines among and after them), with the line or
/// two before it that introduce it, or Outlook's divider and everything under it. `None` when
/// there is no such tail or nothing above it.
///
/// Text past [`Limits::max_input`] has no tail.
///
/// ```
/// use email_quote::Limits;
///
/// let text = "Sounds good.\n\nOn Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n";
/// let tail = email_quote::text_tail(text, &Limits::default()).expect("a quoted tail");
/// assert_eq!(&text[tail], "On Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n");
/// ```
#[must_use]
pub fn text_tail(text: &str, limits: &Limits) -> Option<Range<usize>> {
    text::tail(text, limits)
}

#[cfg(test)]
mod tests {
    use super::Limits;

    /// [`super::text_tail`] with the default limits.
    fn text_tail(text: &str) -> Option<std::ops::Range<usize>> {
        super::text_tail(text, &Limits::default())
    }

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
                "Outlook's divider over a quoted message",
                "Fine by me.\n\n-----Original Message-----\nFrom: Ada\nSubject: Ten?\n\n> Ten?\n",
                Some("-----Original Message-----\nFrom: Ada\nSubject: Ten?\n\n> Ten?\n"),
            ),
            (
                "Outlook's divider over an unmarked message: it could be the writer's",
                "Fine by me.\n\n-----Original Message-----\nFrom: Ada\nSubject: Ten?\n\nTen?\n",
                None,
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
        assert_eq!(super::text_tail("Yes.\n> Ten?\n", &limits), None);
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
            let text = format!("Fine by me.\n\n-----{title}-----\nVon: Ada\n\n> Ten?\n");
            let tail = text_tail(&text).map(|range| &text[range]);
            assert_eq!(
                tail,
                Some(format!("-----{title}-----\nVon: Ada\n\n> Ten?\n").as_str()),
                "{title}"
            );
        }
    }

    /// Sixteen MiB of newlines is no memory beyond the text itself, and no tail.
    #[test]
    fn many_lines_are_read_without_collecting_them() {
        let limits = Limits::default().with_max_input(usize::MAX);
        let newlines = "\n".repeat(16 * 1024 * 1024);
        assert_eq!(super::text_tail(&newlines, &limits), None);
        let quoted = format!("Yes.\n{}", ">\n".repeat(2 * 1024 * 1024));
        assert_eq!(super::text_tail(&quoted, &limits), Some(5..quoted.len()));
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

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

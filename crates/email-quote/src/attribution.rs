//! The line that introduces a quote: "On Monday, Ada wrote:", "Am Dienstag schrieb Cy:".
//!
//! The words are `attribution.toml`'s, written into this crate when it is built, one entry per
//! language; this module is the typed reader and the one matcher. The folded tail of a reply
//! ([`html_tail`](crate::html_tail), [`text_tail`](crate::text_tail)) and a program's own readers
//! of a quote both ask it, so a language is added in the file and is known to every path at once.
//!
//! A line is read with its white space of every kind (no-break and narrow no-break spaces among
//! them) as one ASCII space between words, and without the marks that show nothing (zero-width
//! space and no-break, the left-to-right and right-to-left marks and the bidirectional embeddings
//! and isolates, which clients put round a name written in another script), so none of them
//! stands between a phrase and its colon or splits a phrase of two words.
//!
//! The caller decides that a quote follows the line; the match itself is a phrase on a word
//! boundary, then at most a short name, and the colon that ends the line (ASCII `:` or
//! full-width `：`). `rewrote` does not match `wrote`, "See what Ada wrote below" is not an
//! introduction for want of the colon, a match inside a URL does not count, and a line of dashes
//! is a rule, and rules are not people.

/// The longest line taken for an introduction rather than a paragraph, in characters.
pub(crate) const LONGEST: usize = 400;

/// The most words that may follow the phrase: the name German puts after its verb
/// ("schrieb Ada Lovelace:").
const NAME_WORDS: usize = 4;

/// What marks a token as a link rather than a word, so that a phrase inside it ("wrote" in
/// `https://example.test/wrote`) is not an introduction: a scheme's `://`, a bare host written
/// from `www.`, a `mailto:` address. A heuristic, not URL parsing: a line's tokens are cut at
/// white space and a link has none.
const URL_MARKERS: UrlMarkers = UrlMarkers {
    scheme_separator: "://",
    www_prefix: "www.",
    mailto_prefix: "mailto:",
};

/// The parts of [`URL_MARKERS`].
struct UrlMarkers {
    /// Inside the token: it has a scheme.
    scheme_separator: &'static str,
    /// Opens the token: a host written without a scheme.
    www_prefix: &'static str,
    /// Opens the token: an address with the `mailto:` scheme, which has no `//` after it.
    mailto_prefix: &'static str,
}

/// The colons that end an introduction: ASCII, and the full-width one CJK clients write.
const COLONS: [char; 2] = [':', '：'];

/// One language's way of introducing a quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Language {
    name: &'static str,
    phrases: &'static [&'static str],
    dividers: &'static [&'static str],
    headers: &'static [&'static str],
    example: &'static str,
}

impl Language {
    /// What to call it.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The lower-case phrases a client ends the line with before the sender's name and the colon.
    #[must_use]
    pub fn phrases(&self) -> &'static [&'static str] {
        self.phrases
    }

    /// The lower-case titles Outlook writes between dashes over the message it quotes
    /// (`-----Original Message-----`), when this language's differ from the others'. May be empty.
    #[must_use]
    pub fn dividers(&self) -> &'static [&'static str] {
        self.dividers
    }

    /// The lower-case names Outlook starts the lines of the header block under its divider with
    /// ("from", "sent", "to", "subject"), without the colon. Empty exactly when
    /// [`dividers`](Language::dividers) is.
    #[must_use]
    pub fn headers(&self) -> &'static [&'static str] {
        self.headers
    }

    /// A line a client of that language writes.
    #[must_use]
    pub fn example(&self) -> &'static str {
        self.example
    }
}

include!(concat!(env!("OUT_DIR"), "/languages.rs"));

/// The languages this crate knows an introduction in.
///
/// ```
/// assert!(email_quote::languages().iter().any(|language| language.name() == "English"));
/// ```
#[must_use]
pub fn languages() -> &'static [Language] {
    LANGUAGES
}

/// Whether `line` is the "so-and-so wrote:" line in front of a quote: one of the
/// [`languages`]' phrases on a word boundary, outside a URL, then at most a short name and the
/// colon (`:` or `：`) that ends the line. A line without the colon is not one.
///
/// ```
/// assert!(email_quote::is_attribution("On Mon, 3 Jun 2026, Ada <ada@example.test> wrote:"));
/// assert!(email_quote::is_attribution("Am 3. Juni 2026 schrieb Ada:"));
/// assert!(!email_quote::is_attribution("I rewrote the parser:"));
/// assert!(!email_quote::is_attribution("See what Ada wrote below"));
/// ```
#[must_use]
pub fn is_attribution(line: &str) -> bool {
    let line = line.trim();
    if !within_bound(line) {
        return false;
    }
    let line = normalised(line).to_lowercase();
    if line.is_empty() || is_dash_rule(&line) {
        return false;
    }
    languages()
        .iter()
        .flat_map(|language| language.phrases)
        .any(|phrase| ends_with_phrase(&line, phrase))
}

/// Whether `c` shows nothing and has no width of its own: the zero-width space and no-break, and
/// the marks that set the direction of text (left-to-right and right-to-left, the embeddings and
/// overrides, the isolates).
pub(crate) fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// `text` with each run of white space (of any kind, no-break spaces included) and of
/// [`invisible`] marks as one ASCII space, and none at either end.
pub(crate) fn normalised(text: &str) -> String {
    text.split(|c: char| c.is_whitespace() || invisible(c))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether the lower-case `line` holds `phrase` on word boundaries, outside a URL, followed by at
/// most a short name and a colon.
fn ends_with_phrase(line: &str, phrase: &str) -> bool {
    let first = phrase.chars().next();
    let last = phrase.chars().next_back();
    line.match_indices(phrase).any(|(at, _)| {
        let end = at + phrase.len();
        let before = line.get(..at).and_then(|head| head.chars().next_back());
        let after = line.get(end..).and_then(|rest| rest.chars().next());
        // A script written without spaces has no word to be a part of.
        let bounded = !joins(before, first) && !joins(after, last);
        bounded
            && !inside_url(line, at)
            && line
                .get(end..)
                .unwrap_or("")
                .trim()
                .strip_suffix(COLONS)
                .is_some_and(|name| name.split_whitespace().count() <= NAME_WORDS)
    })
}

/// Whether `neighbour` and the `edge` of a phrase are letters of one word.
fn joins(neighbour: Option<char>, edge: Option<char>) -> bool {
    let spaced = |c: char| !('\u{4e00}'..='\u{9fff}').contains(&c);
    neighbour.is_some_and(|n| n.is_alphanumeric() && spaced(n))
        && edge.is_some_and(|e| e.is_alphanumeric() && spaced(e))
}

fn inside_url(line: &str, index: usize) -> bool {
    let head = line.get(..index).unwrap_or("");
    let start = head.rfind(char::is_whitespace).map_or(0, |at| {
        at + head
            .get(at..)
            .and_then(|tail| tail.chars().next())
            .map_or(0, char::len_utf8)
    });
    let rest = line.get(index..).unwrap_or("");
    let end = rest
        .find(char::is_whitespace)
        .map_or(line.len(), |at| index + at);
    let Some(token) = line.get(start..end) else {
        return false;
    };
    token.contains(URL_MARKERS.scheme_separator)
        || token.starts_with(URL_MARKERS.www_prefix)
        || token.starts_with(URL_MARKERS.mailto_prefix)
}

/// Whether `line` is Outlook's divider over the message it quotes: a title between dashes, in
/// one of the [`languages`]' words.
pub(crate) fn is_divider(line: &str) -> bool {
    // Most lines have no dashes, and are not copied to be read.
    if !line.contains("--") {
        return false;
    }
    let line = normalised(line);
    if !(line.starts_with("--") && line.ends_with("--")) {
        return false;
    }
    let title = line.trim_matches('-').trim().to_lowercase();
    languages()
        .iter()
        .flat_map(|language| language.dividers)
        .any(|divider| *divider == title)
}

/// Whether `line` is one of the lines of the header block under Outlook's divider: a name of the
/// [`languages`]' `headers` and a colon ("From: Ada", "Sent: Monday", `*Von:* Ada`).
pub(crate) fn is_header(line: &str) -> bool {
    let line = normalised(line);
    let Some((name, _)) = line.trim_start_matches('*').split_once(COLONS) else {
        return false;
    };
    let name = name.trim().trim_matches('*').to_lowercase();
    languages()
        .iter()
        .flat_map(|language| language.headers)
        .any(|header| *header == name)
}

/// What ends a finished line: a full stop, `!`, `?` or a colon, ASCII or full-width.
const FINISHED: [char; 5] = ['.', '!', '?', ':', '：'];

/// Whether `half` and `line` are one introduction a client wrapped over two lines ("On Mon, 3
/// Jun 2026 at 10:00, Ada Lovelace" and "<ada@example.test> wrote:"): the second is one on its
/// own and starts mid-sentence, with the address's `<` or a small letter, and the first is
/// unfinished (no full stop, no colon) and holds a date or a time. A line above an introduction
/// that holds no number ("Thanks") is something the sender wrote, and the two together are one
/// introduction no longer than a line can be.
pub(crate) fn wrapped(half: &str, line: &str) -> bool {
    let half = half.trim();
    // Each line is held to the bound before the two are joined: the join of two long lines is
    // never built.
    within_bound(half)
        && within_bound(line)
        && line
            .trim_start()
            .starts_with(|c: char| c == '<' || c.is_lowercase())
        && !half.ends_with(FINISHED)
        && half.chars().any(char::is_numeric)
        && is_attribution(line)
        && is_attribution(&format!("{half} {line}"))
}

/// Whether `text`, trimmed, is no longer than an attribution line can be ([`LONGEST`] characters),
/// read no further than the bound.
fn within_bound(text: &str) -> bool {
    text.trim().chars().take(LONGEST + 1).count() <= LONGEST
}

fn is_dash_rule(line: &str) -> bool {
    let line = line.trim();
    line.len() >= 3
        && line.chars().any(|ch| matches!(ch, '-' | '_' | '=' | '*'))
        && line
            .chars()
            .all(|ch| matches!(ch, '-' | '_' | '=' | '*' | ' ' | '\t'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_consistent() {
        let mut names = Vec::new();
        for language in languages() {
            assert!(
                !names.contains(&language.name()),
                "{} twice",
                language.name()
            );
            names.push(language.name());
            assert!(!language.phrases().is_empty(), "{}", language.name());
            for phrase in language.phrases() {
                assert!(
                    !phrase.is_empty()
                        && *phrase == phrase.to_lowercase()
                        && phrase.trim() == *phrase,
                    "{}: {phrase:?} is not a lower-case phrase",
                    language.name()
                );
            }
            assert!(
                language
                    .phrases()
                    .iter()
                    .any(|phrase| language.example().to_lowercase().contains(phrase)),
                "{}: its example holds none of its phrases",
                language.name()
            );
        }
    }

    /// Every language's example is an introduction to the matcher.
    #[test]
    fn every_language_is_recognised() {
        for language in languages() {
            assert!(
                is_attribution(language.example()),
                "{}: {}",
                language.name(),
                language.example()
            );
        }
    }

    #[test]
    fn what_is_not_an_introduction_is_left_alone() {
        for line in [
            "I rewrote the parser:",
            "https://example.test/wrote",
            "----------",
            "",
            "He wrote that the plan, which nobody has seen, is final",
        ] {
            assert!(!is_attribution(line), "{line:?}");
        }
        assert!(is_attribution(
            "On Mon, 3 Jun 2026, Ada <ada@example.test> wrote:"
        ));
        assert!(is_attribution("Ada写道："));
    }

    /// The colon the docs promise is required, ASCII or full-width.
    #[test]
    fn an_introduction_ends_in_a_colon() {
        for line in [
            "See what Ada wrote below",
            "Ada wrote",
            "On Mon, Ada wrote.",
            "On Mon, Ada wrote: that it is final",
            "Ada 写道",
            "Am Dienstag schrieb Cy",
        ] {
            assert!(!is_attribution(line), "{line:?}");
        }
        for line in [
            "On Mon, Ada wrote:",
            "On Mon, Ada wrote :",
            "On Mon, Ada wrote:  ",
            "Ada 写道：",
            "Ada 写道:",
            "Le 3 mars, Bea a écrit :",
        ] {
            assert!(is_attribution(line), "{line:?}");
        }
    }

    /// The forms real clients write, in the languages the data names beyond the first dozen.
    #[test]
    fn the_wider_languages_are_recognised() {
        for line in [
            "Am 03.06.2026 um 10:00 hat Ada <ada@example.test> geschrieben:",
            "Ada <ada@example.test> schrieb am 03.06.2026 um 10:00:",
            "Op 3 jun. 2026 om 10:00 heeft Ada <ada@example.test> het volgende geschreven:",
            "W dniu 3 cze 2026 Ada <ada@example.test> napisała:",
            "po 3. 6. 2026 v 10:00 odesílatel Ada <ada@example.test> napsal:",
            "пн, 3 июн. 2026 г. Ada <ada@example.test> написала:",
            "2026. 6. 3. 오전 10:00, Ada <ada@example.test> 작성:",
            "Ada <ada@example.test> さんは書きました:",
            "3 Haz 2026 Pzt 10:00 tarihinde Ada <ada@example.test> şunu yazdı:",
        ] {
            assert!(is_attribution(line), "{line:?}");
        }
    }

    /// Outlook's divider, in the languages it is written in.
    #[test]
    fn the_divider_is_recognised_in_each_language() {
        for line in [
            "-----Original Message-----",
            "----- Original Message -----",
            "-----Ursprüngliche Nachricht-----",
            "-----Message d'origine-----",
            "-----Message d’origine-----",
            "-----Mensaje original-----",
            "-----Messaggio originale-----",
            "-----Oorspronkelijk bericht-----",
            "-----Исходное сообщение-----",
            "  -----原始邮件-----  ",
        ] {
            assert!(is_divider(line), "{line:?}");
        }
        for line in [
            "Original Message",
            "-----Something else-----",
            "-----",
            "",
            "----- Original Message",
        ] {
            assert!(!is_divider(line), "{line:?}");
        }
    }

    /// A line of any length is read in bounded time, and a very long one is a paragraph.
    #[test]
    fn a_long_line_is_a_paragraph() {
        let long = format!("{} wrote:", "a ".repeat(1_000_000));
        assert!(!is_attribution(&long));
    }

    /// Neither half of a wrapped introduction may be past the bound, however the other reads:
    /// a megabyte for a first line is refused before the two are joined.
    #[test]
    fn a_wrapped_introduction_is_held_to_the_bound_before_it_is_joined() {
        let long = format!("On Mon, 3 Jun 2026 {}", "a".repeat(1_000_000));
        assert!(!wrapped(&long, "<ada@example.test> wrote:"));
        assert!(!wrapped(
            "On Mon, 3 Jun 2026 at 10:00, Ada Lovelace",
            &format!("<{}> wrote:", "a".repeat(1_000_000))
        ));
    }

    /// A bidirectional mark, a zero-width space or a byte order mark at either end of a line does
    /// not stand between the phrase and its colon.
    #[test]
    fn marks_that_show_nothing_are_not_in_the_way() {
        for line in [
            "On Mon, Ada wrote:\u{200f}",
            "\u{200f}On Mon, Ada wrote:",
            "On Mon, Ada wrote:\u{200b}\u{feff}",
            "\u{202b}On Mon, \u{2067}Ada\u{2069} wrote:\u{202c}",
            "On Mon, Ada wrote\u{200e}:",
            "\u{200f}Am Dienstag schrieb Cy:\u{200e} ",
        ] {
            assert!(is_attribution(line), "{line:?}");
        }
        assert!(!is_attribution("\u{200f}\u{200b}"));
        assert!(is_divider("\u{feff}-----Original Message-----\u{200f}"));
    }

    /// A phrase of two words is matched with any run of any white space between them.
    #[test]
    fn a_phrase_of_two_words_is_matched_across_any_spaces() {
        for line in [
            "Le 3 mars, Bea a  ecrit :",
            "Le 3 mars, Bea a\u{a0}ecrit :",
            "Pe 3 iun. 2026, Ada a\u{202f}scris:",
            "Ada a\t\u{a0} scris:",
            "El dl., 3 de juny 2026, Ada ha\u{a0}escrit:",
        ] {
            assert!(is_attribution(line), "{line:?}");
        }
        assert!(is_divider("-----Original\u{a0}\u{a0}Message-----"));
        assert!(!is_attribution("Pe 3 iun. 2026, Ada ascris:"));
    }

    /// The header block under Outlook's divider, in the languages it is written in.
    #[test]
    fn a_header_line_is_a_name_of_the_data_and_a_colon() {
        for line in [
            "From: Ada <ada@example.test>",
            "Sent: Monday, June 3, 2026 10:00 AM",
            "Von: Ada",
            "Gesendet: Montag",
            "*Subject:* Ten?",
            "De : Ada",
            "发件人：Ada",
            "보낸  사람: Ada",
        ] {
            assert!(is_header(line), "{line:?}");
        }
        for line in ["Ten?", "Hello: Ada", "From Ada", "", "Dear Ada:"] {
            assert!(!is_header(line), "{line:?}");
        }
    }

    /// A line above an introduction is its first half only when it is an unfinished start of one.
    #[test]
    fn a_wrapped_introduction_is_told_from_a_line_above_it() {
        assert!(wrapped(
            "On Mon, 3 Jun 2026 at 10:00, Ada Lovelace",
            "<ada@example.test> wrote:"
        ));
        assert!(!wrapped("Thanks", "ada@example.test wrote:"));
        assert!(!wrapped("Thanks, 10 is fine.", "<ada@example.test> wrote:"));
        assert!(!wrapped("On Mon, 3 Jun 2026", "Ada wrote:"));
        assert!(!wrapped("", "<ada@example.test> wrote:"));
    }

    /// The data is read through getters.
    #[test]
    fn a_language_is_read_through_its_getters() {
        let german = languages()
            .iter()
            .find(|language| language.name() == "German")
            .expect("German is listed");
        assert!(german.phrases().contains(&"schrieb"));
        assert!(german.dividers().contains(&"ursprüngliche nachricht"));
        assert!(german.headers().contains(&"von"));
        assert_eq!(german.example(), "Am Dienstag schrieb Cy:");
        for language in languages() {
            assert_eq!(
                language.dividers().is_empty(),
                language.headers().is_empty(),
                "{}",
                language.name()
            );
        }
    }
}

//! The line that introduces a quote: "On Monday, Ada wrote:", "Am Dienstag schrieb Cy:".
//!
//! The words are `attribution.toml`'s, written into this crate when it is built, one entry per
//! language; this module is the typed reader and the one matcher. The folded tail of a reply
//! ([`html_tail`](crate::html_tail), [`text_tail`](crate::text_tail)) and a program's own readers
//! of a quote both ask it, so a language is added in the file and is known to every path at once.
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
#[non_exhaustive]
pub struct Language {
    /// What to call it.
    pub name: &'static str,
    /// The lower-case phrases a client ends the line with before the sender's name and the colon.
    pub phrases: &'static [&'static str],
    /// The lower-case titles Outlook writes between dashes over the message it quotes
    /// (`-----Original Message-----`), when this language's differ from the others'. May be empty.
    pub dividers: &'static [&'static str],
    /// A line a client of that language writes.
    pub example: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/languages.rs"));

/// The languages this crate knows an introduction in.
///
/// ```
/// assert!(email_quote::languages().iter().any(|language| language.name == "English"));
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
    if line.is_empty() || line.chars().take(LONGEST + 1).count() > LONGEST || is_dash_rule(line) {
        return false;
    }
    let line = line.to_lowercase();
    languages()
        .iter()
        .flat_map(|language| language.phrases)
        .any(|phrase| ends_with_phrase(&line, phrase))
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
    let line = line.trim();
    if !(line.starts_with("--") && line.ends_with("--")) {
        return false;
    }
    let title = line.trim_matches('-').trim().to_lowercase();
    languages()
        .iter()
        .flat_map(|language| language.dividers)
        .any(|divider| *divider == title)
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
            assert!(!names.contains(&language.name), "{} twice", language.name);
            names.push(language.name);
            assert!(!language.phrases.is_empty(), "{}", language.name);
            for phrase in language.phrases {
                assert!(
                    !phrase.is_empty()
                        && *phrase == phrase.to_lowercase()
                        && phrase.trim() == *phrase,
                    "{}: {phrase:?} is not a lower-case phrase",
                    language.name
                );
            }
            assert!(
                language
                    .phrases
                    .iter()
                    .any(|phrase| language.example.to_lowercase().contains(phrase)),
                "{}: its example holds none of its phrases",
                language.name
            );
        }
    }

    /// Every language's example is an introduction to the matcher.
    #[test]
    fn every_language_is_recognised() {
        for language in languages() {
            assert!(
                is_attribution(language.example),
                "{}: {}",
                language.name,
                language.example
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
}

//! Readers of what the sanitizer wrote, for the assertions of the `sanitize_*` targets.
//!
//! The output is what html5ever serializes: attribute values in double quotes with `&`, `"` and
//! the like as character references, text with `<` and `&` as references, no comments. The CSS
//! it holds is what cssparser serializes, so a string is in double quotes with its own escapes.
//! These readers lean on that and nothing else, and they are deliberately cruder than a parser:
//! anything they cannot read is left unchecked, never reported.

/// A start tag: its lower-case name and its attributes, names lower-cased, values as written
/// (character references not decoded).
#[derive(Debug)]
pub struct Tag {
    pub name: String,
    pub attrs: Vec<(String, String)>,
}

/// What a fragment of serialized HTML is made of.
#[derive(Debug, Default)]
pub struct Scan {
    pub tags: Vec<Tag>,
    /// The text of each `<style>` element, as written.
    pub styles: Vec<String>,
}

fn is_space(byte: u8) -> bool {
    byte.is_ascii_whitespace()
}

/// The start tags of `html`, and the text inside each `<style>`.
pub fn scan(html: &str) -> Scan {
    let bytes = html.as_bytes();
    let mut out = Scan::default();
    let mut at = 0;
    while at < bytes.len() {
        if bytes.get(at) != Some(&b'<') {
            at += 1;
            continue;
        }
        match bytes.get(at + 1) {
            // An end tag, a comment or a declaration: skip to its `>`.
            Some(b'/' | b'!' | b'?') => {
                at = bytes
                    .get(at..)
                    .and_then(|rest| rest.iter().position(|&b| b == b'>'))
                    .map_or(bytes.len(), |end| at + end + 1);
            }
            Some(_) => {
                let (tag, next) = start_tag(html, at + 1);
                at = next;
                if tag.name == "style" {
                    let close = html
                        .get(at..)
                        .and_then(|rest| rest.to_ascii_lowercase().find("</style"))
                        .map_or(html.len(), |end| at + end);
                    out.styles
                        .push(html.get(at..close).unwrap_or_default().to_owned());
                    at = close;
                }
                out.tags.push(tag);
            }
            None => break,
        }
    }
    out
}

/// The tag whose name starts at `from` (just past its `<`), and where the text after its `>`
/// starts.
fn start_tag(html: &str, from: usize) -> (Tag, usize) {
    let bytes = html.as_bytes();
    let byte = |at: usize| bytes.get(at).copied();
    let text = |a: usize, b: usize| html.get(a..b).unwrap_or_default();
    let mut at = from;
    while byte(at).is_some_and(|b| !is_space(b) && b != b'>' && b != b'/') {
        at += 1;
    }
    let name = text(from, at).to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while byte(at).is_some_and(|b| is_space(b) || b == b'/') {
            at += 1;
        }
        match byte(at) {
            None => break,
            Some(b'>') => {
                at += 1;
                break;
            }
            Some(_) => {}
        }
        let name_from = at;
        // A name never starts at `=`; stepping past it keeps the loop moving.
        at += 1;
        while byte(at).is_some_and(|b| !is_space(b) && b != b'=' && b != b'>' && b != b'/') {
            at += 1;
        }
        let attr = text(name_from, at).to_ascii_lowercase();
        while byte(at).is_some_and(is_space) {
            at += 1;
        }
        let mut value = "";
        if byte(at) == Some(b'=') {
            at += 1;
            while byte(at).is_some_and(is_space) {
                at += 1;
            }
            match byte(at) {
                Some(quote @ (b'"' | b'\'')) => {
                    at += 1;
                    let start = at;
                    while byte(at).is_some_and(|b| b != quote) {
                        at += 1;
                    }
                    value = text(start, at);
                    at += 1;
                }
                _ => {
                    let start = at;
                    while byte(at).is_some_and(|b| !is_space(b) && b != b'>') {
                        at += 1;
                    }
                    value = text(start, at);
                }
            }
        }
        attrs.push((attr, value.to_owned()));
    }
    (Tag { name, attrs }, at)
}

/// `value` with the character references the serializers write decoded: `&quot;`, `&#39;`,
/// `&lt;`, `&gt;`, `&nbsp;` and `&amp;`.
pub fn decode(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", "\u{a0}")
        .replace("&amp;", "&")
}

/// A URL as a browser reads its scheme: lower-cased, with the white space and control
/// characters it skips taken out.
pub fn scheme_text(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The functions CSS can fetch or run with, which the scrub writes as `none` (`css.rs`,
/// `FETCHING`).
const FETCHING: &[&str] = &[
    "url",
    "src",
    "image",
    "image-set",
    "-webkit-image-set",
    "cross-fade",
    "-webkit-cross-fade",
    "element",
    "-moz-element",
    "-moz-image-rect",
    "-webkit-canvas",
    "-webkit-attr",
    "paint",
    "attr",
    "alphaimageloader",
    "expression",
];

/// The properties that are code in some engine, whose declaration goes (`css.rs`, `RUNNING`).
const RUNNING: &[&str] = &["behavior", "-moz-binding", "-ms-behavior"];

/// The `position` values a declaration may keep (`css.rs`, `PLACED`).
const PLACED: &[&str] = &[
    "static",
    "relative",
    "absolute",
    "inherit",
    "initial",
    "unset",
    "revert",
    "revert-layer",
];

/// `css` without its strings (each becomes `""`) and without each backslash escape: what is
/// left is the CSS that is not text, which is where a function or a keyword is written.
pub fn without_strings(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut chars = css.chars();
    let mut quote = None;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') => {
                chars.next();
            }
            (Some(q), c) if c == q => {
                quote = None;
                out.push('"');
                out.push('"');
            }
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, c) => out.push(c),
        }
    }
    out
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || !byte.is_ascii()
}

/// Whether `rest` (lower case, no strings) calls a function `name`: `name(`, not as the end of
/// a longer name.
fn calls(rest: &str, name: &str) -> bool {
    let call = format!("{name}(");
    rest.match_indices(&call).any(|(at, _)| {
        at.checked_sub(1)
            .and_then(|before| rest.as_bytes().get(before))
            .is_none_or(|&byte| !is_ident_byte(byte))
    })
}

/// Whether `rest` has the at-rule `@name`, not as the start of a longer name.
fn has_at_rule(rest: &str, name: &str) -> bool {
    let at_rule = format!("@{name}");
    rest.match_indices(&at_rule).any(|(at, _)| {
        rest.as_bytes()
            .get(at + at_rule.len())
            .is_none_or(|&byte| !is_ident_byte(byte))
    })
}

/// The deepest nesting of brackets in `rest`.
fn depth(rest: &str) -> usize {
    rest.chars()
        .fold((0usize, 0usize), |(now, deepest), c| match c {
            '(' | '[' | '{' => (now + 1, deepest.max(now + 1)),
            ')' | ']' | '}' => (now.saturating_sub(1), deepest),
            _ => (now, deepest),
        })
        .1
}

/// The declarations in `rest`: the text from one `;`, `{` or `}` to the next `;` or `}`, outside
/// brackets of any other kind, and not inside a block that is a custom property's value
/// (`--x:{...}`). `top_only` (a `style` attribute) leaves out declarations inside a `{}` block;
/// otherwise (a style sheet) only those inside one are declarations, since text outside any
/// block is a rule's prelude, which a browser applies nothing from.
fn declarations(rest: &str, top_only: bool) -> Vec<&str> {
    let mut found = Vec::new();
    let mut blocks: Vec<bool> = Vec::new();
    let mut parens = 0usize;
    let mut start = 0;
    for (at, c) in rest.char_indices() {
        let hidden = blocks.iter().any(|&value| value) || top_only != blocks.is_empty();
        match c {
            '(' | '[' => parens += 1,
            ')' | ']' => parens = parens.saturating_sub(1),
            '{' if parens == 0 => {
                let before = rest.get(start..at).unwrap_or_default().trim_end();
                blocks.push(before.ends_with(':'));
                start = at + 1;
            }
            '}' if parens == 0 => {
                if !hidden {
                    found.push(rest.get(start..at).unwrap_or_default());
                }
                blocks.pop();
                start = at + 1;
            }
            ';' if parens == 0 => {
                if !hidden {
                    found.push(rest.get(start..at).unwrap_or_default());
                }
                start = at + 1;
            }
            _ => {}
        }
    }
    let hidden = blocks.iter().any(|&value| value) || top_only != blocks.is_empty();
    if !hidden {
        found.push(rest.get(start..).unwrap_or_default());
    }
    found
}

/// Panics when `css`, which came out of the CSS scrub, still has what the scrub says it takes
/// out: a function that fetches or runs, `@import`, a declaration of a property that is code, a
/// `position` that is not on the allowlist, a comment other than its own empty `/**/`, a bare `<`, or brackets nested far past
/// `max_depth`.
///
/// `declarations_only` is for the text of a `style` attribute, where a `{` is not a rule's block
/// and `position` is looked at only outside one.
pub fn assert_scrubbed(css: &str, max_depth: usize, declarations_only: bool) {
    let rest = without_strings(css).to_ascii_lowercase();
    for name in FETCHING {
        assert!(
            !calls(&rest, name),
            "{name}( survived the CSS scrub: {css:?}"
        );
    }
    // In a `style` attribute an at-rule is not CSS a browser reads (and its `url()` is gone
    // with the rest); in a sheet `@import` must not be left.
    assert!(
        declarations_only || !has_at_rule(&rest, "import"),
        "@import survived: {css:?}"
    );
    // The scrub writes an empty `/**/` where it took something out, so that the tokens on
    // either side cannot run together; any other comment is one it let through.
    assert!(
        !rest.replace("/**/", " ").contains("/*"),
        "a comment survived: {css:?}"
    );
    assert!(!rest.contains('<'), "a bare < survived: {css:?}");
    // The walk enters at most `max_depth` levels; one more is slack for how a rule's block
    // is counted.
    assert!(
        depth(&rest) <= max_depth + 1,
        "nesting {} past {max_depth}: {css:?}",
        depth(&rest)
    );
    for declaration in declarations(&rest, declarations_only) {
        let Some((property, value)) = declaration.split_once(':') else {
            continue;
        };
        let property = property.trim();
        assert!(
            !RUNNING.contains(&property),
            "a declaration of {property} survived: {css:?}"
        );
        if property == "position" {
            let value = value.trim();
            let value = value.strip_suffix("important").map_or(value, |before| {
                before.trim_end().trim_end_matches('!').trim_end()
            });
            assert!(
                PLACED.contains(&value),
                "position:{value} survived the CSS scrub: {css:?}"
            );
        }
    }
}

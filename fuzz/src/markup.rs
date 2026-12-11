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

/// The declarations in `css` as a browser reads them, with `cssparser` (the tokenizer the
/// scrub reads with, which follows CSS Syntax): each `property: value` that starts a declaration
/// in a style attribute (`declarations_only`) or in a `{}` block of a sheet, lower-cased, with
/// the value's text. Nothing inside a function, a `()` or a `[]` is a declaration; a `{}` block in
/// a value is one only under a property that is not a custom property (`--x: {...}` is a value).
fn css_declarations(css: &str, declarations_only: bool) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut parser = cssparser::Parser::new(css);
    read_declarations(&mut parser, declarations_only, &mut found);
    found
}

fn read_declarations(
    parser: &mut cssparser::Parser<'_>,
    in_list: bool,
    found: &mut Vec<(String, String)>,
) {
    use cssparser::Token;
    let mut at_start = in_list;
    let mut property: Option<String> = None;
    let mut value_from = None;
    let finish = |parser: &cssparser::Parser<'_>,
                  property: &mut Option<String>,
                  value_from: &mut Option<cssparser::SourcePosition>,
                  found: &mut Vec<(String, String)>| {
        if let (Some(name), Some(from)) = (property.take(), value_from.take()) {
            let value = parser
                .slice_from(from)
                .trim_end_matches(';')
                .trim()
                .to_ascii_lowercase();
            found.push((name, value));
        }
    };
    while let Ok(token) = parser.next_including_whitespace_and_comments() {
        let token = token.clone();
        match token {
            Token::WhiteSpace(_) | Token::Comment(_) => {}
            Token::Semicolon => {
                finish(parser, &mut property, &mut value_from, found);
                at_start = in_list;
            }
            Token::Ident(name) if at_start && property.is_none() => {
                property = Some(name.to_ascii_lowercase());
                at_start = false;
            }
            Token::Colon if property.is_some() && value_from.is_none() => {
                value_from = Some(parser.position());
            }
            Token::CurlyBracketBlock => {
                let custom = property
                    .as_deref()
                    .is_some_and(|name| name.starts_with("--"));
                // Only a custom property takes a `{}` block as its value. Anywhere else, CSS
                // Syntax gives up on the declaration and reads it again as a nested rule: what came
                // before the block is the rule's prelude (`position:x{...}` is a rule whose
                // selector is `position:x`), and the block holds declarations.
                let custom_value = value_from.is_some() && custom;
                if !custom_value {
                    property = None;
                    value_from = None;
                }
                let _ = parser.parse_nested_block(|inner| {
                    if !custom_value {
                        read_declarations(inner, true, found);
                    }
                    Ok::<(), cssparser::ParseError<()>>(())
                });
                if !custom_value {
                    at_start = in_list;
                }
            }
            Token::Function(_) | Token::ParenthesisBlock | Token::SquareBracketBlock => {
                if value_from.is_none() {
                    property = None;
                    at_start = false;
                }
                let _ = parser.parse_nested_block(|_| Ok::<(), cssparser::ParseError<()>>(()));
            }
            _ => {
                if value_from.is_none() {
                    property = None;
                    at_start = false;
                }
            }
        }
    }
    finish(parser, &mut property, &mut value_from, found);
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
    assert!(!has_at_rule(&rest, "import"), "@import survived: {css:?}");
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
    for (property, value) in css_declarations(css, declarations_only) {
        assert!(
            !RUNNING.contains(&property.as_str()),
            "a declaration of {property} survived: {css:?}"
        );
        if property == "position" {
            let value = value
                .strip_suffix("important")
                .map_or(value.as_str(), |before| {
                    before.trim_end().trim_end_matches('!').trim_end()
                });
            assert!(
                PLACED.contains(&value),
                "position:{value} survived the CSS scrub: {css:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::css_declarations;

    fn names(css: &str, declarations_only: bool) -> Vec<String> {
        css_declarations(css, declarations_only)
            .into_iter()
            .map(|(property, value)| format!("{property}:{value}"))
            .collect()
    }

    /// The oracle finds what a browser would apply, and only that.
    #[test]
    fn the_oracle_reads_declarations_as_a_browser_does() {
        assert_eq!(names("a{position:fixed}", false), ["position:fixed"]);
        assert_eq!(
            names("position:fixed;color:red", true),
            ["position:fixed", "color:red"]
        );
        assert_eq!(
            names("a{b{position:FIXED !important}}", false),
            ["position:fixed !important"]
        );
        assert_eq!(
            names("@media x{a{position:fixed}}", false),
            ["position:fixed"]
        );
        assert_eq!(
            names("a{&:hover{position:fixed}}", false),
            ["position:fixed"]
        );
        // An escape spells the same name.
        assert_eq!(names("a{p\\6fsition:fixed}", false), ["position:fixed"]);
        // Top-level text in a sheet is a prelude, not a declaration.
        assert!(names("position:fixed", false).is_empty());
        // Inside a function's arguments nothing is a declaration.
        assert!(
            names("a{width:x(b{position:fixed})}", false)
                .iter()
                .all(|d| !d.starts_with("position"))
        );
        // A custom property's block is its value.
        assert!(
            names("a{--x:{position:fixed}}", false)
                .iter()
                .all(|d| !d.starts_with("position"))
        );
        // A `{}` block in an ordinary property's value makes it a nested rule, not a
        // declaration: the selector here is `position:x`, and `color` is inside it.
        assert_eq!(
            names("a{position:x{color:red}y:z}", false),
            ["color:red", "y:z"]
        );
    }
}

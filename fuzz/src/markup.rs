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

/// What a browser's tokenizer finds in `css` that the scrub must not leave: each fetching
/// function or `url()` by name, each at-rule by name, each comment's text, each `<`, and the
/// deepest nesting of blocks. Read with `cssparser`, as the scrub reads and as CSS Syntax says,
/// so a name spelled with escapes is found, and text that only looks like a call (`#url(` is a
/// hash and a `(`; a `url(` with a space or a control character in it is a bad URL, which a
/// browser drops) is not.
#[derive(Default)]
struct Tokens {
    calls: Vec<String>,
    at_rules: Vec<String>,
    comments: Vec<String>,
    less_than: bool,
    depth: usize,
}

fn css_tokens(css: &str) -> Tokens {
    let mut found = Tokens::default();
    read_tokens(&mut cssparser::Parser::new(css), 0, &mut found);
    found
}

fn read_tokens(parser: &mut cssparser::Parser<'_>, depth: usize, found: &mut Tokens) {
    use cssparser::Token;
    found.depth = found.depth.max(depth);
    while let Ok(token) = parser.next_including_whitespace_and_comments() {
        let token = token.clone();
        match &token {
            Token::Function(name) => found.calls.push(name.to_ascii_lowercase()),
            Token::UnquotedUrl(_) => found.calls.push("url".to_owned()),
            Token::AtKeyword(name) => found.at_rules.push(name.to_ascii_lowercase()),
            Token::Comment(text) => found.comments.push((*text).to_owned()),
            Token::Delim('<') | Token::CDO => found.less_than = true,
            _ => {}
        }
        if matches!(
            token,
            Token::Function(_)
                | Token::ParenthesisBlock
                | Token::SquareBracketBlock
                | Token::CurlyBracketBlock
        ) {
            let _ = parser.parse_nested_block(|inner| {
                read_tokens(inner, depth + 1, found);
                Ok::<(), cssparser::ParseError<()>>(())
            });
        }
    }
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

/// Whether the block of the at-rule `name` holds declarations (`Some(true)`), rules
/// (`Some(false)`), or nothing a browser reads (`None`, an at-rule it does not know), as CSS
/// Syntax and each at-rule's spec say. `in_style_rule` is whether the at-rule sits inside a style
/// rule's block, where a conditional group rule (`@media`, `@supports`, ...) holds declarations
/// as its parent does; at a sheet's top level it holds rules.
fn at_rule_holds(name: &str, in_style_rule: bool) -> Option<bool> {
    let name = ["-webkit-", "-moz-", "-ms-", "-o-"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name);
    match name {
        // A keyframe's selectors (`from`, `50%`), each with a block of declarations.
        "keyframes" => Some(false),
        "media" | "supports" | "container" | "layer" | "scope" | "starting-style" | "document" => {
            Some(in_style_rule)
        }
        "font-face"
        | "page"
        | "counter-style"
        | "property"
        | "font-palette-values"
        | "viewport"
        | "position-try"
        | "view-transition" => Some(true),
        _ => None,
    }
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
    // The at-rule whose prelude is being read, if any: what its block holds depends on it.
    let mut at_rule: Option<String> = None;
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
                at_rule = None;
                at_start = in_list;
            }
            Token::AtKeyword(name) if value_from.is_none() => {
                at_rule = Some(name.to_ascii_lowercase());
                property = None;
                at_start = false;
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
                // A style rule's block holds declarations; an at-rule's holds what that at-rule
                // takes, or nothing a browser reads when it does not know the at-rule.
                let holds = match at_rule.take() {
                    _ if custom_value => None,
                    None => Some(true),
                    Some(name) => at_rule_holds(&name, in_list),
                };
                let _ = parser.parse_nested_block(|inner| {
                    if let Some(declarations) = holds {
                        read_declarations(inner, declarations, found);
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
    let tokens = css_tokens(css);
    for name in FETCHING {
        assert!(
            !tokens.calls.iter().any(|call| call == name),
            "{name}( survived the CSS scrub: {css:?}"
        );
    }
    assert!(
        !tokens.at_rules.iter().any(|name| name == "import"),
        "@import survived: {css:?}"
    );
    // The scrub writes an empty `/**/` where it took something out, so that the tokens on
    // either side cannot run together; any other comment is one it let through.
    assert!(
        tokens.comments.iter().all(String::is_empty),
        "a comment survived: {css:?}"
    );
    assert!(!tokens.less_than, "a bare < survived: {css:?}");
    // The walk enters at most `max_depth` levels; one more is slack for how a rule's block
    // is counted.
    assert!(
        tokens.depth <= max_depth + 1,
        "nesting {} past {max_depth}: {css:?}",
        tokens.depth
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
        ); // An at-rule's block holds what that at-rule takes.
        assert!(names("@keyframes a{position:fixed}", false).is_empty());
        assert_eq!(names("@keyframes a{from{top:0}}", false), ["top:0"]);
        assert_eq!(
            names("@media x{a{position:fixed}}", false),
            ["position:fixed"]
        );
        assert_eq!(
            names("a{@media x{position:fixed}}", false),
            ["position:fixed"]
        );
        assert_eq!(names("@font-face{src:x}", false), ["src:x"]);
        assert!(names("@unknown{position:fixed}", false).is_empty());
    }

    /// The token oracle finds what a browser would fetch or run, and not what only looks like it.
    #[test]
    fn the_oracle_reads_calls_as_a_browser_does() {
        let calls = |css: &str| super::css_tokens(css).calls;
        assert_eq!(calls("a{b:url(x)}"), ["url"]);
        assert_eq!(calls("a{b:URL( 'x' )}"), ["url"]);
        assert_eq!(calls("a{b:\\75 rl(x)}"), ["url"]);
        assert_eq!(calls("a{b:image-set(x 1x)}"), ["image-set"]);
        // A hash and a parenthesis, not a call.
        assert!(calls("a{b:#url(x)}").is_empty());
        // A bad URL: a browser drops it.
        assert!(calls("a{b:url(x y)}").is_empty());
        assert!(calls("a{b:'url(x)'}").is_empty());
        assert_eq!(super::css_tokens("@IMPORT x;").at_rules, ["import"]);
        assert_eq!(super::css_tokens("a/**/b/*c*/").comments, ["", "c"]);
        assert_eq!(super::css_tokens("a{b{c(d)}}").depth, 3);
    }
}

//! The sender's CSS, kept for a sealed frame with everything that could reach the network or
//! run taken out.
//!
//! The frame's own network refuses what the reader did not consent to, so this is the second
//! wall, not the first: a renderer that fetched whatever CSS named would still be handed nothing
//! to fetch. The CSS is tokenized with `cssparser` (the tokenizer the renderer's own engine
//! uses, so an escape such as `u\72l(` is decoded here exactly as it would be there) and written
//! back token by token, leaving out:
//! - every function that takes a URL or a string that is one (`url()`, `src()`, `image()`,
//!   `image-set()`, `cross-fade()`, `element()`, `paint()`, `attr()` and their vendor forms) and
//!   an unquoted `url(...)` token, each written as `none`, and `expression()`, which an old
//!   engine ran as code;
//! - `@import` rules, which load another sheet;
//! - declarations of `behavior` and `-moz-binding`, matched as a declaration's property name,
//!   never inside a selector or a longer name;
//! - declarations of `position` whose value is not exactly `static`, `relative`, `absolute` or a
//!   CSS-wide keyword (and `!important`): a sender's element that stays where the reader's own
//!   interface would be could pose as it, and a `var()` or `env()` could be `fixed`. `absolute`
//!   and `relative` stay: the frame is a box of its own, and they place nothing outside it;
//! - comments, bad tokens, `<!--`/`-->` and a bare `<`: CSS has no use for them, and a `<` is
//!   the only way a sheet's text could read as markup. A `<` inside a string is written escaped;
//! - what nests past [`Limits::max_css_depth`](crate::Limits::max_css_depth): the declaration or
//!   rule holding it is dropped.
//!
//! With a reserved prefix (`app-`), an identifier, an `#id` or a class that starts with it is
//! written with an `x-` before it, and an attribute selector that names its stem (`app`) anywhere
//! (as its tokens decode) is written as one no element has (`[x-app]`), so no rule of the
//! sender's reaches an element of the program's own by its name.
//!
//! Strings and identifiers are written back with `cssparser`'s serializer, so `content: "\2022"`
//! survives as the bullet it names.
//!
//! Background images a sender laid out in CSS are therefore never shown, even after the reader
//! allows remote images: only an `<img>`'s address is on the consented list.

use cssparser::{
    ParseError, Parser, ParserState, ToCss, Token, TokenSerializationType, serialize_identifier,
    serialize_string,
};
use std::borrow::Cow;
use std::fmt;

/// The at-rule that loads another sheet, dropped whole (without its `@`).
const IMPORT_RULE: &str = "import";

/// The property whose value is held to [`PLACED`]. Every declaration of it is read by the walk,
/// and a text that names it never takes the plain path.
const POSITION: &str = "position";

/// The `!important` flag's word (after its `!`), which a kept `position` may carry.
const IMPORTANT: &str = "important";

/// What a function that fetches, and a url token, is written as: a keyword every property that
/// took the function can still parse.
const NONE: &str = "none";

/// Functions whose arguments name something to fetch or run. Each call becomes `none`.
///
/// `attr()` is here because CSS Values 5 lets it build a `<url>` from an attribute the sender
/// wrote.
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

/// Properties that are code in some engine: the whole declaration goes.
const RUNNING: &[&str] = &["behavior", "-moz-binding", "-ms-behavior"];

/// The `position` values a declaration may have and be kept: the ones that place an element in
/// the frame's own flow or inside its nearest positioned box. The CSS-wide keywords stay too, as
/// they can only give `static` (or what the sender's own other declaration said). Everything
/// else (`fixed`, `sticky`, a value built from `var()` or `env()`, any function, a name this
/// list has not heard of) is dropped with its declaration: the rule is an allowlist, so a
/// spelling nobody thought of is refused.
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

/// At-rules whose block holds rules rather than declarations, so the walk goes into it as into
/// a sheet. The block of any other at-rule is read as declarations.
const GROUPING: &[&str] = &[
    "media",
    "supports",
    "document",
    "-moz-document",
    "layer",
    "container",
    "scope",
    "starting-style",
    "keyframes",
    "-webkit-keyframes",
];

/// What a run of CSS is: a sheet's rules, a block's declarations (a `style` attribute is one),
/// or the inside of a function or a bracket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Context {
    Rules,
    Declarations,
    Value,
}

/// The names a program keeps for itself: the `app-` of `app-inset`, and what `app` alone means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Prefix {
    /// ASCII lower case, ending in `-` or `_`.
    text: String,
    /// `text` without its trailing punctuation.
    stem: String,
}

impl Prefix {
    /// `raw`, when it is a prefix: ASCII letters, digits, `-` and `_`, starting with a letter or
    /// digit and ending in `-` or `_`.
    pub(crate) fn new(raw: &str) -> Option<Prefix> {
        let text = raw.to_ascii_lowercase();
        let stem = text.trim_end_matches(['-', '_']).to_owned();
        let valid = !stem.is_empty()
            && stem.len() < text.len()
            && stem.starts_with(|c: char| c.is_ascii_alphanumeric())
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        valid.then_some(Prefix { stem, text })
    }

    /// Whether `name` is one of the program's own: it starts with the prefix, in any case.
    pub(crate) fn owns(&self, name: &str) -> bool {
        name.get(..self.text.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&self.text))
    }

    /// Whether the decoded `text` holds the stem as the start of a name: at its end or before a
    /// character that cannot continue a word.
    fn says(&self, text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        lower.match_indices(&self.stem).any(|(at, _)| {
            lower
                .get(at + self.stem.len()..)
                .and_then(|rest| rest.chars().next())
                .is_none_or(|next| !next.is_alphanumeric())
        })
    }
}

/// What a scrub is told besides the CSS.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Settings<'a> {
    pub(crate) prefix: Option<&'a Prefix>,
    pub(crate) max_depth: usize,
}

/// Whether `css` has nothing the walk would change: no escape, no `<`, no at-rule, no comment, no
/// function or url token, neither code-running property, and no bracket nested past the limit.
/// Most inline styles are like this. `position:` is let through only by the walk, which reads its
/// value.
fn plainly_safe(css: &str, cx: &Settings<'_>) -> bool {
    !css.bytes()
        .any(|b| matches!(b, b'\\' | b'<' | b'@' | b'(' | b'/'))
        && bracket_depth(css) <= cx.max_depth
        && !RUNNING.iter().any(|name| contains_ci(css, name))
        && !contains_ci(css, POSITION)
        && !cx
            .prefix
            .is_some_and(|prefix| contains_ci(css, &prefix.stem))
}

/// How deep `{` and `[` nest in `css`, read as bytes: a bracket inside a string counts too, which
/// only sends such a sheet through the walk.
fn bracket_depth(css: &str) -> usize {
    css.bytes()
        .fold((0_usize, 0_usize), |(now, deepest), b| match b {
            b'{' | b'[' => (now + 1, deepest.max(now + 1)),
            b'}' | b']' => (now.saturating_sub(1), deepest),
            _ => (now, deepest),
        })
        .1
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    !needle.is_empty()
        && hay
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// `css`, read as `context`, with nothing in it that fetches or runs.
pub(crate) fn scrub<'a>(css: &'a str, context: Context, cx: &Settings<'_>) -> Cow<'a, str> {
    if plainly_safe(css, cx) {
        return Cow::Borrowed(css);
    }
    let mut parser = Parser::new(css);
    let mut out = Out {
        css: String::with_capacity(css.len()),
        last: TokenSerializationType::Nothing,
        depth: 0,
        overflow: false,
    };
    walk(&mut parser, context, &mut out, cx);
    if out.overflow {
        // Nested past the limit with no declaration or rule round it to drop: nothing is kept.
        return Cow::Owned(String::new());
    }
    Cow::Owned(out.css)
}

/// The scrubbed CSS, and the kind of the token written last.
///
/// The walk drops tokens (comments, `<`, `<!--`) and writes some anew (`none`, a number in its
/// shortest form), so two tokens can end up side by side that the parser would read back as one:
/// `a/**/b` would become the identifier `ab`, `a` before `.0` the identifier `a0`. Each write
/// puts the empty comment `/**/` between two such tokens, as CSS's own serializer does, so a
/// second scrub reads the tokens the first one wrote.
struct Out {
    css: String,
    last: TokenSerializationType,
    /// How many brackets and functions are open.
    depth: usize,
    /// A block nested past the limit was skipped; whoever holds the declaration or rule it was
    /// in drops that.
    overflow: bool,
}

impl Out {
    /// Write `text`, the serialization of one token of kind `kind`.
    fn token(&mut self, kind: TokenSerializationType, text: &str) {
        if self.last.needs_separator_when_before(kind) {
            self.css.push_str("/**/");
        }
        self.css.push_str(text);
        self.last = kind;
    }

    /// Take back everything written since `mark`, and the overflow that asked for it.
    fn rewind(&mut self, mark: usize) {
        self.css.truncate(mark);
        self.last = TokenSerializationType::Nothing;
        self.overflow = false;
    }

    /// The mark after a nested block was written: where the writing ends now, or, when the block
    /// nested past the limit, `mark` again with what was written since taken back.
    fn settle(&mut self, mark: usize) -> usize {
        if self.overflow {
            self.rewind(mark);
            mark
        } else {
            self.css.len()
        }
    }
}

/// What the walk is reading, and what it has to remember of it.
#[derive(Debug)]
enum Mode {
    /// A sheet's rules, with the at-keyword the rule being read began with, until its block or
    /// `;`.
    Rules { at_rule: Option<String> },
    /// A block's declarations, with whether the next token starts one: at the head of a block
    /// and after each `;`.
    Declarations { at_start: bool },
    /// The inside of a function or a bracket.
    Value,
}

impl Mode {
    fn of(context: Context) -> Mode {
        match context {
            Context::Rules => Mode::Rules { at_rule: None },
            Context::Declarations => Mode::Declarations { at_start: true },
            Context::Value => Mode::Value,
        }
    }
}

/// The walk's state between tokens: the mode, and where the declaration or rule being written
/// began in `out`, to take it back whole.
#[derive(Debug)]
struct Walk {
    mode: Mode,
    mark: usize,
}

impl Walk {
    /// The state after `token`, which has been read from `parser`; what it writes goes to `out`.
    /// The parser is the tokenizer's cursor: a step reads ahead in it (to skip a declaration, to
    /// look at a value) or enters the block the token opened.
    fn step(
        self,
        parser: &mut Parser<'_>,
        token: &Token<'_>,
        out: &mut Out,
        cx: &Settings<'_>,
    ) -> Walk {
        let Walk { mode, mark } = self;
        match token {
            Token::WhiteSpace(space) => {
                out.token(token.serialization_type(), space);
                return Walk { mode, mark };
            }
            Token::Comment(_)
            | Token::CDO
            | Token::CDC
            | Token::BadString(_)
            | Token::Delim('<') => return Walk { mode, mark },
            // `@import` fetches a sheet. It only works first in a sheet, but it is dropped
            // wherever it turns up, so no reader of the output has to know that: with the rest
            // of its statement where it could be one, on its own inside a value.
            Token::AtKeyword(name) if name.eq_ignore_ascii_case(IMPORT_RULE) => {
                return match mode {
                    Mode::Value => Walk { mode, mark },
                    Mode::Rules { at_rule } => {
                        skip_declaration(parser);
                        Walk {
                            mode: Mode::Rules { at_rule },
                            mark,
                        }
                    }
                    Mode::Declarations { .. } => {
                        skip_declaration(parser);
                        Walk {
                            mode: Mode::Declarations { at_start: true },
                            mark,
                        }
                    }
                };
            }
            _ => {}
        }
        let mode = match mode {
            Mode::Rules { at_rule } => match &token {
                Token::AtKeyword(name) => Mode::Rules {
                    at_rule: Some(name.to_ascii_lowercase()),
                },
                Token::Semicolon => Mode::Rules { at_rule: None },
                Token::CurlyBracketBlock => {
                    let inner = match at_rule.as_deref() {
                        Some(name) if GROUPING.contains(&name) => Context::Rules,
                        _ => Context::Declarations,
                    };
                    block(parser, '{', '}', inner, out, cx);
                    return Walk {
                        mode: Mode::Rules { at_rule: None },
                        mark: out.settle(mark),
                    };
                }
                _ => Mode::Rules { at_rule },
            },
            Mode::Declarations { at_start } => {
                if at_start
                    && let Token::Ident(name) = &token
                    && (RUNNING
                        .iter()
                        .any(|running| name.eq_ignore_ascii_case(running))
                        || (name.eq_ignore_ascii_case(POSITION) && !position_kept(parser)))
                {
                    skip_declaration(parser);
                    return Walk {
                        mode: Mode::Declarations { at_start },
                        mark,
                    };
                }
                if matches!(token, Token::CurlyBracketBlock) {
                    // A nested rule's block (`&:hover { ... }`).
                    block(parser, '{', '}', Context::Declarations, out, cx);
                    return Walk {
                        mode: Mode::Declarations { at_start: true },
                        mark: out.settle(mark),
                    };
                }
                Mode::Declarations {
                    at_start: matches!(token, Token::Semicolon),
                }
            }
            Mode::Value => Mode::Value,
        };
        write(parser, token, out, cx);
        let in_value = matches!(mode, Mode::Value);
        if out.overflow && !in_value {
            // A bracket in this declaration or rule's own words nested too deep: the rest of it
            // is passed over with it.
            out.rewind(mark);
            let mode = match mode {
                Mode::Declarations { .. } => {
                    skip_declaration(parser);
                    Mode::Declarations { at_start: true }
                }
                Mode::Rules { .. } | Mode::Value => {
                    skip_rule(parser);
                    Mode::Rules { at_rule: None }
                }
            };
            return Walk { mode, mark };
        }
        let mark = if matches!(token, Token::Semicolon) && !in_value {
            out.css.len()
        } else {
            mark
        };
        Walk { mode, mark }
    }
}

/// Write `parser`'s tokens, read as `context`, into `out`: each token is a step of the [`Walk`].
/// The loop is the parser's own, since a step may read ahead in it.
fn walk(parser: &mut Parser<'_>, context: Context, out: &mut Out, cx: &Settings<'_>) {
    let mut walking = Walk {
        mode: Mode::of(context),
        mark: out.css.len(),
    };
    while let Ok(token) = parser.next_including_whitespace_and_comments().cloned() {
        if out.overflow && context == Context::Value {
            // Nested past the limit below here: whoever holds the declaration drops it all.
            break;
        }
        walking = walking.step(parser, &token, out, cx);
    }
}

/// Whether the declaration just started, whose name was `position`, is kept: it is
/// `position : <placed> [! important]` and nothing else. The tokens are read as the engine reads
/// them (escapes decoded, comments and whitespace between them skipped), so `f\69xed` is `fixed`
/// and a `var(` is a function, however it is spelled. The parser is put back where it was.
fn position_kept(parser: &mut Parser<'_>) -> bool {
    let state: ParserState = parser.state();
    let kept = placed(parser);
    parser.reset(&state);
    kept
}

fn placed(parser: &mut Parser<'_>) -> bool {
    if !matches!(parser.next(), Ok(Token::Colon)) {
        return false;
    }
    match parser.next() {
        Ok(Token::Ident(value)) if PLACED.iter().any(|it| value.eq_ignore_ascii_case(it)) => {}
        _ => return false,
    }
    match parser.next() {
        Err(_) | Ok(Token::Semicolon) => true,
        Ok(Token::Delim('!')) => {
            matches!(parser.next(), Ok(Token::Ident(word)) if word.eq_ignore_ascii_case(IMPORTANT))
                && matches!(parser.next(), Err(_) | Ok(Token::Semicolon))
        }
        Ok(_) => false,
    }
}

/// Whether the bracket block just opened names one of the program's own, by what its tokens say
/// once decoded (`a\70p` is `app`): an identifier or string that holds the stem not followed by
/// a letter or digit, so `app-inset` and the prefix `app` match and `apple` does not. The block
/// is read through and the parser put back where it was, so it is still the caller's to read.
/// Best-effort: a name split across two selectors or built by a substring match
/// (`[class*=pp-ins]`) is not seen, which is why a program's own elements should also carry
/// their rules inline. A block nested past the limit counts as naming one.
fn names_own(parser: &mut Parser<'_>, prefix: &Prefix, max_depth: usize, depth: usize) -> bool {
    fn read(inner: &mut Parser<'_>, prefix: &Prefix, max_depth: usize, depth: usize) -> bool {
        // What each token says: whether it names one of the program's own, or `Err` for a block
        // past the limit, which is not entered (the parser steps over it on the next read).
        let mut says = std::iter::from_fn(|| {
            let token = inner
                .next_including_whitespace_and_comments()
                .ok()
                .cloned()?;
            Some(match &token {
                Token::Ident(text) | Token::QuotedString(text) => Ok(prefix.says(text)),
                Token::ParenthesisBlock
                | Token::SquareBracketBlock
                | Token::CurlyBracketBlock
                | Token::Function(_) => {
                    if depth >= max_depth {
                        Err(())
                    } else {
                        Ok(inner
                            .parse_nested_block(|nested| {
                                Ok::<bool, ParseError<()>>(read(
                                    nested,
                                    prefix,
                                    max_depth,
                                    depth + 1,
                                ))
                            })
                            .unwrap_or(false))
                    }
                }
                _ => Ok(false),
            })
        });
        says.try_fold(false, |named, says| says.map(|says| named | says))
            .unwrap_or(true)
    }
    let state = parser.state();
    let named = parser
        .parse_nested_block(|inner| {
            Ok::<bool, ParseError<()>>(read(inner, prefix, max_depth, depth + 1))
        })
        .unwrap_or(false);
    parser.reset(&state);
    named
}

/// Write one token that is not structure the walk itself reads.
fn write(parser: &mut Parser<'_>, token: &Token<'_>, out: &mut Out, cx: &Settings<'_>) {
    match token {
        Token::Ident(name) | Token::IDHash(name) | Token::Hash(name)
            if cx.prefix.is_some_and(|prefix| prefix.owns(name)) =>
        {
            let hash = if matches!(token, Token::Ident(_)) {
                ""
            } else {
                "#"
            };
            let ident = format!("{hash}x-{}", Identifier(name));
            out.token(token.serialization_type(), &unmarked(&ident));
        }
        Token::Function(name) if FETCHING.iter().any(|f| name.eq_ignore_ascii_case(f)) => {
            out.token(TokenSerializationType::Ident, NONE);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a fetching function is dropped whole: its arguments are skipped and not read"
            )]
            let _ = parser.parse_nested_block(|_| Ok::<(), ParseError<()>>(()));
        }
        Token::UnquotedUrl(_) | Token::BadUrl(_) => out.token(TokenSerializationType::Ident, NONE),
        Token::QuotedString(text) => {
            let quoted = Quoted(text).to_string();
            out.token(token.serialization_type(), &quoted.replace('<', "\\3c "));
        }
        Token::Function(name) => {
            let ident = Identifier(name).to_string();
            out.token(token.serialization_type(), &unmarked(&ident));
            block(parser, '(', ')', Context::Value, out, cx);
        }
        Token::ParenthesisBlock => block(parser, '(', ')', Context::Value, out, cx),
        Token::SquareBracketBlock
            if cx
                .prefix
                .is_some_and(|prefix| names_own(parser, prefix, cx.max_depth, out.depth)) =>
        {
            // An attribute selector reaching for the program's names matches nothing instead, in
            // whatever context it turns up in (`:is([class^=app-])` too).
            let stem = cx.prefix.map_or("", |prefix| prefix.stem.as_str());
            out.token(token.serialization_type(), "[");
            out.token(TokenSerializationType::Nothing, &format!("x-{stem}"));
            out.token(Token::CloseSquareBracket.serialization_type(), "]");
        }
        Token::SquareBracketBlock => block(parser, '[', ']', Context::Value, out, cx),
        Token::CurlyBracketBlock => block(parser, '{', '}', Context::Value, out, cx),
        other => out.token(
            other.serialization_type(),
            &unmarked(&other.to_css_string()),
        ),
    }
}

/// An identifier, written as `cssparser`'s serializer has it.
struct Identifier<'a>(&'a str);

impl fmt::Display for Identifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        serialize_identifier(self.0, f)
    }
}

/// A string, written as `cssparser`'s serializer has it, in double quotes.
struct Quoted<'a>(&'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        serialize_string(self.0, f)
    }
}

/// `css` with each `<` written as the escape `\3c `. An identifier spelling `<` is serialized
/// `\<`, and in a sheet's raw text that `<` still opens a tag: `\3c/style>` would come back out
/// as `\</style>`, ending the sheet and leaving what follows it as markup.
fn unmarked(css: &str) -> Cow<'_, str> {
    if !css.contains('<') {
        return Cow::Borrowed(css);
    }
    Cow::Owned(css.replace("\\<", "\\3c ").replace('<', "\\3c "))
}

/// The block just opened, between `open` and `close`, its inside read as `context`. Past the
/// depth limit it is not entered (the parser steps over it whole) and `out` says so.
fn block(
    parser: &mut Parser<'_>,
    open: char,
    close: char,
    context: Context,
    out: &mut Out,
    cx: &Settings<'_>,
) {
    if out.depth >= cx.max_depth {
        out.overflow = true;
        return;
    }
    let kind = match open {
        '(' => TokenSerializationType::OpenParen,
        _ => TokenSerializationType::Other,
    };
    out.token(kind, open.encode_utf8(&mut [0; 4]));
    out.depth += 1;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the walk only ever returns `Ok`; a block that cannot be entered has nothing to write"
    )]
    let _ = parser.parse_nested_block(|inner| {
        walk(inner, context, out, cx);
        Ok::<(), ParseError<()>>(())
    });
    out.depth -= 1;
    out.token(
        TokenSerializationType::Other,
        close.encode_utf8(&mut [0; 4]),
    );
}

/// Pass over the rest of a declaration or an at-rule's prelude, through its `;` or to the end of
/// the block it is in (the parser steps over nested blocks whole).
fn skip_declaration(parser: &mut Parser<'_>) {
    std::iter::from_fn(|| {
        parser
            .next()
            .ok()
            .map(|token| matches!(token, Token::Semicolon))
    })
    .any(|ends| ends);
}

/// Pass over the rest of a rule: through its `;`, or to its block, which the parser steps over
/// whole on the next read.
fn skip_rule(parser: &mut Parser<'_>) {
    std::iter::from_fn(|| {
        parser
            .next()
            .ok()
            .map(|token| matches!(token, Token::Semicolon | Token::CurlyBracketBlock))
    })
    .any(|ends| ends);
}

/// Every `<style>` element's text in markup the sanitizer serialized, scrubbed as a sheet.
///
/// The serializer writes a style element's text raw, and escapes `<` in the text of every other
/// element and in attribute values, so `<style` in the markup opens a style element and nothing
/// else. The text ends where the parser that reads it back ends it: at `</style` followed by a
/// tab, a line feed, a form feed, a carriage return, a space, `/` or `>` (the tokenizer's rule
/// for the end of RAWTEXT), or at the end of the markup. A `</style` followed by anything else
/// (`</stylex>`, `</style1>`) is text of the sheet, and the sheet goes on past it: ending it
/// there would leave the rest unscrubbed, which a browser reads as the same sheet.
pub(crate) fn scrub_style_elements(html: &str, cx: &Settings<'_>) -> String {
    std::iter::successors(Some(cut_style(html, cx)), |cut| {
        cut.rest.map(|rest| cut_style(rest, cx))
    })
    .fold(String::with_capacity(html.len()), |out, cut| {
        out + cut.head + &cut.sheet
    })
}

/// A piece of markup cut at its first `<style>` element.
struct StyleCut<'a> {
    /// The markup up to and with the element's opening tag; all of it when there is no element.
    head: &'a str,
    /// The element's sheet, scrubbed.
    sheet: Cow<'a, str>,
    /// What follows the sheet; `None` when there was no element to cut at.
    rest: Option<&'a str>,
}

/// `markup` cut at its first `<style>` element's opening tag and the end of its text (see
/// [`scrub_style_elements`]).
fn cut_style<'a>(markup: &'a str, cx: &Settings<'_>) -> StyleCut<'a> {
    let tag_end = find_tag(markup, "<style", false).and_then(|open| {
        markup
            .get(open..)
            .and_then(|tail| tail.find('>'))
            .map(|end| open + end + 1)
    });
    match tag_end {
        None => StyleCut {
            head: markup,
            sheet: Cow::Borrowed(""),
            rest: None,
        },
        Some(tag_end) => {
            let body = markup.get(tag_end..).unwrap_or("");
            let close = find_tag(body, "</style", true).unwrap_or(body.len());
            StyleCut {
                head: markup.get(..tag_end).unwrap_or(""),
                sheet: scrub(body.get(..close).unwrap_or(""), Context::Rules, cx),
                rest: Some(body.get(close..).unwrap_or("")),
            }
        }
    }
}

/// Where `name` (ASCII, `<style` or `</style`) first occurs in `hay`, ignoring ASCII case, as the
/// start of a tag of that name: followed by a tab, a line feed, a form feed, a carriage return, a
/// space, `/` or `>`, or by the end of `hay` when `at_end` says that is a tag too. A hit followed
/// by anything else is passed over. One pass over the bytes, and it stops at the first match: a
/// document of many style elements is read once in all.
fn find_tag(hay: &str, name: &str, at_end: bool) -> Option<usize> {
    let bytes = hay.as_bytes();
    let name = name.as_bytes();
    bytes
        .windows(name.len())
        .enumerate()
        .find_map(|(at, window)| {
            let named = window.eq_ignore_ascii_case(name);
            let ends = match bytes.get(at + name.len()) {
                None => at_end,
                Some(next) => matches!(next, b'\t' | b'\n' | 0x0c | b'\r' | b' ' | b'/' | b'>'),
            };
            (named && ends).then_some(at)
        })
}

#[cfg(test)]
#[path = "css_tests.rs"]
mod tests;

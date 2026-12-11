//! Untrusted email HTML made safe to show: an allowlist sanitizer on
//! [ammonia](https://docs.rs/ammonia), a CSS scrub that takes out everything that fetches or
//! runs, and limits on what it will read.
//!
//! A program that shows mail from strangers calls [`Sanitizer::sanitize`] with the message's
//! HTML and gets back a fragment to put in a sealed frame, a count of the remote fetches it
//! removed, and (when the sender's CSS is kept) the `<body>` styling the fragment cannot carry.
//! Markup it cannot handle within its [`Limits`] is refused with an [`Error`], and the caller
//! shows the message as text.
//!
//! # Design claims
//!
//! - **No I/O.** Nothing here opens a file, a socket or a clock. What the program does with the
//!   markup is its own.
//! - **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
//! - **No panic on any input.** The crate denies `unwrap`, `expect`, `panic!` and indexing in its
//!   own code, and [`Builder::build`] refuses the one configuration that would make ammonia
//!   assert. A panic inside a hook the caller gives to [`Builder::style_attribute`] is the
//!   caller's, and leaves the sanitizer usable.
//! - **Bounded work.** Input size, output size, element nesting and the number of elements the
//!   parser builds are held to [`Limits`] and to the length of the markup, before ammonia builds a
//!   tree; see [Untrusted input](#untrusted-input).
//! - **Shown in a sandbox.** The output is safe to put in a frame that is sealed (no scripts, its own
//!   network policy) or in a box that contains its painting (`contain: paint`, or an iframe with
//!   `sandbox`). Under [`Css::Scrubbed`] a sender's `position: absolute` and animations are kept,
//!   and they reach no further than the box they are drawn in; a program that puts the output in
//!   its own page without one of those lets a sender's element cover the program's interface.
//! - **Refuses rather than guesses.** What cannot be shown safely is removed, not repaired into
//!   something that might be safe; markup past a limit is an error, not a truncation.
//! - **Reads back as itself.** The markup is cleaned twice, so that what is returned parses to
//!   the tree it was written from. A removed element's children stay where it stood, which can
//!   leave markup a parser reads as another tree (a `<table>` left inside a `<p>`); the second
//!   pass cleans the tree the first pass's output really is.
//! - **A `Sanitizer` is `Send + Sync`** and cheap to clone. Build it once: building one is a few
//!   dozen sets and maps, which cost more than cleaning a short reply.
//!
//! # Getting started
//!
//! Sanitize a message with the defaults: remote images blocked, the sender's CSS removed.
//!
//! ```
//! use email_sanitize::Sanitizer;
//!
//! # fn main() -> Result<(), email_sanitize::Error> {
//! let safe = Sanitizer::default().sanitize(
//!     r#"<p onclick="steal()">hi</p><script>alert(1)</script><img src="https://t.example/p.gif">"#,
//! )?;
//! assert!(safe.as_str().contains("hi"));
//! assert!(!safe.as_str().contains("onclick"));
//! assert!(!safe.as_str().contains("script"));
//! // The tracking pixel is dropped and counted, so the program can offer to load it.
//! assert_eq!(safe.blocked_remote(), 1);
//! # Ok(())
//! # }
//! ```
//!
//! Keep the sender's layout for a frame that draws the message as it was written, with the
//! program's own class names reserved:
//!
//! ```
//! use email_sanitize::{Css, Sanitizer};
//!
//! # fn main() -> Result<(), email_sanitize::Error> {
//! let sanitizer = Sanitizer::builder()
//!     .css(Css::Scrubbed)
//!     .reserved_prefix("app-")
//!     .build()?;
//! let safe = sanitizer.sanitize(
//!     r##"<body bgcolor="#fff"><style>p{background:url(https://t.example/x)}</style><p class="app-bar">Hi</p></body>"##,
//! )?;
//! assert!(!safe.as_str().contains("t.example"));
//! assert!(!safe.as_str().contains("app-bar"));
//! // The fragment has no `<body>`; its colours are here for the frame's own.
//! assert_eq!(safe.body_style(), Some("background-color:#fff"));
//! # Ok(())
//! # }
//! ```
//!
//! After the reader chooses to load remote images, list exactly what the markup will fetch:
//!
//! ```
//! use email_sanitize::{RemoteImages, Sanitizer};
//!
//! # fn main() -> Result<(), email_sanitize::Error> {
//! let sanitizer = Sanitizer::builder().remote_images(RemoteImages::Allowed).build()?;
//! let safe = sanitizer.sanitize(r#"<img src="https://t.example/p.gif">"#)?;
//! assert_eq!(safe.remote_fetches(), ["https://t.example/p.gif"]);
//! assert_eq!(safe.blocked_remote(), 0);
//! # Ok(())
//! # }
//! ```
//!
//! A message past a limit is refused, and the program shows it as text:
//!
//! ```
//! use email_sanitize::{ErrorKind, Limit, Sanitizer};
//!
//! let err = Sanitizer::default().sanitize(&"<div>".repeat(1000)).unwrap_err();
//! assert_eq!(err.kind(), &ErrorKind::LimitExceeded(Limit::Depth));
//! ```
//!
//! The CSS scrub is also available on its own, for a `style` attribute
//! ([`scrub_declarations`]) or a `<style>` element's text ([`scrub_stylesheet`]).
//!
//! # Standards
//!
//! | Specification | What this crate does with it | Status |
//! |---|---|---|
//! | [HTML Living Standard, parsing](https://html.spec.whatwg.org/multipage/parsing.html) | Parsing and serializing is html5ever's, through ammonia. This crate parses markup once more with html5ever's tree builder, into a sink that keeps no content, to count the elements it builds and how deep they nest before and after the cleaning; reads the first `<body>` tag with html5ever's tokenizer; and finds the end of a `<style>` element's text by the tokenizer's rule for RAWTEXT. | implemented, by html5ever |
//! | [CSS Syntax Level 3](https://www.w3.org/TR/css-syntax-3/), tokenizing | The scrub reads CSS with cssparser's tokenizer, so an escape such as `u\72l(` decodes as an engine decodes it, and writes tokens back one by one. It does not parse properties or values beyond the ones named under [What the CSS scrub keeps and drops](#what-the-css-scrub-keeps-and-drops). | partial: the tokenizer and block structure only |
//! | [RFC 2392](https://www.rfc-editor.org/rfc/rfc2392) `cid:` URLs | A `cid:` URL is a part of the same message and never a fetch: it is kept on `src` and `href`, not counted, not listed in [`Sanitized::remote_fetches`]. The crate does not resolve it: the program embeds the part itself after sanitizing. The Content-ID syntax is not checked. | partial: the scheme is recognized, resolution is the caller's |
//! | Remote image policy ([`RemoteImages`]) | `http` and `https` addresses of what the page fetches when drawn (`src`, `srcset`, `poster`, `background`) are removed and counted by default, and kept and listed only after the caller asks. | implemented (this crate's own policy) |
//!
//! ## What the CSS scrub keeps and drops
//!
//! Under [`Css::Scrubbed`] the sender's `<style>` sheets, `style` attributes, `class`, `id` and
//! the old presentational attributes (`bgcolor`, `width`, `height`, `align`, `valign`, `border`,
//! `cellpadding`, `cellspacing`, `color`, `face`, `size`) are kept, and the `font` and `center`
//! elements with them, because mail written for old clients is laid out with them. Everything
//! CSS can do that reaches the network, runs, or leaves the sender's own box is taken out first:
//!
//! - **Functions that fetch** are written as `none`: `url()` and an unquoted `url(...)` token,
//!   `src()`, `image()`, `image-set()`, `cross-fade()`, `element()`, `paint()`, `attr()` (CSS
//!   Values 5 lets it build a URL from an attribute the sender wrote) and their vendor forms
//!   (`-webkit-image-set`, `-moz-element`, `-moz-image-rect`, `-webkit-canvas`...). A background
//!   image laid out in CSS is therefore never shown, even after the reader allows remote images:
//!   only an `<img>`'s address is on the list the reader consented to.
//! - **Code** goes the same way or whole: `expression()` (which an old engine ran) is written as
//!   `none`, and a declaration of `behavior`, `-ms-behavior` or `-moz-binding` is dropped.
//! - **`@import`** is dropped whole: it loads another sheet.
//! - **Positioning.** A `position` declaration is kept only when its value is exactly `static`,
//!   `relative`, `absolute` or a CSS-wide keyword (`inherit`, `initial`, `unset`, `revert`,
//!   `revert-layer`), with or without `!important`. `fixed` and `sticky` let a sender's element
//!   stay where the reader's own interface would be and pose as it, and a `var()` or `env()`
//!   could say `fixed`. It is an allowlist, read as an engine reads it (escapes decoded, comments
//!   skipped), so a spelling nobody thought of is refused. `absolute` and `relative` stay: the
//!   frame is a box of its own and they place nothing outside it.
//! - **Anything that could read as markup.** Comments, bad tokens, `<!--`, `-->` and a bare `<`
//!   are dropped, and a `<` inside a string is written as an escape, so a sheet cannot end its
//!   own `<style>` element.
//! - **Anything nested past [`Limits::max_css_depth`]**: the declaration or rule holding it.
//!
//! Strings and identifiers are written back with cssparser's serializer, so `content: "\2022"`
//! survives as the bullet it names. Animations and transitions are kept, so a hostile message
//! can spend a frame's time, and `position: absolute` can cover the rest of its own frame.
//! Neither reaches outside the frame; a program that cares caps them with its renderer, or draws
//! with [`Css::Removed`].
//!
//! The scrub is the second wall, not the first: the frame's own network is meant to refuse what
//! the reader did not consent to, so a renderer that fetched whatever CSS named would still be
//! handed nothing to fetch.
//!
//! ## What the HTML sanitizer keeps and drops
//!
//! Elements and attributes are ammonia's allowlist (`a`, `img`, tables, lists, headings, text
//! phrasing elements and the like, with the attributes ammonia lists for each), less `cite` on
//! `blockquote`, `del`, `ins` and `q`: a URL nothing draws, which a reader can mistake for the
//! sender's own page. Comments are removed.
//!
//! URLs keep `http`, `https`, `mailto` and `cid` only. A relative URL is refused. `javascript:`,
//! `data:` and `file:` are removed with their attribute, so a sender's `data:` images do not get
//! through. Links get `target="_blank"` and `rel="noopener noreferrer"`.
//!
//! Elements a browser never draws as text go with their content, so that content does not come
//! out as loose text above or inside the letter: `title`, `template`, `xml` (Outlook's and
//! Word's settings), `svg`, `iframe`, `noembed`, `noframes`, `audio`, `video`, `canvas`,
//! `select`, `datalist`, `option`, and ammonia's own `script` and `style` (the latter kept as a
//! sheet under [`Css::Scrubbed`]), and `noscript` (no mail client runs script, and the parser
//! reads its content as raw text, so it would come out as escaped markup). `object`, `embed`,
//! `textarea`, `button` and `math` are not on that list because a mail client does draw their
//! content; the element itself is still removed.
//!
//! `math` is removed with the MathML elements in it, and ammonia's own namespace check removes,
//! with its subtree, any element inside a MathML (or SVG) subtree that the parser would read in
//! another namespace than the element it is under. The text of the MathML elements stays as plain
//! text, not as formatted math.
//!
//! ## Not supported, and why
//!
//! - **Scripts, event handlers, `javascript:` URLs.** Mail never needs them, and they are the
//!   attack. `script` is removed with its content, every `on*` attribute is not on the
//!   allowlist.
//! - **Forms and controls** (`form`, `input`, `button`, `textarea`, `select`). A form in a
//!   message is a phishing page with a submit button; mail clients do not submit them.
//! - **Frames and embeds** (`iframe`, `object`, `embed`, `svg`, `audio`, `video`, `canvas`).
//!   Each loads or runs something the sender chose.
//! - **External stylesheets and head elements** (`link`, `base`, `meta`, `@import`). They fetch,
//!   or change how every other URL is read. `<head>` is no element in a fragment parse.
//! - **Anything that fetches when the message is drawn** without the caller's [`RemoteImages`]
//!   choice: `src`, `srcset`, `poster` and `background` on `http`/`https` URLs, and every CSS
//!   function in the list above. `data:` URLs are not offered as an alternative; a program that
//!   wants a message's inline images embeds them itself from the `cid:` references that stay.
//! - **Relative URLs.** A message has no base to resolve them against.
//! - **A `<body>`, `<html>` or `<head>`.** The output is a fragment. The body's own styling is
//!   returned separately ([`Sanitized::body_style`]) when CSS is kept.
//! - **Sanitizing text, Markdown or plain-text email.** This crate reads HTML.
//! - **Resolving `cid:` URLs, fetching remote images, or deciding when to.** The program does
//!   that, from [`Sanitized::remote_fetches`] and its own message parts.
//!
//! # Untrusted input
//!
//! Every byte reaching this crate is a stranger's. The bounds are the fields of [`Limits`]:
//!
//! | Field | Bounds | Default | When it is hit |
//! |---|---|---|---|
//! | [`max_input`](Limits::max_input) | bytes of markup one call reads | 16 MiB | `sanitize` returns [`ErrorKind::LimitExceeded`] with [`Limit::Input`] before reading any of it |
//! | [`max_output`](Limits::max_output) | bytes of markup written, checked on each of the two passes | 32 MiB | [`ErrorKind::LimitExceeded`] with [`Limit::Output`] |
//! | [`max_depth`](Limits::max_depth) | element nesting of the tree the parser builds, counted before ammonia runs and on each pass's output | 256 | [`ErrorKind::LimitExceeded`] with [`Limit::Depth`] |
//! | (none: the length of the markup) | elements the parser builds, counted with the nesting | four for each byte read, and 256, and 8 Mi at most | [`ErrorKind::LimitExceeded`] with [`Limit::Elements`] |
//! | [`max_css_depth`](Limits::max_css_depth) | nesting of brackets and functions in one run of CSS | 64 | the declaration or rule holding it is dropped; no error |
//!
//! [`scrub_declarations`] and [`scrub_stylesheet`] apply `max_css_depth` only.
//!
//! ## The nesting and element check
//!
//! A parser can build a far larger tree than the markup says. It repairs misnested formatting
//! elements by cloning them: in `<a><div></a>` it keeps the `div` open and re-opens a clone of the
//! `a` inside it, so repeating that nests one level deeper each round; and a formatting element
//! left open is rebuilt in front of the text after each end tag that popped it, so a run of
//! `<div><b i=0></div><div><b i=1></div>`, each with an attribute of its own, builds a number of
//! elements quadratic in the length. And an end tag the parser ignores (no `object`, `table`,
//! `marquee`, `applet`, `template`, `td`, `th` or `select` in scope for it to close) closes nothing,
//! so no count of the tags a sender wrote bounds either.
//!
//! The bound is on the real parse. Before ammonia sees the markup, it is parsed by html5ever's
//! own tree builder (the one ammonia uses, with its options and context) into a sink that stores
//! the shape of the tree and nothing of its content: which element is whose child, and how many
//! elements there are. The markup is fed in chunks of 4 KiB, and after each chunk the parse stops
//! and the message is refused if the tree has more elements than four for each byte of the markup (and 256)
//! ([`Limit::Elements`]), or nests deeper than `max_depth` ([`Limit::Depth`], which is also
//! reported when a message refused for its element count is deeper than the limit). What the
//! parser does between two checks is bounded by the square of a chunk, not of the message, so a
//! message built to make it spend quadratic time is refused after a few kilobytes of it. Ordinary
//! mail builds fewer elements than it has bytes by a wide margin (a tag is at least three bytes),
//! and sloppy mail (`<b><p>x</b></p>`, `<p><b>x</p>`, ten formatting elements left open and
//! rebuilt in front of the text of each short block) rebuilds a few elements for each block, which
//! the budget of four for each byte holds; the attacks build quadratically many.
//!
//! What is built is what ammonia's own tree builds, including the sink hooks the parser asks of
//! it: the sink records which MathML `annotation-xml` elements are HTML integration points (an
//! `encoding` of `text/html` or `application/xhtml+xml`, in any case), as ammonia's does,
//! because markup inside one nests as HTML and does not break out of the math.
//!
//! The depth is that of the tree after the parser's repairs, read from parent links when a chunk
//! says it may be too deep and once at the end; the document's root element the fragment parse
//! adds is not counted. The contents of a `<template>` are a tree of their own under the
//! template, and count.
//!
//! The same count is made of what each cleaning pass wrote, before the second pass reads the first
//! one's output and on the final markup, so the markup this crate returns is never deeper than
//! `max_depth`.
//!
//! The parser's tree builder, ammonia's walk of the tree, the serializer and the tree's drop are
//! iterative, so a deep message does not overflow this crate's stack; the bound is for the
//! program that reads the output (a renderer recurses with nesting) and for the time and memory
//! the repair costs. The count itself keeps about 40 bytes for each element built, at most four for each byte of the input, and 8 Mi in all.
//!
//! ## The output limit
//!
//! Cleaning does not copy. A parser repairs misnested formatting elements by cloning them, so
//! `<a><div></a>` repeated is about nine times larger when it is written back. `max_output`
//! bounds what is returned and what the second pass reads. It cannot bound what the first pass
//! builds before it writes it; that is bounded by `max_input`, the nesting and element check
//! (no more elements than four for each byte of the markup, nowhere deeper than `max_depth`), which holds the
//! parse before ammonia runs.
//!
//! ## Time, memory and panics
//!
//! - The size check reads a length. The nesting and element check is one more parse of the markup,
//!   by the tree builder into a sink that keeps the shape of the tree, stopped at the first chunk
//!   of 4 KiB that takes it past a bound: time that of the parser over the input, plus a read of
//!   the parent links when a chunk may have taken it too deep, and memory about 40 bytes for each
//!   element built (at most four for each byte of the input, and 8 Mi elements). It is made of the input and of what
//!   each of the two cleaning passes wrote. Text, comments and attributes are not kept, and the
//!   text of a `<style>` or a `<textarea>` is text to the tree builder, so a sheet that holds
//!   `<div>`s does not count as nesting.
//! - Cleaning is ammonia's: the parse and the serialization, each pass, over input held by the
//!   checks above. Peak memory is the input, the parser's tree for it, and up to two output
//!   strings of at most `max_output`. This crate does not bound the parser's own constant
//!   factors.
//! - The CSS scrub is one pass over the tokens, with recursion at most `max_css_depth` deep. With
//!   a reserved prefix, a bracketed selector is read ahead once to see whether it names a
//!   reserved name, so nested brackets can be read up to `max_css_depth` times over. Text with
//!   nothing in it the scrub would change is returned borrowed, unscanned beyond a byte check.
//! - The `<body>` read is one tokenizer pass that stops at the first `body` start tag, and does
//!   not start when the markup has no `<body` in it.
//! - No input panics.
//!
//! One call keeps its counts on the calling thread, so a call from inside a
//! [`Builder::style_attribute`] hook (which would reset the outer call's) is refused with
//! [`ErrorKind::Reentrant`].
//!
//! # Defaults and why
//!
//! | Option | Default | Why |
//! |---|---|---|
//! | [`Builder::remote_images`] | [`RemoteImages::Blocked`] | A remote image is a read receipt the sender did not ask permission for. The count in [`Sanitized::blocked_remote`] lets the program offer "load images" only on messages that have some. |
//! | [`Builder::css`] | [`Css::Removed`] | The sender's CSS is the largest part of what can go wrong, and plain markup reads fine without it. Opt in for a sealed frame. |
//! | [`Builder::limits`] | [`Limits::default`] | Generous for real mail (a message of tens of kilobytes to a few megabytes) and cheap to hold against a hostile sender. Output is twice the input limit because repair makes markup larger. |
//! | [`Builder::reserved_prefix`] | none | A program with elements of its own beside the sender's sets it; a sender's class, id and CSS then cannot name them. |
//! | [`Builder::style_attribute`] | no tags | `Css::Removed` keeps no `style` at all. A program that writes a few declarations of its own (an editor's) names the tags and rewrites each value. |
//!
//! Beyond the builder, some choices are fixed: links open in a new window with
//! `rel="noopener noreferrer"` so a linked page gets neither the opener nor the referrer; the
//! output is cleaned twice so it reads back as itself; the URL list is `http`, `https`, `mailto`
//! and `cid`, the two a reader can follow or choose to fetch from, one that writes, and one that
//! is a part of the message.
//!
//! ## Reserved names
//!
//! With `reserved_prefix("app-")`, a sender's `class` or `id` starting with it, in any case,
//! loses that name. Under [`Css::Scrubbed`], a class, `#id` or identifier in the sender's CSS
//! starting with it is written with `x-` before it, and an attribute selector that names its
//! stem (`app`, as its tokens decode, `a\70p` included) is written as one no element has. It is
//! best-effort: a name built by a substring match (`[class*=pp-in]`) is not seen, so give the
//! program's own elements their rules inline as well.
//!
//! ## Same parser, same generation
//!
//! The output is meant to be read by the HTML parser that wrote it. The workspace pins html5ever
//! to the generation ammonia uses; a program that parses this crate's output (to lower it to
//! blocks, say) should use that version and not another, because a parser differential is where
//! mutation XSS lives.
//!
//! # Crate features
//!
//! None. The crate has no optional behaviour.
#![forbid(unsafe_code)]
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

mod body;
mod count;
mod css;
mod error;
mod limits;
mod sanitizer;
mod vocabulary;

pub use error::{Config, Error, ErrorKind, Limit, Result};
pub use limits::Limits;
pub use sanitizer::{Builder, Css, RemoteImages, Sanitized, Sanitizer};

use std::borrow::Cow;

/// A declaration list (the value of a `style` attribute) with everything in it that fetches or
/// runs taken out: see [What the CSS scrub keeps and drops](crate#what-the-css-scrub-keeps-and-drops). Nothing is reserved, and nesting past
/// [`max_css_depth`](Limits::max_css_depth) drops the declaration holding it; no other bound of
/// `limits` applies.
///
/// Borrows `css` back when there was nothing to change.
///
/// ```
/// use email_sanitize::{Limits, scrub_declarations};
///
/// let limits = Limits::default();
/// let scrubbed = scrub_declarations("color:red;background:url(https://t.example/x)", &limits);
/// assert_eq!(scrubbed, "color:red;background:none");
///
/// let limits = limits.with_max_css_depth(1);
/// assert_eq!(scrub_declarations("color:red;width:calc((1px))", &limits), "color:red;");
/// ```
#[must_use]
pub fn scrub_declarations<'a>(css: &'a str, limits: &Limits) -> Cow<'a, str> {
    css::scrub(css, css::Context::Declarations, &settings(limits))
}

/// A stylesheet (the text of a `<style>` element) with everything in it that fetches or runs
/// taken out, and `@import` removed. Borrows `css` back when there was nothing to change. Only
/// [`max_css_depth`](Limits::max_css_depth) of `limits` applies.
///
/// ```
/// use email_sanitize::{Limits, scrub_stylesheet};
///
/// let css = "@import url(https://t.example/s.css); p{margin:0}";
/// assert_eq!(scrub_stylesheet(css, &Limits::default()), " p{margin:0}");
/// ```
#[must_use]
pub fn scrub_stylesheet<'a>(css: &'a str, limits: &Limits) -> Cow<'a, str> {
    css::scrub(css, css::Context::Rules, &settings(limits))
}

fn settings(limits: &Limits) -> css::Settings<'static> {
    css::Settings {
        prefix: None,
        max_depth: limits.max_css_depth(),
    }
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

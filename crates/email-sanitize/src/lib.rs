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
//! - **Bounded work.** Input size, output size and element nesting are held to [`Limits`]; see
//!   [Untrusted input](#untrusted-input).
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
//! | [HTML Living Standard, parsing](https://html.spec.whatwg.org/multipage/parsing.html) | Parsing and serializing is html5ever's, through ammonia. This crate reads markup with html5ever's tokenizer (no tree) to bound nesting before and after the parse, and to read the first `<body>` tag. Void elements are those of the [standard](https://html.spec.whatwg.org/#void-elements) plus five legacy ones html5ever's tree builder still takes as void (`basefont`, `bgsound`, `frame`, `keygen`, `param`). | implemented, by html5ever |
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
//! sheet under [`Css::Scrubbed`]). `noscript`, `object`, `embed`, `textarea`, `button` and `math`
//! are not on that list because a mail client does draw their content; the element itself is
//! still removed.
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
//! | [`max_depth`](Limits::max_depth) | element nesting, before the parse and on each pass's output | 256 | [`ErrorKind::LimitExceeded`] with [`Limit::Depth`] |
//! | [`max_css_depth`](Limits::max_css_depth) | nesting of brackets and functions in one run of CSS | 64 | the declaration or rule holding it is dropped; no error |
//!
//! [`scrub_declarations`] and [`scrub_stylesheet`] apply `max_css_depth` only.
//!
//! ## The nesting check
//!
//! The HTML parser and serializer under ammonia recurse with the nesting of the markup, so a
//! message of a hundred thousand `<div>`s would take the stack with it. Nesting is therefore read
//! with html5ever's tokenizer, which builds no tree: it keeps a stack of the open element names
//! and stops at the first start tag that passes the limit. It is read twice.
//!
//! **Before the parse** the count is a model of the parser, not the parser. An end tag closes
//! the nearest open element of its name and what is inside it, and an end tag with no match
//! closes nothing, so a sender cannot keep the count down with end tags the parser would ignore.
//! A `<table>` counts twice, for the body its rows imply. Void elements (the standard's, and the
//! five legacy ones above) open nothing.
//!
//! The model includes the parser's repair of misnested formatting elements. In `<a><div></a>`
//! html5ever's adoption agency algorithm keeps the `div` open and re-opens a clone of the `a`
//! inside it, so repeating that nests one level deeper each round, and each end tag costs the
//! parser a walk of its stack of open elements: quadratic time in the number of rounds. In the
//! model, an end tag for a formatting element (`a`, `b`, `i`, `font`, `strong`...) with a
//! non-formatting element still open inside it closes only that element and re-opens a clone on
//! top, so the depth does not fall. Such input reaches `max_depth` within that many rounds and is
//! refused in linear time, before the parser sees it. Ordinary sloppy mail (`<b><p>x</b></p>`,
//! `<p><b>x</p>`) closes in the end and stays within the limit. The model over-counts (any
//! non-formatting element counts as a block, and a start tag does not close an open `a`); it is
//! meant never to under-count the nesting the parser can reach.
//!
//! **After each cleaning pass** the same count is exact. The markup ammonia wrote is the tree it
//! built, every element closed by its own end tag, so the stack is that tree's. This is the check
//! that holds: the markup this crate returns is never deeper than `max_depth`.
//!
//! ## The output limit
//!
//! Cleaning does not copy. A parser repairs misnested formatting elements by cloning them, so
//! `<a><div></a>` repeated is about nine times larger when it is written back. `max_output`
//! bounds what is returned and what the second pass reads. It cannot bound what the first pass
//! builds before it writes it; that is bounded by `max_input`, the nesting check, and the
//! parser's own repair, which clones at most a few elements per end tag.
//!
//! ## Time, memory and panics
//!
//! - The size and nesting checks are one pass over the markup with a stack of at most `max_depth`
//!   entries, and each end tag walks at most that stack: time proportional to the input times
//!   `max_depth`, memory a copy of the input (the tokenizer reads from its own buffer) and a
//!   stack of `max_depth` names. Markup short enough that it cannot be
//!   `max_depth` deep (three bytes a level) skips the walk.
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
mod css;
mod depth;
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

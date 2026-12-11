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
/// runs taken out: see the README for what is removed. Nothing is reserved, and nesting past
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

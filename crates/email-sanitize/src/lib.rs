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

pub use error::{Config, Error, ErrorKind, Limit, Result};
pub use limits::Limits;
pub use sanitizer::{Builder, Css, RemoteImages, Sanitized, Sanitizer};

use std::borrow::Cow;

/// A declaration list (the value of a `style` attribute) with everything in it that fetches or
/// runs taken out: see the README for what is removed. Nothing is
/// reserved, and nesting past [`Limits::default`]'s `max_css_depth` drops the declaration
/// holding it.
///
/// Borrows `css` back when there was nothing to change.
///
/// ```
/// let scrubbed = email_sanitize::scrub_declarations("color:red;background:url(https://t.example/x)");
/// assert_eq!(scrubbed, "color:red;background:none");
/// ```
#[must_use]
pub fn scrub_declarations(css: &str) -> Cow<'_, str> {
    scrub_declarations_with(css, &Limits::default())
}

/// [`scrub_declarations`] with `limits` in place of the defaults: only
/// [`max_css_depth`](Limits::max_css_depth) applies.
///
/// ```
/// use email_sanitize::{Limits, scrub_declarations_with};
///
/// let limits = Limits::default().with_max_css_depth(1);
/// assert_eq!(scrub_declarations_with("color:red;width:calc((1px))", &limits), "color:red;");
/// ```
#[must_use]
pub fn scrub_declarations_with<'a>(css: &'a str, limits: &Limits) -> Cow<'a, str> {
    css::scrub(css, css::Context::Declarations, &settings(limits))
}

/// A stylesheet (the text of a `<style>` element) with everything in it that fetches or runs
/// taken out, and `@import` removed. Borrows `css` back when there was nothing to change.
///
/// ```
/// let scrubbed = email_sanitize::scrub_stylesheet("@import url(https://t.example/s.css); p{margin:0}");
/// assert_eq!(scrubbed, " p{margin:0}");
/// ```
#[must_use]
pub fn scrub_stylesheet(css: &str) -> Cow<'_, str> {
    scrub_stylesheet_with(css, &Limits::default())
}

/// [`scrub_stylesheet`] with `limits` in place of the defaults: only
/// [`max_css_depth`](Limits::max_css_depth) applies.
#[must_use]
pub fn scrub_stylesheet_with<'a>(css: &'a str, limits: &Limits) -> Cow<'a, str> {
    css::scrub(css, css::Context::Rules, &settings(limits))
}

fn settings(limits: &Limits) -> css::Settings<'static> {
    css::Settings {
        prefix: None,
        max_depth: limits.max_css_depth(),
    }
}

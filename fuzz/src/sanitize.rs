//! `email-sanitize`: the HTML sanitizer, and the CSS scrub on its own.

use crate::markup::{self, Scan};
use email_sanitize::{
    Css, ErrorKind, Limit, Limits, RemoteImages, Sanitized, Sanitizer, scrub_declarations,
    scrub_stylesheet,
};
use std::sync::OnceLock;

/// Limits small enough for a fuzzer to reach.
fn small() -> Limits {
    Limits::default()
        .with_max_input(2048)
        .with_max_output(4096)
        .with_max_depth(8)
        .with_max_css_depth(3)
}

/// One way to build a sanitizer.
struct Setup {
    remote: RemoteImages,
    css: Css,
    prefix: Option<&'static str>,
    limits: Limits,
}

fn setups() -> [Setup; 8] {
    let setup = |remote, css, prefix, limits| Setup {
        remote,
        css,
        prefix,
        limits,
    };
    let (blocked, allowed) = (RemoteImages::Blocked, RemoteImages::Allowed);
    let default = Limits::default();
    [
        setup(blocked, Css::Removed, None, default),
        setup(allowed, Css::Removed, None, default),
        setup(blocked, Css::Scrubbed, None, default),
        setup(allowed, Css::Scrubbed, Some("app-"), default),
        setup(blocked, Css::Removed, Some("app-"), default),
        setup(blocked, Css::Scrubbed, Some("app-"), small()),
        setup(allowed, Css::Scrubbed, None, small()),
        setup(allowed, Css::Removed, Some("app-"), small()),
    ]
}

/// The sanitizers of [`setups`], built once: building one is dozens of sets and maps.
fn sanitizers() -> &'static [(Setup, Sanitizer)] {
    static BUILT: OnceLock<Vec<(Setup, Sanitizer)>> = OnceLock::new();
    BUILT.get_or_init(|| {
        setups()
            .into_iter()
            .map(|setup| {
                let builder = Sanitizer::builder()
                    .remote_images(setup.remote)
                    .css(setup.css)
                    .limits(setup.limits);
                let builder = match setup.prefix {
                    Some(prefix) => builder.reserved_prefix(prefix),
                    None => builder,
                };
                let sanitizer = builder.build().expect("these settings are valid");
                (setup, sanitizer)
            })
            .collect()
    })
}

/// Elements the sanitizer says it removes: scripts, frames and embeds, forms and controls,
/// the head's elements, and the ones whose content is not drawn.
const GONE: &[&str] = &[
    "script", "iframe", "frame", "frameset", "object", "embed", "applet", "form", "input",
    "button", "textarea", "select", "option", "datalist", "meta", "base", "link", "svg", "math",
    "video", "audio", "canvas", "title", "template", "xml", "noscript", "noembed", "noframes",
    "html", "head", "body",
];

/// Attributes whose value is a URL the page follows or fetches, which keep `http`, `https`,
/// `mailto` and `cid` only.
const URL_ATTRIBUTES: &[&str] = &["href", "src", "background", "poster"];

/// Attributes a browser fetches from when the page is drawn.
const FETCH_ATTRIBUTES: &[&str] = &["src", "srcset", "background", "poster"];

/// HTML text through every sanitizer of [`setups`].
///
/// Asserts, of what comes out: it is within `max_output`; no element that is removed, no `on*`
/// attribute, no URL that is not `http`, `https`, `mailto` or `cid`; under `Css::Removed` no
/// `style`, `class` or `id`; no remote fetch when remote images are blocked, and only `http(s)`
/// ones listed when they are not; every link opens with `rel="noopener noreferrer"`; the CSS
/// that is kept passes the scrub's own rules; and that a refusal is a limit. For the default
/// limits, sanitizing the output again changes nothing.
pub fn sanitize_html(data: &[u8]) {
    let html = String::from_utf8_lossy(data);
    for (setup, sanitizer) in sanitizers() {
        match sanitizer.sanitize(&html) {
            Ok(out) => {
                check_sanitized(&out, setup);
                if setup.limits == Limits::default() {
                    check_reads_back(sanitizer, &out);
                }
            }
            Err(error) => {
                assert!(
                    matches!(error.kind(), ErrorKind::LimitExceeded(_)),
                    "{error}"
                );
                if html.len() > setup.limits.max_input() {
                    assert_eq!(error.kind(), &ErrorKind::LimitExceeded(Limit::Input));
                }
            }
        }
    }
}

/// "The markup is cleaned twice, so that what is returned parses to the tree it was written
/// from": cleaning it again changes nothing.
fn check_reads_back(sanitizer: &Sanitizer, out: &Sanitized) {
    // A result longer than the input limit is refused as input, which is no failure of this.
    if let Ok(again) = sanitizer.sanitize(out.as_str()) {
        assert_eq!(
            again.as_str(),
            out.as_str(),
            "sanitizing twice is not sanitizing once"
        );
    }
}

fn check_sanitized(out: &Sanitized, setup: &Setup) {
    let html = out.as_str();
    assert!(
        html.len() <= setup.limits.max_output(),
        "{} bytes out, max_output {}",
        html.len(),
        setup.limits.max_output()
    );
    let Scan { tags, styles } = markup::scan(html);
    let removed = setup.css == Css::Removed;
    for tag in &tags {
        assert!(
            !GONE.contains(&tag.name.as_str()),
            "<{}> survived: {html}",
            tag.name
        );
        assert!(
            !(removed && tag.name == "style"),
            "a <style> survived Css::Removed: {html}"
        );
        for (name, value) in &tag.attrs {
            check_attribute(&tag.name, name, value, setup, html);
        }
        if tag.name == "a" && tag.attrs.iter().any(|(name, _)| name == "href") {
            let rel = tag
                .attrs
                .iter()
                .find(|(name, _)| name == "rel")
                .map(|(_, value)| value.to_ascii_lowercase())
                .unwrap_or_default();
            assert!(
                rel.contains("noopener") && rel.contains("noreferrer"),
                "a link without rel=noopener noreferrer: {html}"
            );
        }
    }
    // What was fetched: nothing when blocked, `http(s)` addresses when not.
    match setup.remote {
        RemoteImages::Allowed => {
            assert_eq!(out.blocked_remote(), 0, "{html}");
            for url in out.remote_fetches() {
                assert!(
                    url.starts_with("http://") || url.starts_with("https://"),
                    "{url:?} is fetched but is not http(s)"
                );
            }
        }
        _ => assert!(out.remote_fetches().is_empty(), "{html}"),
    }
    // The CSS that is kept is the CSS the scrub leaves.
    let depth = setup.limits.max_css_depth();
    if removed {
        assert_eq!(out.body_style(), None, "{html}");
        assert!(styles.is_empty());
    } else {
        styles
            .iter()
            .for_each(|sheet| markup::assert_scrubbed(sheet, depth, false));
        tags.iter()
            .flat_map(|tag| &tag.attrs)
            .filter(|(name, _)| name == "style")
            .for_each(|(_, value)| markup::assert_scrubbed(&markup::decode(value), depth, true));
        if let Some(body) = out.body_style() {
            markup::assert_scrubbed(&markup::decode(body), depth, true);
        }
    }
}

fn check_attribute(tag: &str, name: &str, value: &str, setup: &Setup, html: &str) {
    assert!(
        !name.starts_with("on"),
        "{name} on <{tag}> survived: {html}"
    );
    if setup.css == Css::Removed {
        assert!(
            !matches!(name, "style" | "class" | "id"),
            "{name} survived Css::Removed: {html}"
        );
    }
    let url = markup::scheme_text(&markup::decode(value));
    if URL_ATTRIBUTES.contains(&name) && !url.is_empty() {
        assert!(
            ["http:", "https:", "mailto:", "cid:"]
                .iter()
                .any(|scheme| url.starts_with(scheme)),
            "{name}={value:?} on <{tag}> is not an http, https, mailto or cid URL: {html}"
        );
    }
    if setup.remote == RemoteImages::Blocked && FETCH_ATTRIBUTES.contains(&name) {
        assert!(
            !(url.starts_with("http:")
                || url.starts_with("https:")
                || url.starts_with("//")
                || (name == "srcset" && (url.contains("http:") || url.contains("https:")))),
            "{name}={value:?} on <{tag}> fetches while remote images are blocked: {html}"
        );
    }
}

/// Text through `scrub_declarations` and `scrub_stylesheet`, with the default `max_css_depth` and
/// a small one.
///
/// Asserts that nothing that fetches or runs is left (the functions the scrub writes as `none`,
/// `@import`, a declaration of a property that is code, a `position` off the allowlist,
/// comments and a bare `<`), and that nesting stays within the limit. Strings are text, not code,
/// and are not looked into.
pub fn sanitize_css(data: &[u8]) {
    let css = String::from_utf8_lossy(data);
    for limits in [Limits::default(), small()] {
        let depth = limits.max_css_depth();
        // The whole text as one value, and each line of it as one: a corpus file can hold many.
        for text in std::iter::once(&*css).chain(css.lines()) {
            markup::assert_scrubbed(&scrub_declarations(text, &limits), depth, true);
            markup::assert_scrubbed(&scrub_stylesheet(text, &limits), depth, false);
        }
    }
}

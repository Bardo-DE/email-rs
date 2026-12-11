//! What a caller can choose, and what the sanitizer decides on its own.

use crate::support::{self, Css, PREFIX, RemoteImages, SanitizePolicy};
use email_sanitize::{Config, ErrorKind, Sanitizer};

#[test]
fn a_reserved_prefix_is_ascii_words_ending_in_punctuation() {
    for good in ["app-", "APP_", "x-y-"] {
        assert!(
            Sanitizer::builder().reserved_prefix(good).build().is_ok(),
            "{good}"
        );
    }
    for bad in ["", "-", "app", "a pp-", "app\u{e9}-"] {
        let error = Sanitizer::builder()
            .reserved_prefix(bad)
            .build()
            .expect_err(bad);
        assert_eq!(
            error.kind(),
            &ErrorKind::Config(Config::ReservedPrefix),
            "{bad:?}"
        );
    }
}

#[test]
fn a_style_hook_is_for_a_sanitizer_that_removes_css() {
    let error = Sanitizer::builder()
        .css(Css::Scrubbed)
        .style_attribute(&["p"], |style| Some(style.to_owned()))
        .build()
        .expect_err("a hook with CSS kept");
    assert_eq!(
        error.kind(),
        &ErrorKind::Config(Config::StyleHookWithScrubbedCss)
    );
}

/// A tag whose content the sanitizer removes with it cannot carry an attribute: ammonia asserts
/// on it, so it is refused when the sanitizer is built and not when it is first used. A name the
/// parser never gives an element (upper case, empty) would never match either.
#[test]
fn a_style_hook_on_a_tag_that_cannot_carry_one_is_a_config_error() {
    let tags = [
        "svg", "script", "style", "title", "iframe", "template", "xml", "noembed", "noframes",
        "noscript", "audio", "video", "canvas", "select", "datalist", "option", "P", "", "a b",
    ];
    for tag in tags {
        let error = Sanitizer::builder()
            .style_attribute(&["p", tag], |style| Some(style.to_owned()))
            .build()
            .expect_err(tag);
        assert_eq!(
            error.kind(),
            &ErrorKind::Config(Config::StyleAttributeTag(tag)),
            "{tag:?}"
        );
        assert!(error.to_string().contains("style attribute"), "{error}");
    }
    // Refused when built, so the first sanitize cannot panic; and the ones that are fine build.
    assert!(
        Sanitizer::builder()
            .style_attribute(&["p", "span", "td", "my-tag"], |style| Some(
                style.to_owned()
            ))
            .build()
            .is_ok()
    );
}

/// What the hook returns is held to what a sender's CSS is, and nothing left is no attribute.
#[test]
fn a_style_hook_s_result_is_scrubbed() {
    let sanitizer = Sanitizer::builder()
        .style_attribute(&["p"], |style| Some(style.to_owned()))
        .build()
        .expect("a sanitizer");
    let safe = sanitizer
        .sanitize(
            "<p style=\"color:red;position:fixed;background:url(https://t.test/x);top:0\">a</p>\
             <p style=\"position:var(--p)\">b</p>",
        )
        .expect("sanitized");
    assert_eq!(
        safe.as_str(),
        "<p style=\"color:red;background:none;top:0\">a</p><p>b</p>"
    );
    // A hook that writes a fetch is scrubbed too.
    let writer = Sanitizer::builder()
        .style_attribute(&["p"], |_| {
            Some("background:url(https://t.test/x);position:sticky".to_owned())
        })
        .build()
        .expect("a sanitizer");
    let safe = writer.sanitize("<p style=\"x\">a</p>").expect("sanitized");
    assert_eq!(safe.as_str(), "<p style=\"background:none;\">a</p>");
}

/// The attribute's value is escaped by the serializer: a `<style>` written in one is text.
#[test]
fn an_attribute_value_that_looks_like_markup_comes_out_escaped() {
    for policy in [SanitizePolicy::CURRENT, SanitizePolicy::FRAME] {
        let safe = support::sanitize("<p title=\"<style>x</style>\">a</p>", policy);
        assert_eq!(
            safe.as_str(),
            "<p title=\"&lt;style&gt;x&lt;/style&gt;\">a</p>",
            "{policy:?}"
        );
    }
}

/// The hook keeps what it returns, on the tags it was given, and nothing on any other.
#[test]
fn a_style_hook_decides_what_stays_of_a_style_attribute() {
    let sanitizer = Sanitizer::builder()
        .style_attribute(&["p", "span"], |style| {
            style
                .contains("text-align:center")
                .then(|| "text-align:center".to_owned())
        })
        .build()
        .expect("a sanitizer");
    let safe = sanitizer
        .sanitize(
            "<p style=\"text-align:center;position:fixed\">a</p>\
             <span style=\"color:red\">b</span><div style=\"text-align:center\">c</div>",
        )
        .expect("sanitized");
    assert_eq!(
        safe.as_str(),
        "<p style=\"text-align:center\">a</p><span>b</span><div>c</div>"
    );
}

/// The list a renderer holds fetching to is what the renderer requests: the URL as it is
/// parsed, not as the sender spelled it.
#[test]
fn remote_fetches_are_the_addresses_a_renderer_requests() {
    let policy = SanitizePolicy {
        remote_images: RemoteImages::Allowed,
        ..SanitizePolicy::CURRENT
    };
    let safe = support::sanitize(
        "<img src=\"HTTPS://CDN.Test/a b.png\"><img src=\"https://cdn.test/a%20b.png\">\
         <img src=\"https://cdn.test/\tc.png\">",
        policy,
    );
    assert_eq!(
        safe.remote_fetches(),
        [
            "https://cdn.test/a%20b.png".to_owned(),
            "https://cdn.test/c.png".to_owned()
        ]
    );
}

/// The reserved prefix keeps the sender out of the program's names, in markup and in CSS.
#[test]
fn the_reserved_names_are_out_of_a_sender_s_markup_and_css() {
    let safe = support::sanitize(
        &format!(
            "<style>.{PREFIX}inset{{padding:0}} [class^={PREFIX}]{{margin:0}}</style>\
             <div class=\"{PREFIX}inset lead\" id=\"{PREFIX}top\">a</div>"
        ),
        SanitizePolicy::FRAME,
    );
    let out = safe.as_str();
    assert!(out.contains("<div class=\"lead\">a</div>"), "{out}");
    assert!(out.contains(".x-app-inset{padding:0}"), "{out}");
    assert!(out.contains("[x-app]{margin:0}"), "{out}");
}

/// A pinned `position` is the sender's to want and the frame's to refuse; the rest of the
/// layout stays.
#[test]
fn a_pinned_position_does_not_survive_kept_css() {
    let safe = support::sanitize(
        "<style>.bar{position:fixed;top:0;color:red}</style>\
         <div style=\"position:sticky;margin:0\">a</div><div style=\"position:absolute\">b</div>",
        SanitizePolicy::FRAME,
    );
    let out = safe.as_str();
    assert!(!out.contains("fixed") && !out.contains("sticky"), "{out}");
    assert!(out.contains("top:0;color:red"), "{out}");
    assert!(
        out.contains("style=\"margin:0\"") && out.contains("position:absolute"),
        "{out}"
    );
}

/// `position` is kept for the values that place an element in the frame, and for no other
/// spelling, whatever builds its value.
#[test]
fn a_position_built_from_a_function_does_not_survive_kept_css() {
    let safe = support::sanitize(
        "<p style=\"--p:fixed;position:var(--p);top:0\">a</p>\
         <p style=\"position:env(x);margin:0\">b</p>\
         <p style=\"p\\6fsition:f\\69xed;color:red\">c</p>\
         <p style=\"position:FIXED!important;color:red\">d</p>\
         <p style=\"position:/**/fixed;color:red\">e</p>\
         <p style=\"position:relative !important;color:red\">f</p>",
        SanitizePolicy::FRAME,
    );
    let out = safe.as_str();
    for token in ["var(", "env(", "fixed", "FIXED", "f\\69xed"] {
        let kept = out.replace("--p:fixed", "");
        assert!(!kept.contains(token), "{token} in {out}");
    }
    assert!(!out.contains("position:var"), "{out}");
    assert!(out.contains("position:relative"), "{out}");
}

/// Anything in CSS that builds an address to fetch is gone from a kept sheet.
#[test]
fn nothing_in_kept_css_names_an_address() {
    let safe = support::sanitize(
        "<style>a{background:attr(data-u url);cursor:paint(x);b:-moz-image-rect(url(x),0,0,0,0);\
         c:-webkit-canvas(x);d:-moz-element(#e)}</style><p>x</p>",
        SanitizePolicy::FRAME,
    );
    let out = safe.as_str();
    for token in [
        "attr(",
        "paint(",
        "image-rect(",
        "canvas(",
        "element(",
        "url(",
    ] {
        assert!(!out.contains(token), "{token} in {out}");
    }
}

/// What the default sanitizer is: the allowlist, with nothing the sender's CSS reaches.
#[test]
fn the_default_sanitizer_blocks_remote_images_and_removes_css() {
    let sanitizer = Sanitizer::default();
    let safe = sanitizer
        .sanitize("<style>p{color:red}</style><p style=\"color:red\" class=\"x\">a</p><img src=\"https://t.test/p.gif\">")
        .expect("sanitized");
    let out = safe.as_str();
    assert!(out.contains("<p>a</p>"), "{out}");
    for token in ["style", "class", "t.test", "color"] {
        assert!(!out.contains(token), "{token} in {out}");
    }
    assert_eq!(safe.blocked_remote(), 1);
    assert_eq!(safe.to_string(), safe.as_str());
    assert_eq!(String::from(safe.clone()), safe.into_string());
}

/// A tag has one hook. A second, in the same call or another, would never run, so it is refused
/// when the sanitizer is built.
#[test]
fn a_style_hook_named_twice_for_one_tag_is_a_config_error() {
    let kinds = [
        Sanitizer::builder()
            .style_attribute(&["p"], |style| Some(style.to_owned()))
            .style_attribute(&["span", "p"], |_| None)
            .build(),
        Sanitizer::builder()
            .style_attribute(&["p", "p"], |style| Some(style.to_owned()))
            .build(),
    ];
    for built in kinds {
        let error = built.expect_err("a tag with two hooks");
        assert_eq!(
            error.kind(),
            &ErrorKind::Config(Config::StyleAttributeTwice("p"))
        );
        assert!(error.to_string().contains("twice"), "{error}");
    }
    // Two tags, two hooks, is what the call is for.
    assert!(
        Sanitizer::builder()
            .style_attribute(&["p"], |style| Some(style.to_owned()))
            .style_attribute(&["span"], |_| None)
            .build()
            .is_ok()
    );
}

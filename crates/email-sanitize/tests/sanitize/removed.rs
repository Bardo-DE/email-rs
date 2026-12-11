//! What the sanitizer removes is not on the list of what it fetches or blocked.
//!
//! Ammonia runs the attribute filter on the attributes of the elements it removes as well, so a
//! count taken there would offer to load images for a `<script src>` that is gone, and list an
//! address that nothing in the markup will ever request.

use crate::support::{Css, RemoteImages, SanitizePolicy, sanitize};

const REMOVED: &[(&str, &str)] = &[
    (
        "script src",
        r#"<script src="https://t.test/a.js"></script>"#,
    ),
    ("iframe src", r#"<iframe src="https://t.test/f"></iframe>"#),
    (
        "video poster and src",
        r#"<video poster="https://t.test/p.png" src="https://t.test/v.mp4"></video>"#,
    ),
    ("audio src", r#"<audio src="https://t.test/a.mp3"></audio>"#),
    ("embed src", r#"<embed src="https://t.test/e">"#),
    (
        "object data",
        r#"<object data="https://t.test/o" src="https://t.test/o2"></object>"#,
    ),
    (
        "table background",
        r#"<table background="https://t.test/b.png"><tr><td background="https://t.test/c.png">x</td></tr></table>"#,
    ),
    (
        "noscript's image",
        r#"<noscript><img src="https://t.test/n.png"></noscript>"#,
    ),
    (
        "svg image",
        r#"<svg><image src="https://t.test/s.png"></image></svg>"#,
    ),
    (
        "template's image",
        r#"<template><img src="https://t.test/t.png"></template>"#,
    ),
];

const POLICIES: [SanitizePolicy; 4] = [
    SanitizePolicy::CURRENT,
    SanitizePolicy::FRAME,
    SanitizePolicy {
        remote_images: RemoteImages::Allowed,
        css: Css::Removed,
    },
    SanitizePolicy {
        remote_images: RemoteImages::Allowed,
        css: Css::Scrubbed,
    },
];

#[test]
fn the_urls_of_removed_elements_and_attributes_are_neither_blocked_nor_listed() {
    for policy in POLICIES {
        for (name, html) in REMOVED {
            let safe = sanitize(&format!("{html}<p>hi</p>"), policy);
            assert_eq!(safe.blocked_remote(), 0, "{name} under {policy:?}");
            assert!(safe.remote_fetches().is_empty(), "{name} under {policy:?}");
            assert!(
                !safe.as_str().contains("t.test"),
                "{name}: {}",
                safe.as_str()
            );
        }
    }
}

/// The same markup with one image that stays: it alone is counted, or listed.
#[test]
fn only_the_image_that_stays_is_counted_or_listed() {
    let image = r#"<img src="https://t.test/i.png">"#;
    for policy in POLICIES {
        let html: String = REMOVED
            .iter()
            .map(|(_, html)| *html)
            .chain([image])
            .collect();
        let safe = sanitize(&html, policy);
        match policy.remote_images {
            RemoteImages::Blocked => {
                assert_eq!(safe.blocked_remote(), 1, "{policy:?}");
                assert!(safe.remote_fetches().is_empty(), "{policy:?}");
            }
            RemoteImages::Allowed => {
                assert_eq!(safe.blocked_remote(), 0, "{policy:?}");
                assert_eq!(
                    safe.remote_fetches(),
                    ["https://t.test/i.png"],
                    "{policy:?}"
                );
            }
            _ => unreachable!("two settings"),
        }
    }
}

/// A long list of images is deduplicated in the order it was met, without reading the list for
/// each one.
#[test]
fn the_list_of_fetches_is_in_order_without_repeats() {
    let policy = SanitizePolicy {
        remote_images: RemoteImages::Allowed,
        css: Css::Removed,
    };
    let once: Vec<String> = (0..3000)
        .map(|n| format!("https://t.test/{n}.png"))
        .collect();
    let html: String = once
        .iter()
        .chain(once.iter().rev())
        .map(|url| format!(r#"<img src="{url}">"#))
        .collect();
    let safe = sanitize(&html, policy);
    assert_eq!(safe.remote_fetches(), once.as_slice());
}

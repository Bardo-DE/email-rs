//! `email-quote`: where the quoted tail of a reply starts, in text and in HTML.

use email_quote::{Limits, html_tail, is_attribution, text_tail};
use std::ops::Range;

fn limits() -> [Limits; 2] {
    [
        Limits::default(),
        Limits::default().with_max_input(96).with_max_depth(3),
    ]
}

/// What every range returned holds: it is inside the input, at character boundaries, not
/// empty, and not at the very start (a message that is nothing but a quote has no tail).
fn check_range(input: &str, range: &Range<usize>, limits: &Limits) {
    assert!(
        input.len() <= limits.max_input(),
        "a tail in {} bytes, past max_input {}",
        input.len(),
        limits.max_input()
    );
    assert!(range.start < range.end, "{range:?} is empty");
    assert!(
        range.end <= input.len(),
        "{range:?} is past {} bytes",
        input.len()
    );
    assert!(
        input.is_char_boundary(range.start) && input.is_char_boundary(range.end),
        "{range:?} splits a character"
    );
    assert!(
        range.start > 0,
        "{range:?} starts at the start: nothing above the quote"
    );
}

/// Text through `text_tail` with the default limits and small ones, and each of its lines
/// through `is_attribution`.
///
/// Asserts that the range is a slice (inside the input, on character boundaries), that it starts
/// at the start of a line and runs to the end of the text, and that text past `max_input` has no
/// tail.
pub fn quote_text(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for limits in limits() {
        if let Some(tail) = text_tail(&text, &limits) {
            check_range(&text, &tail, &limits);
            assert_eq!(
                tail.end,
                text.len(),
                "a text tail runs to the end of the text"
            );
            assert_eq!(
                text.as_bytes().get(tail.start - 1),
                Some(&b'\n'),
                "a text tail starts at the start of a line"
            );
            // "Something written above it, or there is nothing to read."
            assert!(
                !text.get(..tail.start).unwrap_or_default().trim().is_empty(),
                "a text tail with nothing above it"
            );
        }
    }
    text.lines().for_each(|line| {
        std::hint::black_box(is_attribution(line));
    });
}

/// Markup through `html_tail` with the default limits and small ones.
///
/// Asserts that the range is a slice (inside the input, on character boundaries), and that
/// markup past `max_input` has no tail.
pub fn quote_html(data: &[u8]) {
    let html = String::from_utf8_lossy(data);
    for limits in limits() {
        if let Some(tail) = html_tail(&html, &limits) {
            check_range(&html, &tail, &limits);
        }
    }
}

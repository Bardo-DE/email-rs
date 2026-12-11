//! Property tests: whatever the text or the markup, the readers do not panic and a range they
//! return is a slice of the input, at character boundaries, in bounds.

use email_quote::{Limits, html_tail, is_attribution, text_tail};
use proptest::prelude::*;
use std::ops::Range;

/// Whether `range` is a slice of `input`: in order, in bounds, on character boundaries.
fn is_slice(input: &str, range: &Range<usize>) -> bool {
    range.start <= range.end
        && range.end <= input.len()
        && input.is_char_boundary(range.start)
        && input.is_char_boundary(range.end)
        && input.get(range.clone()).is_some()
}

/// Pieces of text a reply is made of, in many scripts and directions.
fn text_piece() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "\n",
        "\r\n",
        " ",
        "> ",
        ">",
        ">> ",
        "On Mon, 3 Jun 2026, Ada wrote:",
        "wrote:",
        "Am 3. Juni schrieb Ada:",
        "Ada 写道：",
        "-----Original Message-----",
        "From: Ada",
        "Von: Ada",
        "---------- Forwarded message ---------",
        "Begin forwarded message:",
        "<ada@example.test>",
        "é",
        "😀",
        "שלום",
        "مرحبا",
        "\u{200f}",
        "\u{202e}",
        "\u{a0}",
        "\u{feff}",
        "text",
        "10:00",
    ])
}

/// Pieces of markup, well formed and not.
fn html_piece() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "<div>",
        "</div>",
        "<p>",
        "</p>",
        "<blockquote>",
        "</blockquote>",
        "<blockquote type=\"cite\">",
        "<div class=\"gmail_quote\">",
        "<div class=\"gmail_attr\">",
        "<div class=\"moz-forward-container\">",
        "<div id=\"divRplyFwdMsg\">",
        "<hr>",
        "<br>",
        "<meta charset=\"utf-8\">",
        "<style>",
        "</style>",
        "<img src=\"cid:x\">",
        "<a>",
        "</a>",
        "<!--",
        "-->",
        "<",
        ">",
        "\"",
        "&amp;",
        "&nbsp;",
        "&lt;",
        "On Mon, Ada wrote:",
        "---------- Forwarded message ---------",
        "é",
        "日本語",
        "שלום",
        "😀",
        "\u{200b}",
        " ",
        "\n",
        "text",
    ])
}

fn joined(piece: impl Strategy<Value = &'static str>) -> impl Strategy<Value = String> {
    prop::collection::vec(piece, 0..60).prop_map(|pieces| pieces.concat())
}

proptest! {
    #[test]
    fn a_text_tail_is_a_slice_of_any_string(text in "\\PC{0,300}") {
        if let Some(range) = text_tail(&text, &Limits::default()) {
            prop_assert!(is_slice(&text, &range), "{range:?} of {text:?}");
        }
    }

    #[test]
    fn a_text_tail_is_a_slice_of_any_reply_shaped_text(text in joined(text_piece())) {
        if let Some(range) = text_tail(&text, &Limits::default()) {
            prop_assert!(is_slice(&text, &range), "{range:?} of {text:?}");
        }
    }

    #[test]
    fn an_html_tail_is_a_slice_of_any_string(html in "\\PC{0,300}") {
        if let Some(range) = html_tail(&html, &Limits::default()) {
            prop_assert!(is_slice(&html, &range), "{range:?} of {html:?}");
        }
    }

    #[test]
    fn an_html_tail_is_a_slice_of_any_markup_shaped_text(html in joined(html_piece())) {
        if let Some(range) = html_tail(&html, &Limits::default()) {
            prop_assert!(is_slice(&html, &range), "{range:?} of {html:?}");
        }
    }

    #[test]
    fn a_tail_leaves_something_above_it(text in joined(text_piece()), html in joined(html_piece())) {
        if let Some(range) = text_tail(&text, &Limits::default()) {
            prop_assert!(!text[..range.start].trim().is_empty());
        }
        if let Some(range) = html_tail(&html, &Limits::default()) {
            prop_assert!(range.start > 0);
        }
    }

    #[test]
    fn the_matcher_does_not_panic_on_any_line(line in "\\PC{0,300}") {
        std::hint::black_box(is_attribution(&line));
    }

    #[test]
    fn small_limits_do_not_panic(
        text in joined(text_piece()),
        html in joined(html_piece()),
        input in 0_usize..400,
        depth in 0_usize..8,
    ) {
        let limits = Limits::default().with_max_input(input).with_max_depth(depth);
        if let Some(range) = text_tail(&text, &limits) {
            prop_assert!(is_slice(&text, &range));
        }
        if let Some(range) = html_tail(&html, &limits) {
            prop_assert!(is_slice(&html, &range));
        }
    }
}

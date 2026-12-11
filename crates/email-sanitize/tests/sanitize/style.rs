//! Where a `<style>` element's text ends, and that all of it is scrubbed.
//!
//! The parser ends the text of a `<style>` at `</style` followed by a tab, line feed, form feed,
//! carriage return, space, `/` or `>`. A `</style` followed by anything else is text of the
//! sheet, so a sheet can carry one (in a comment, in a string) and go on after it. Ending the
//! scrub at the first `</style` of any kind left the rest of such a sheet as the sender wrote it.

use crate::support::{SanitizePolicy, sanitize};
use email_sanitize::{Limits, scrub_stylesheet};
use html5ever::TokenizerResult;
use html5ever::buffer_queue::BufferQueue;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    CharacterTokens, TagKind, TagToken, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use proptest::prelude::*;
use std::cell::{Cell, RefCell};

/// The text of every `<style>` element in `html`, as the parser reads it: the tokenizer, which
/// goes to raw text after each `<style>` start tag as a tree builder tells it to.
fn style_texts(html: &str) -> Vec<String> {
    struct Sheets {
        texts: RefCell<Vec<String>>,
        open: Cell<bool>,
    }
    impl TokenSink for Sheets {
        type Handle = ();

        fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
            match token {
                TagToken(tag) if &*tag.name == "style" && tag.kind == TagKind::StartTag => {
                    self.texts.borrow_mut().push(String::new());
                    self.open.set(true);
                    TokenSinkResult::RawData(RawKind::Rawtext)
                }
                TagToken(tag) if &*tag.name == "style" => {
                    self.open.set(false);
                    TokenSinkResult::Continue
                }
                CharacterTokens(text) if self.open.get() => {
                    if let Some(last) = self.texts.borrow_mut().last_mut() {
                        last.push_str(&text);
                    }
                    TokenSinkResult::Continue
                }
                _ => TokenSinkResult::Continue,
            }
        }
    }
    let mut tendril = StrTendril::new();
    tendril.push_slice(html);
    let queue = BufferQueue::default();
    queue.push_back(tendril);
    let tokenizer = Tokenizer::new(
        Sheets {
            texts: RefCell::new(Vec::new()),
            open: Cell::new(false),
        },
        TokenizerOpts::default(),
    );
    if let TokenizerResult::Done = tokenizer.feed(&queue) {
        tokenizer.end();
    }
    tokenizer.sink.texts.take()
}

const ATTACK: &str =
    "/*</stylex>*/p{background:url(https://t.test/x)}@import url(//t.test/s.css);p{position:fixed}";

fn assert_scrubbed(out: &str) {
    let lower = out.to_ascii_lowercase();
    for bad in ["url(", "@import", "fixed", "t.test"] {
        assert!(!lower.contains(bad), "{bad} survived: {out}");
    }
}

#[test]
fn a_sheet_with_a_style_end_tag_lookalike_is_scrubbed_to_its_end() {
    let html = format!("<style>{ATTACK}</style><p>hi</p>");
    let safe = sanitize(&html, SanitizePolicy::FRAME);
    assert_scrubbed(safe.as_str());
    assert!(
        safe.as_str().ends_with("</style><p>hi</p>"),
        "{}",
        safe.as_str()
    );
    // The comment was the only place it hid; in a string it is kept, escaped, and the rest scrubbed.
    for tail in ["x", "1", "-", "_", "s", "\u{e9}", "style"] {
        let html = format!(
            "<style>p{{content:\"</style{tail}>\"}}p{{background:url(https://t.test/x)}}\
             @import url(//t.test/s.css);p{{position:fixed}}</style><p>hi</p>"
        );
        let safe = sanitize(&html, SanitizePolicy::FRAME);
        assert_scrubbed(safe.as_str());
        let texts = style_texts(safe.as_str());
        assert_eq!(texts.len(), 1, "{}", safe.as_str());
        assert!(safe.as_str().contains("<p>hi</p>"));
    }
    // And again with the element's own attributes and a second sheet after it.
    let html = format!("<style media=\"all\">{ATTACK}</style><style>{ATTACK}</STYLE ><p>hi</p>");
    assert_scrubbed(sanitize(&html, SanitizePolicy::FRAME).as_str());
}

fn nondelimiter() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["x", "1", "-", "_", "\u{e9}", "style", "s", "\u{a0}"])
}

fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("p{color:red}".to_owned()),
        Just("/*".to_owned()),
        Just("*/".to_owned()),
        Just("p{content:\"".to_owned()),
        Just("\"}".to_owned()),
        Just("@import url(//t.test/s.css);".to_owned()),
        Just("p{background:url(https://t.test/x)}".to_owned()),
        Just("p{position:fixed}".to_owned()),
        Just("a{b:expression(alert(1))}".to_owned()),
        nondelimiter().prop_map(|junk| format!("</style{junk}>")),
        nondelimiter().prop_map(|junk| format!("</STYLE{junk}")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// With `</style<junk>` anywhere in a sheet, every style element's text in the output, read
    /// back by the parser, is its scrubbed form: scrubbing it again changes nothing (text the
    /// scrub had not reached would change: `url(` becomes `none`).
    #[test]
    fn every_style_text_in_the_output_is_its_scrubbed_form(
        pieces in prop::collection::vec(piece(), 1..14),
    ) {
        let html = format!("<style>{}</style><p>hi</p>", pieces.concat());
        let safe = sanitize(&html, SanitizePolicy::FRAME);
        for text in style_texts(safe.as_str()) {
            let scrubbed = scrub_stylesheet(&text, &Limits::default());
            prop_assert_eq!(
                scrubbed.as_ref(),
                text.as_str(),
                "{}",
                safe.as_str()
            );
        }
    }
}

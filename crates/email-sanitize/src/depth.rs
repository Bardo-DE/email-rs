//! How deep markup nests, read without building a tree of it.
//!
//! The HTML parser and serializer under ammonia recurse with the nesting of the markup, so a
//! message of a hundred thousand `<div>`s would take the stack with it. The depth is read here
//! with html5ever's tokenizer (the parser ammonia's own tree builder sits on), which builds no
//! tree: it keeps a stack of open element names, the way the tree builder's stack of open
//! elements goes, and stops at the first start tag that passes the limit. It is read twice.
//!
//! **Before the parse** ([`Reading::Sender`]) the count is an estimate. An end tag closes the
//! nearest open element of its name and what is inside it, and an end tag with no match closes
//! nothing, so a sender cannot keep the count down with end tags the parser would ignore. The
//! tokenizer reads text the tree builder takes as raw (the inside of `<style>`, `<textarea>`) as
//! markup, which only raises the count.
//!
//! The parser's repair of misnested formatting elements (the adoption agency algorithm) is
//! modelled conservatively. In `<a><div></a>` the parser keeps the `div` open and re-opens a
//! clone of the `a` inside it, so repeating it nests one level deeper each round, and each end
//! tag costs the parser a walk of its stack: quadratic time in the number of rounds. Here an end
//! tag for a formatting element (`a`, `b`, `i`, `font`...) with a non-formatting element still
//! open inside it closes only that element and re-opens a clone on top, so the modelled depth
//! does not fall. Such input reaches the limit within `max_depth` rounds and is refused in
//! linear time (each end tag walks at most `max_depth` entries), before the parser sees it.
//! Ordinary sloppy mail (`<b><p>x</b></p>`, `<p><b>x</p>`) closes in the end and stays within the
//! limit. The model over-counts (any non-formatting element counts as a block, and a start tag
//! does not close an open `a`); it never under-counts the nesting the parser can reach.
//!
//! **After each cleaning pass** ([`Reading::Serialized`]) the same count is exact: the markup
//! ammonia wrote is the tree it built, every element closed by its own end tag, so the stack here
//! is that tree's. This is the check that holds: the markup this crate returns is never deeper
//! than the limit.

use crate::{Error, Limit, Limits, Result};
use html5ever::TokenizerResult;
use html5ever::buffer_queue::BufferQueue;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    Tag, TagKind, TagToken, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use std::cell::Cell;

/// Elements with no content and no end tag: the HTML Living Standard's void elements
/// (<https://html.spec.whatwg.org/#void-elements>).
const VOID: [&str; 13] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];

/// Void elements the standard no longer lists, which html5ever's tree builder still takes as
/// void: a start tag of any of these is inserted and popped at once (`basefont` and `bgsound`
/// by the in-head rules, as `link` and `meta` are), so it never holds what follows.
const LEGACY_VOID: [&str; 5] = ["basefont", "bgsound", "frame", "keygen", "param"];

/// Whether a start tag named `name` opens nothing: a [`VOID`] or [`LEGACY_VOID`] element.
fn is_void(name: &str) -> bool {
    VOID.contains(&name) || LEGACY_VOID.contains(&name)
}

/// The element that implies a body for its rows in what a sender wrote, and so counts for more.
const TABLE: &str = "table";

/// Elements the parser's adoption agency algorithm repairs when they are closed out of order.
const FORMATTING: [&str; 14] = [
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
];

/// Whose markup is being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading {
    /// A sender's, before it is parsed: a table counts twice for the body it implies.
    Sender,
    /// The sanitizer's own output, in which the parser's implied elements are written out.
    Serialized,
}

/// Refuse `html` that nests deeper than `limits.max_depth()`.
pub(crate) fn check(html: &str, limits: &Limits, reading: Reading) -> Result<()> {
    let max = limits.max_depth();
    // Every level costs at least three bytes (`<a>`), and a table's implied body at most counts
    // twice: markup this short cannot be deeper than the limit.
    if html.len() / 3 + 4 <= max {
        return Ok(());
    }
    let mut tendril = StrTendril::new();
    tendril.push_slice(html);
    let queue = BufferQueue::default();
    queue.push_back(tendril);
    let tokenizer = Tokenizer::new(
        Sink {
            rules: Rules {
                max,
                table: if reading == Reading::Sender { 2 } else { 1 },
                adoption: reading == Reading::Sender,
            },
            progress: Cell::default(),
        },
        TokenizerOpts::default(),
    );
    if let TokenizerResult::Done = tokenizer.feed(&queue) {
        tokenizer.end();
    }
    match tokenizer.sink.progress.take() {
        Progress::Exceeded => Err(Error::limit(Limit::Depth)),
        Progress::Within(_) => Ok(()),
    }
}

/// What the model reads the markup by.
#[derive(Debug, Clone, Copy)]
struct Rules {
    max: usize,
    /// How much depth a `<table>` adds.
    table: usize,
    /// Whether an end tag out of order is modelled as the adoption agency repairs it.
    adoption: bool,
}

/// The open elements so far, each with how much depth it adds, and their total.
#[derive(Debug, Default)]
struct Stack {
    open: Vec<(String, usize)>,
    depth: usize,
}

/// Where the model stands after the tags read so far.
#[derive(Debug)]
enum Progress {
    Within(Stack),
    /// A start tag passed the limit; nothing after it counts.
    Exceeded,
}

impl Default for Progress {
    fn default() -> Self {
        Progress::Within(Stack::default())
    }
}

impl Rules {
    /// The state after `tag`: a start tag pushes, an end tag closes the nearest open element of
    /// its name and what is inside it, and one with no match closes nothing.
    fn step(self, stack: Stack, tag: &Tag) -> Progress {
        let name: &str = &tag.name;
        match tag.kind {
            TagKind::StartTag if is_void(name) => Progress::Within(stack),
            TagKind::StartTag => {
                // A table implies a body for its rows, in what a sender wrote.
                let weight = if name == TABLE { self.table } else { 1 };
                let depth = stack.depth + weight;
                if depth > self.max {
                    return Progress::Exceeded;
                }
                let mut open = stack.open;
                open.push((name.to_owned(), weight));
                Progress::Within(Stack { open, depth })
            }
            TagKind::EndTag => {
                let Some(at) = stack.open.iter().rposition(|(open, _)| open == name) else {
                    return Progress::Within(stack);
                };
                let Stack { mut open, depth } = stack;
                let blocked = self.adoption
                    && FORMATTING.contains(&name)
                    && open
                        .iter()
                        .skip(at + 1)
                        .any(|(above, _)| !FORMATTING.contains(&above.as_str()));
                if blocked {
                    // The element goes, and a clone of it is opened where the block's
                    // contents are: nothing inside it closes, and the depth does not fall.
                    let (_, weight) = open.remove(at);
                    open.push((name.to_owned(), 1));
                    Progress::Within(Stack {
                        open,
                        depth: depth.saturating_sub(weight) + 1,
                    })
                } else {
                    let freed: usize = open.drain(at..).map(|(_, weight)| weight).sum();
                    Progress::Within(Stack {
                        open,
                        depth: depth.saturating_sub(freed),
                    })
                }
            }
        }
    }
}

/// The edge to html5ever's tokenizer, whose sink is given tokens by shared reference: it holds
/// the model's state between them.
struct Sink {
    rules: Rules,
    progress: Cell<Progress>,
}

impl TokenSink for Sink {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        let TagToken(tag) = token else {
            return TokenSinkResult::Continue;
        };
        match self.progress.take() {
            Progress::Within(stack) => {
                let progress = self.rules.step(stack, &tag);
                let exceeded = matches!(progress, Progress::Exceeded);
                self.progress.set(progress);
                if exceeded {
                    // Nothing after this is read: pause the tokenizer, which hands `feed` back.
                    return TokenSinkResult::Script(());
                }
            }
            Progress::Exceeded => self.progress.set(Progress::Exceeded),
        }
        TokenSinkResult::Continue
    }
}

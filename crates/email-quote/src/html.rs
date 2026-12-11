//! The quoted tail of HTML.
//!
//! The markup is read as ammonia serializes it: every element closed or void, every attribute
//! quoted with `"` (so a `"` inside a value is escaped and ` class="` cannot come from inside
//! one), and no comment. Anything else is read as well as it can be and never panics: an element
//! left open ends where the markup does, a stray end tag closes nothing.

use crate::{Limits, attribution};
use std::ops::{ControlFlow, Range};

/// One node of markup: where it is, and for an element its name, its opening tag and its
/// children.
#[derive(Debug)]
struct Node {
    /// Where it starts: its opening tag, or its first character.
    start: usize,
    /// Where it ends: after its closing tag, or its last character.
    end: usize,
    element: Option<Element>,
    children: Vec<usize>,
}

#[derive(Debug)]
struct Element {
    /// Its name, in lowercase.
    name: String,
    /// Its opening tag, whole.
    tag: Range<usize>,
}

/// The nodes of a document.
#[derive(Debug)]
struct Tree<'a> {
    html: &'a str,
    nodes: Vec<Node>,
    /// For each node, whether it says nothing (see [`blank`]); worked out once, in one pass.
    blank: Vec<bool>,
}

impl<'a> Tree<'a> {
    fn node(&self, index: usize) -> Option<&Node> {
        self.nodes.get(index)
    }

    fn element(&self, index: usize) -> Option<&Element> {
        self.node(index)?.element.as_ref()
    }

    fn name_is(&self, index: usize, name: &str) -> bool {
        self.element(index)
            .is_some_and(|element| element.name == name)
    }

    /// An element's opening tag, as written.
    fn tag(&self, element: &Element) -> &'a str {
        self.html.get(element.tag.clone()).unwrap_or("")
    }

    /// The classes of an element.
    fn classes(&self, index: usize) -> impl Iterator<Item = &'a str> {
        self.element(index)
            .and_then(|element| attribute(self.tag(element), CLASS))
            .unwrap_or("")
            .split_whitespace()
    }
}

/// Elements with no content and no closing tag: the HTML Living Standard's void elements
/// (<https://html.spec.whatwg.org/#void-elements>). The markup is read as ammonia's serializer
/// writes it, which writes no end tag for these.
///
/// html5ever's serializer writes none for five more the standard no longer lists (`basefont`,
/// `bgsound`, `frame`, `keygen`, `param`); this reader does not take them as void, and the
/// markup a sanitizer's allowlist keeps holds none of them unless it adds one.
const VOID: [&str; 13] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];

// The element and attribute names this reader gives a meaning to, apart from the lists below.

/// The element of a quotation (HTML Living Standard §4.4.4).
const BLOCKQUOTE: &str = "blockquote";
/// A line break: says nothing, and reads as `\n` in text.
const BR: &str = "br";
/// A line break opportunity: says nothing.
const WBR: &str = "wbr";
/// The rule Outlook draws above its reply header.
const HR: &str = "hr";
/// The attribute clients mark a quote or its introduction with.
const CLASS: &str = "class";
/// The attribute Outlook marks its reply header with.
const ID: &str = "id";

/// Elements whose content is text up to their closing tag, never markup.
const RAW: [&str; 4] = ["style", "script", "textarea", "title"];

/// Elements a fold may be placed inside: blocks that hold blocks. Never a paragraph or a phrase,
/// where a `<details>` would be moved out by the parser and the fold come apart.
const CONTAINERS: [&str; 7] = [
    "body", "div", "section", "article", "main", "center", "font",
];

/// Elements that say nothing on their own when they hold nothing: a line break, or a block whose
/// content is all blank.
const SPACERS: [&str; 5] = ["div", "p", "span", "font", "center"];

// `QUOTE_CLASSES` (round the message a reply quotes), `ATTRIBUTION_CLASSES` (on the line that
// introduces a quote) and `OUTLOOK_IDS` (on the header over the quoted message, which it follows
// as siblings rather than inside): the lists in `clients.toml`, written by `build.rs`.
include!(concat!(env!("OUT_DIR"), "/clients.rs"));

/// Where the quoted tail of `html` is, as the byte range to fold: from the quote, or the line
/// introducing it, to the end of what holds it.
pub(crate) fn tail(html: &str, limits: &Limits) -> Option<Range<usize>> {
    if html.len() > limits.max_input() {
        return None;
    }
    let (tree, top) = parse(html, limits.max_depth())?;
    let (start, end) = tail_in(&tree, &top, false)?;
    Some(start..end)
}

/// The nodes of `html`, and the top level's; `None` when it nests past `max_depth`.
fn parse(html: &str, max_depth: usize) -> Option<(Tree<'_>, Vec<usize>)> {
    let built = tokens(html).try_fold(Builder::default(), |builder, token| {
        builder.step(token?, max_depth)
    })?;
    let Builder { nodes, top, .. } = built.finish(html.len());
    let tree = Tree {
        html,
        nodes,
        blank: Vec::new(),
    };
    let blank = blanks(&tree);
    Some((Tree { blank, ..tree }, top))
}

/// One piece of markup, as the tokenizer reads it. Comments and declarations are `Skipped`: they
/// are not nodes.
#[derive(Debug)]
enum Token {
    Text(Range<usize>),
    Skipped,
    Close {
        name: String,
        end: usize,
    },
    Open {
        name: String,
        tag: Range<usize>,
        content: Content,
    },
}

/// What follows an opening tag.
#[derive(Debug)]
enum Content {
    /// Nothing: a void element, or a tag that closes itself.
    Empty,
    /// Text up to the closing tag, which ends at `end`.
    Raw { end: usize },
    /// Markup: the element is open until a closing tag or the end.
    Markup,
}

/// The tokens of `html`, in order. An item is `None` when the markup cannot be read at that
/// point, and the tokens end there.
fn tokens(html: &str) -> impl Iterator<Item = Option<Token>> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at >= html.len() {
            return None;
        }
        let read = token_at(html, at);
        at = read.as_ref().map_or(html.len(), |(_, next)| *next);
        Some(read.map(|(token, _)| token))
    })
}

/// The token that starts at `at` (a character boundary short of the end), and where the next
/// starts.
fn token_at(html: &str, at: usize) -> Option<(Token, usize)> {
    let rest = html.get(at..)?;
    if !rest.starts_with('<') {
        let end = rest.find('<').map_or(html.len(), |next| at + next);
        return Some((Token::Text(at..end), end));
    }
    if rest.starts_with("<!--") {
        let end = rest.find("-->").map_or(html.len(), |end| at + end + 3);
        return Some((Token::Skipped, end));
    }
    if rest.starts_with("<!") || rest.starts_with("<?") {
        let end = rest.find('>').map_or(html.len(), |end| at + end + 1);
        return Some((Token::Skipped, end));
    }
    if let Some(closing) = rest.strip_prefix("</") {
        let name = tag_name(closing);
        let end = rest.find('>').map_or(html.len(), |end| at + end + 1);
        return Some((Token::Close { name, end }, end));
    }
    let after = rest.get(1..)?;
    if !after.starts_with(|c: char| c.is_ascii_alphabetic()) {
        // A `<` that opens nothing is text.
        let end = after.find('<').map_or(html.len(), |next| at + 1 + next);
        return Some((Token::Text(at..end), end));
    }
    let name = tag_name(after);
    let tag_end = at + tag_length(rest);
    let closed_by_itself = html
        .get(at..tag_end)
        .is_some_and(|written| written.ends_with("/>"));
    let content = if VOID.contains(&name.as_str()) || closed_by_itself {
        Content::Empty
    } else if RAW.contains(&name.as_str()) {
        let body = html.get(tag_end..)?;
        let close = format!("</{name}");
        // One pass that stops at the first closing tag: a document of many raw elements is
        // read once in all.
        let end = find_ci(body, &close).map_or(html.len(), |found| {
            let from = tag_end + found;
            html.get(from..)
                .and_then(|tail| tail.find('>'))
                .map_or(html.len(), |gt| from + gt + 1)
        });
        Content::Raw { end }
    } else {
        Content::Markup
    };
    let next = match content {
        Content::Raw { end } => end,
        Content::Empty | Content::Markup => tag_end,
    };
    let tag = at..tag_end;
    Some((Token::Open { name, tag, content }, next))
}

/// The tree being built from tokens: the nodes so far, the top level's, and the elements still
/// open, outermost first.
#[derive(Debug, Default)]
struct Builder {
    nodes: Vec<Node>,
    top: Vec<usize>,
    open: Vec<usize>,
}

impl Builder {
    /// The builder after `token`; `None` when it opens an element past `max_depth`.
    fn step(self, token: Token, max_depth: usize) -> Option<Builder> {
        match token {
            Token::Skipped => Some(self),
            Token::Text(range) => Some(self.add(text_node(range.start, range.end)).0),
            Token::Close { name, end } => Some(self.close(&name, end)),
            Token::Open { name, tag, content } => {
                let node = Node {
                    start: tag.start,
                    end: tag.end,
                    element: Some(Element { name, tag }),
                    children: Vec::new(),
                };
                let (builder, index) = self.add(node);
                match content {
                    Content::Empty => Some(builder),
                    Content::Raw { end } => Some(builder.end_at(index, end)),
                    Content::Markup if builder.open.len() >= max_depth => None,
                    Content::Markup => Some(builder.opened(index)),
                }
            }
        }
    }

    /// Add `node` as the last child of the innermost open element, or at the top level.
    fn add(mut self, node: Node) -> (Builder, usize) {
        let index = self.nodes.len();
        self.nodes.push(node);
        match self
            .open
            .last()
            .and_then(|parent| self.nodes.get_mut(*parent))
        {
            Some(parent) => parent.children.push(index),
            None => self.top.push(index),
        }
        (self, index)
    }

    fn opened(mut self, index: usize) -> Builder {
        self.open.push(index);
        self
    }

    fn end_at(mut self, index: usize, end: usize) -> Builder {
        if let Some(node) = self.nodes.get_mut(index) {
            node.end = end;
        }
        self
    }

    /// A closing tag ends the innermost open element of its name, and everything open inside
    /// it; a stray one closes nothing.
    fn close(mut self, name: &str, end: usize) -> Builder {
        let depth = self.open.iter().rposition(|index| {
            self.nodes
                .get(*index)
                .and_then(|node| node.element.as_ref())
                .is_some_and(|element| element.name == name)
        });
        match depth {
            Some(depth) => {
                let closed = self.open.split_off(depth);
                closed
                    .into_iter()
                    .fold(self, |builder, index| builder.end_at(index, end))
            }
            None => self,
        }
    }

    /// An element left open ends where the markup does, at `end`.
    fn finish(mut self, end: usize) -> Builder {
        let open = std::mem::take(&mut self.open);
        open.into_iter()
            .fold(self, |builder, index| builder.end_at(index, end))
    }
}

fn text_node(start: usize, end: usize) -> Node {
    Node {
        start,
        end,
        element: None,
        children: Vec::new(),
    }
}

/// Where `needle` (ASCII) first occurs in `hay`, ignoring ASCII case.
fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let needle = needle.as_bytes();
    hay.as_bytes()
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// The name a tag starts with, in lowercase.
fn tag_name(after_bracket: &str) -> String {
    after_bracket
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ':')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// How long the tag `rest` starts with is, through its `>`, past any `>` inside a quoted value.
fn tag_length(rest: &str) -> usize {
    let scanned = rest
        .char_indices()
        .try_fold(None, |quote, (at, c)| match (quote, c) {
            (None, '"' | '\'') => ControlFlow::Continue(Some(c)),
            (Some(open), c) if c == open => ControlFlow::Continue(None),
            (None, '>') => ControlFlow::Break(at + 1),
            _ => ControlFlow::Continue(quote),
        });
    match scanned {
        ControlFlow::Break(length) => length,
        ControlFlow::Continue(_) => rest.len(),
    }
}

/// The value of attribute `name` in `tag`, as the serializer writes it (`name="value"`).
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!(" {name}=\"");
    let start = tag.find(&needle)? + needle.len();
    tag.get(start..)?.split('"').next()
}

/// A text node's text, its entities for spaces and the markup's own characters read.
fn decoded(raw: &str) -> String {
    raw.replace("&nbsp;", " ")
        .replace("&#160;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

/// `text` cut to at most `len` bytes, at a character boundary.
fn prefix(text: &str, len: usize) -> &str {
    let cut = (0..=len.min(text.len()))
        .rev()
        .find(|at| text.is_char_boundary(*at))
        .unwrap_or(0);
    text.get(..cut).unwrap_or("")
}

/// The most text of a node worth reading as an introduction, in bytes: a line past
/// [`attribution::LONGEST`] characters is a paragraph, whatever it says, and a character is at
/// most four bytes.
const INTRODUCTION: usize = 4 * attribution::LONGEST + 4;

/// What an entity can shrink to: `&nbsp;` is six bytes of markup for one of text.
const ENTITY: usize = 6;

/// The text a node holds, up to the length an introduction can have and a little over: reading
/// more would only say it is too long.
fn text_of(tree: &Tree<'_>, index: usize) -> String {
    let mut stack = vec![index];
    // The node and what it holds, in order, one at a time.
    let walk = std::iter::from_fn(move || {
        let node = tree.node(stack.pop()?);
        stack.extend(node.into_iter().flat_map(|node| node.children.iter().rev()));
        Some(node)
    });
    walk.flatten()
        .filter_map(|node| match &node.element {
            None => {
                let raw = tree.html.get(node.start..node.end).unwrap_or("");
                Some(decoded(prefix(raw, ENTITY * (INTRODUCTION + 1))))
            }
            Some(element) if element.name == BR => Some("\n".to_owned()),
            Some(_) => None,
        })
        // Nothing is read once the text is past what an introduction can be.
        .scan(0, |len: &mut usize, piece| {
            (*len <= INTRODUCTION).then(|| {
                *len += piece.len();
                piece
            })
        })
        .collect()
}

/// Whether each node says nothing: blank text, a line break, or a spacer holding only such. A
/// node's children come after it, so the last node is worked out first and each is read from its
/// children's answers: once for the whole document, however deep it nests.
fn blanks(tree: &Tree<'_>) -> Vec<bool> {
    tree.nodes.iter().enumerate().rev().fold(
        vec![false; tree.nodes.len()],
        |mut blank, (index, node)| {
            let says_nothing = match &node.element {
                None => decoded(tree.html.get(node.start..node.end).unwrap_or(""))
                    .trim()
                    .is_empty(),
                Some(element) if [BR, WBR].contains(&element.name.as_str()) => true,
                Some(element) if SPACERS.contains(&element.name.as_str()) => node
                    .children
                    .iter()
                    .all(|child| blank.get(*child).copied().unwrap_or(false)),
                Some(_) => false,
            };
            if let Some(slot) = blank.get_mut(index) {
                *slot = says_nothing;
            }
            blank
        },
    )
}

/// Whether a node says nothing.
fn blank(tree: &Tree<'_>, index: usize) -> bool {
    tree.blank.get(index).copied().unwrap_or(true)
}

/// Whether a node is a quote: a `<blockquote>`, or a block a mail client marks as one.
fn is_quote(tree: &Tree<'_>, index: usize) -> bool {
    tree.name_is(index, BLOCKQUOTE)
        || tree
            .classes(index)
            .any(|class| QUOTE_CLASSES.contains(&class))
}

/// Whether a node introduces the quote after it: marked so by its client, or a short line ending
/// in "wrote:" or its kin.
fn is_attribution(tree: &Tree<'_>, index: usize) -> bool {
    if tree
        .classes(index)
        .any(|class| ATTRIBUTION_CLASSES.contains(&class))
    {
        return true;
    }
    attribution::is_attribution(&text_of(tree, index))
}

/// Whether a node is Outlook's header over the message it quotes.
fn is_outlook_header(tree: &Tree<'_>, index: usize) -> bool {
    tree.element(index).is_some_and(|element| {
        attribute(tree.tag(element), ID).is_some_and(|id| OUTLOOK_IDS.contains(&id))
    })
}

/// The tail among `children`, where `before` says whether something was written before them
/// further out. The last thing said is followed down through the blocks that hold it.
fn tail_in(tree: &Tree<'_>, children: &[usize], before: bool) -> Option<(usize, usize)> {
    let said: Vec<usize> = children
        .iter()
        .copied()
        .filter(|child| !blank(tree, *child))
        .collect();
    let end = tree.node(*children.last()?)?.end;
    // Outlook's header, and everything after it.
    if let Some(at) = said
        .iter()
        .position(|child| is_outlook_header(tree, *child))
    {
        let first = at
            .checked_sub(1)
            .filter(|previous| {
                said.get(*previous)
                    .is_some_and(|node| tree.name_is(*node, HR))
            })
            .unwrap_or(at);
        if before || first > 0 {
            return Some((tree.node(*said.get(first)?)?.start, end));
        }
        return None;
    }
    let (at, &last) = said.iter().enumerate().next_back()?;
    if is_quote(tree, last) {
        let first = match at.checked_sub(1) {
            Some(previous)
                if said
                    .get(previous)
                    .is_some_and(|node| is_attribution(tree, *node)) =>
            {
                previous
            }
            _ => at,
        };
        if before || first > 0 {
            return Some((tree.node(*said.get(first)?)?.start, end));
        }
        return None;
    }
    let element = tree.element(last)?;
    if !CONTAINERS.contains(&element.name.as_str()) {
        return None;
    }
    tail_in(tree, &tree.node(last)?.children, before || at > 0)
}

#[cfg(test)]
mod tests {
    use super::tail;
    use crate::Limits;

    fn html_tail(html: &str) -> Option<(usize, usize)> {
        tail(html, &Limits::default()).map(|range| (range.start, range.end))
    }

    /// Where each html reply's fold starts and ends, as the markup it folds.
    #[test]
    fn an_html_reply_folds_its_quoted_tail_wherever_its_client_put_it() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("no quote", "<p>Thanks.</p>", None),
            (
                "gmail",
                "<div dir=\"ltr\">Sounds good.</div><br><div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Ada wrote:<br></div><blockquote>Ten?</blockquote></div>",
                Some(
                    "<div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Ada wrote:<br></div><blockquote>Ten?</blockquote></div>",
                ),
            ),
            (
                "apple, nested in a block",
                "<div>Sounds good.<div><br><blockquote type=\"cite\"><div>On 3 Jun, Ada wrote:</div><div>Ten?</div></blockquote></div></div>",
                Some(
                    "<blockquote type=\"cite\"><div>On 3 Jun, Ada wrote:</div><div>Ten?</div></blockquote>",
                ),
            ),
            (
                "thunderbird, introduced by its prefix",
                "<p>Yes.</p><div class=\"moz-cite-prefix\">On 3/6/26 Ada wrote:<br></div><blockquote type=\"cite\"><p>Ten?</p></blockquote>",
                Some(
                    "<div class=\"moz-cite-prefix\">On 3/6/26 Ada wrote:<br></div><blockquote type=\"cite\"><p>Ten?</p></blockquote>",
                ),
            ),
            (
                "introduced by a line of text",
                "Yes.<br><br>On Mon, Ada &lt;ada@example.test&gt; wrote:<br><blockquote>Ten?</blockquote>\n",
                Some(
                    "On Mon, Ada &lt;ada@example.test&gt; wrote:<br><blockquote>Ten?</blockquote>\n",
                ),
            ),
            (
                "outlook",
                "<div>Fine by me.</div><hr><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><div>Ten?</div>",
                Some("<hr><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><div>Ten?</div>"),
            ),
            (
                "written under the quote: not a tail",
                "<blockquote>Ten?</blockquote><p>Yes, ten.</p>",
                None,
            ),
            ("nothing but a quote", "<blockquote>Ten?</blockquote>", None),
            (
                "a quote inside a paragraph is left alone",
                "<p>Yes <span><blockquote>Ten?</blockquote></span></p>",
                None,
            ),
            (
                "a style stylesheet's text is not markup",
                "<style>a > b { color: red }</style><p>Yes.</p><blockquote>Ten?</blockquote>",
                Some("<blockquote>Ten?</blockquote>"),
            ),
        ];
        for (case, html, want) in cases {
            let got = html_tail(html).map(|(start, end)| &html[start..end]);
            assert_eq!(got, *want, "{case}");
        }
    }

    /// A line introduces a quote only when it ends in the colon, unless its client marked it so.
    #[test]
    fn an_introduction_in_markup_needs_its_colon_or_its_client_s_class() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            (
                "a line that mentions what Ada wrote",
                "<p>Yes.</p><p>See what Ada wrote below</p><blockquote>Ten?</blockquote>",
                Some("<blockquote>Ten?</blockquote>"),
            ),
            (
                "an introduction",
                "<p>Yes.</p><p>On Mon, Ada wrote:</p><blockquote>Ten?</blockquote>",
                Some("<p>On Mon, Ada wrote:</p><blockquote>Ten?</blockquote>"),
            ),
            (
                "a full-width colon",
                "<p>Yes.</p><p>Ada 写道：</p><blockquote>Ten?</blockquote>",
                Some("<p>Ada 写道：</p><blockquote>Ten?</blockquote>"),
            ),
            (
                "a client's own class needs no words",
                "<p>Yes.</p><div class=\"gmail_attr\">Mon, 3 Jun, Ada</div><blockquote>Ten?</blockquote>",
                Some(
                    "<div class=\"gmail_attr\">Mon, 3 Jun, Ada</div><blockquote>Ten?</blockquote>",
                ),
            ),
            (
                "Outlook's header, by its id",
                "<div>Fine.</div><div id=\"appendonsend\"><b>From:</b> Ada</div><div>Ten?</div>",
                Some("<div id=\"appendonsend\"><b>From:</b> Ada</div><div>Ten?</div>"),
            ),
            (
                "a client's quote class",
                "<p>Yes.</p><div class=\"protonmail_quote\">Ten?</div>",
                Some("<div class=\"protonmail_quote\">Ten?</div>"),
            ),
        ];
        for (case, html, want) in cases {
            let got = html_tail(html).map(|(start, end)| &html[start..end]);
            assert_eq!(got, *want, "{case}");
        }
    }

    /// Deep nesting of blocks that say nothing is read once, not once for each level: the work is
    /// the size of the markup, and the tail is still found at the bottom.
    #[test]
    fn spacers_nested_deep_are_read_once() {
        let levels = 200;
        let html = format!(
            "<p>Yes.</p>{}<blockquote>Ten?</blockquote>{}",
            format!("<div>{}", "<br><div></div>".repeat(500)).repeat(levels),
            "</div>".repeat(levels)
        );
        let got = html_tail(&html).map(|(start, end)| &html[start..end]);
        assert_eq!(got, Some("<blockquote>Ten?</blockquote>"));
    }

    /// A hundred thousand nested elements is no tail, not a stack overflow.
    #[test]
    fn markup_nested_past_the_limit_has_no_tail() {
        let deep = format!(
            "<p>Yes.</p>{}<blockquote>Ten?</blockquote>{}",
            "<div>".repeat(100_000),
            "</div>".repeat(100_000)
        );
        assert_eq!(html_tail(&deep), None);
        let limits = Limits::default().with_max_depth(2);
        let html = "<div><div><p>Yes.</p><blockquote>Ten?</blockquote></div></div>";
        assert!(tail(html, &Limits::default()).is_some());
        assert_eq!(tail(html, &limits), None);
    }

    #[test]
    fn markup_past_the_input_limit_has_no_tail() {
        let limits = Limits::default().with_max_input(10);
        assert_eq!(
            tail("<p>Yes.</p><blockquote>Ten?</blockquote>", &limits),
            None
        );
    }

    /// Many raw elements are read in one pass, and hostile shapes do not panic.
    #[test]
    fn hostile_markup_is_read_in_bounded_time_and_never_panics() {
        let styles = "<style>a{}</style>".repeat(50_000);
        assert_eq!(html_tail(&styles), None);
        let unclosed = "<style>".repeat(50_000);
        assert_eq!(html_tail(&unclosed), None);
        for html in [
            "",
            "<",
            "<<<<>>>>",
            "</",
            "</div>",
            "<div",
            "<div class=\"",
            "<!--",
            "<!",
            "<p>\u{1f600}<blockquote>\u{1f600}",
            "<blockquote>x</blockquote>é<blockquote",
        ] {
            let _ = html_tail(html);
        }
    }
}

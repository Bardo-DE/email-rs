//! The quoted tail of HTML.
//!
//! The markup is read as ammonia serializes it: every element closed or void, every attribute
//! quoted with `"` (so a `"` inside a value is escaped and ` class="` cannot come from inside
//! one), and no comment. Anything else is read as well as it can be and never panics: an element
//! left open ends where the markup does, a stray end tag closes nothing.

use crate::clients::{
    ATTRIBUTION_CLASSES, FORWARD_CLASSES, OUTLOOK_IDS, QUOTE_CLASSES, is_forward_line,
};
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
/// An image: it says nothing without a picture.
const IMG: &str = "img";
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

/// Elements that say nothing on their own when they hold nothing: a line break, or a block, a
/// phrase or a link whose content is all blank (an anchor with no text, a spacer `span`).
const SPACERS: [&str; 6] = ["a", "div", "p", "span", "font", "center"];

/// Elements that render nothing, whatever they hold: the HTML Living Standard's "hidden
/// elements" of the user agent style sheet (<https://html.spec.whatwg.org/#hidden-elements>)
/// that a mail holds (`base`, `head`, `link`, `meta`, `script`, `style`, `template`, `title`).
const HIDDEN: [&str; 8] = [
    "base", "head", "link", "meta", "script", "style", "template", "title",
];

/// The attribute an image takes its picture from: one without it shows nothing.
const SRC: &str = "src";

/// Elements that start a new line in the text of a node, as the user agent style sheet's
/// `display: block` ones do (<https://html.spec.whatwg.org/#flow-content-3>), and the cells and
/// rows of a table: a block is a line of its own, however its markup is written.
const BLOCKS: [&str; 33] = [
    "address",
    "article",
    "aside",
    "blockquote",
    "center",
    "dd",
    "details",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "td",
    "tr",
];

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

/// A text node's text, its entities for spaces and the markup's own characters read. `&amp;`
/// goes last, so that `&amp;lt;` is the text `&lt;` and not a `<`.
fn decoded(raw: &str) -> String {
    raw.replace("&nbsp;", " ")
        .replace("&#160;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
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

/// What `text_of` has still to go through.
enum Frame<'a> {
    /// A node, not yet read.
    Node(usize),
    /// The children of a node, one at a time: a node with a million of them is not pushed whole.
    Children(std::slice::Iter<'a, usize>),
    /// The end of a block.
    End,
}

/// The text a node holds, up to the length an introduction can have and a little over: reading
/// more would only say it is too long. A line break (`<br>`) and the start and the end of a block
/// element ([`BLOCKS`]) are a `\n`, so that a line of the text is a line as it is shown. Every
/// node read counts at least one byte, so that the work is bounded whatever the nodes hold.
fn text_of(tree: &Tree<'_>, index: usize) -> String {
    let mut stack = vec![Frame::Node(index)];
    // The node and what it holds, in order, one at a time; a block is followed by its end, which
    // is `None`.
    let walk = std::iter::from_fn(move || {
        loop {
            match stack.pop()? {
                Frame::End => return Some(None),
                Frame::Children(mut children) => {
                    if let Some(child) = children.next() {
                        stack.push(Frame::Children(children));
                        stack.push(Frame::Node(*child));
                    }
                }
                Frame::Node(index) => {
                    let node = tree.node(index)?;
                    if node
                        .element
                        .as_ref()
                        .is_some_and(|element| BLOCKS.contains(&element.name.as_str()))
                    {
                        stack.push(Frame::End);
                    }
                    stack.push(Frame::Children(node.children.iter()));
                    return Some(Some(node));
                }
            }
        }
    });
    walk.map(|visit| match visit {
        None => "\n".to_owned(),
        Some(node) => match &node.element {
            None => {
                let raw = tree.html.get(node.start..node.end).unwrap_or("");
                decoded(prefix(raw, ENTITY * (INTRODUCTION + 1)))
            }
            Some(element) if element.name == BR || BLOCKS.contains(&element.name.as_str()) => {
                "\n".to_owned()
            }
            Some(_) => String::new(),
        },
    })
    // Nothing is read once the text is past what an introduction can be.
    .scan(0, |len: &mut usize, piece| {
        (*len <= INTRODUCTION).then(|| {
            *len += piece.len().max(1);
            piece
        })
    })
    .collect()
}

/// Whether each node says nothing: blank text (white space and the marks that show nothing), a
/// line break, an element that renders nothing ([`HIDDEN`], an image without a picture), or a
/// spacer holding only such. A node's children come after it, so the last node is worked out
/// first and each is read from its children's answers: once for the whole document, however deep
/// it nests.
fn blanks(tree: &Tree<'_>) -> Vec<bool> {
    tree.nodes.iter().enumerate().rev().fold(
        vec![false; tree.nodes.len()],
        |mut blank, (index, node)| {
            let says_nothing = match &node.element {
                None => decoded(tree.html.get(node.start..node.end).unwrap_or(""))
                    .chars()
                    .all(|c| c.is_whitespace() || attribution::invisible(c)),
                Some(element) if [BR, WBR].contains(&element.name.as_str()) => true,
                Some(element) if HIDDEN.contains(&element.name.as_str()) => true,
                Some(element) if element.name == IMG => {
                    attribute(tree.tag(element), SRC).is_none_or(str::is_empty)
                }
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

/// Whether a node introduces the quote after it: marked so by its client, or a line ending in
/// "wrote:" or its kin. A node of lines is read by its last, and holds only that: with a line of
/// something else above it, it is a paragraph that ends in an introduction, and folding it from
/// its start would fold what the sender wrote, while a fold cannot start inside it (the range
/// would end outside it). Two lines are one when a client wrapped the sentence
/// ([`attribution::wrapped`]).
fn is_attribution(tree: &Tree<'_>, index: usize) -> bool {
    if tree
        .classes(index)
        .any(|class| ATTRIBUTION_CLASSES.contains(&class))
    {
        return true;
    }
    let text = text_of(tree, index);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(3)
        .collect();
    match lines.as_slice() {
        [line] => attribution::is_attribution(line),
        [half, line] => attribution::wrapped(half, line),
        _ => false,
    }
}

/// Whether a node is a forwarded message, which is what the mail is about and no quote of an
/// earlier one: marked so by its client, or a block whose first line is the one a client writes
/// over it.
fn is_forward(tree: &Tree<'_>, index: usize) -> bool {
    tree.classes(index)
        .any(|class| FORWARD_CLASSES.contains(&class))
        || text_of(tree, index)
            .lines()
            .find(|line| !line.trim().is_empty())
            .is_some_and(is_forward_line)
}

/// Whether the last line of a node is the one a client writes over a forwarded message.
fn ends_in_forward_line(tree: &Tree<'_>, index: usize) -> bool {
    text_of(tree, index)
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .is_some_and(is_forward_line)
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
    // Outlook's header, and what follows it, when all of that is marked as a quote: Outlook
    // puts the message it quotes after its header as plain siblings, so anything else there
    // could be the writer's own answer, and is not folded.
    if let Some(at) = said.iter().enumerate().position(|(at, child)| {
        is_outlook_header(tree, *child)
            && said
                .get(at + 1..)
                .is_some_and(|after| after.iter().all(|node| is_quote(tree, *node)))
    }) {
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
    // A forwarded message is the payload, and the quotes inside it are its own.
    if is_forward(tree, last) {
        return None;
    }
    if is_quote(tree, last) {
        let forwarded = at
            .checked_sub(1)
            .and_then(|previous| said.get(previous))
            .is_some_and(|node| ends_in_forward_line(tree, *node));
        if forwarded {
            return None;
        }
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
    use super::{decoded, tail};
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
                "outlook, its message held as a quote",
                "<div>Fine by me.</div><hr><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><blockquote>Ten?</blockquote>",
                Some(
                    "<hr><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><blockquote>Ten?</blockquote>",
                ),
            ),
            (
                "outlook, its message unmarked: it could be an answer",
                "<div>Fine by me.</div><hr><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><div>Ten?</div>",
                None,
            ),
            (
                "outlook, an answer under the marked message",
                "<div>Fine.</div><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><blockquote>Ten?</blockquote><div>See you.</div>",
                None,
            ),
            (
                "outlook, a marked quote further down is folded by the usual rule",
                "<div>Fine.</div><div id=\"divRplyFwdMsg\"><b>From:</b> Ada</div><div>Ten?</div><div>On Mon, Ada wrote:</div><blockquote>Nine?</blockquote>",
                Some("<div>On Mon, Ada wrote:</div><blockquote>Nine?</blockquote>"),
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
                "<div>Fine.</div><div id=\"appendonsend\"><b>From:</b> Ada</div><blockquote>Ten?</blockquote>",
                Some(
                    "<div id=\"appendonsend\"><b>From:</b> Ada</div><blockquote>Ten?</blockquote>",
                ),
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

    /// Only the last line of the element before a quote is read as its introduction, and a fold
    /// cannot start inside an element, so a paragraph that ends in one is not folded with it.
    #[test]
    fn a_line_above_an_introduction_in_its_element_is_not_folded() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            (
                "a sentence above it, in one element",
                "<p>Hi,</p><div>Yes, ten.<br>On Mon, Bob wrote:</div><blockquote>Ten?</blockquote>",
                Some("<blockquote>Ten?</blockquote>"),
            ),
            (
                "a sentence above it, in a block of its own",
                "<div><div>Yes, ten.</div><div>On Mon, Bob wrote:</div></div><blockquote>Ten?</blockquote>",
                Some("<blockquote>Ten?</blockquote>"),
            ),
            (
                "the introduction alone",
                "<p>Hi.</p><div>On Mon, Bob wrote:<br></div><blockquote>Ten?</blockquote>",
                Some("<div>On Mon, Bob wrote:<br></div><blockquote>Ten?</blockquote>"),
            ),
            (
                "an introduction a client wrapped over a line break",
                "<p>Hi.</p><div>On Mon, 3 Jun 2026 at 10:00, Ada Lovelace<br>&lt;ada@example.test&gt; wrote:</div><blockquote>Ten?</blockquote>",
                Some(
                    "<div>On Mon, 3 Jun 2026 at 10:00, Ada Lovelace<br>&lt;ada@example.test&gt; wrote:</div><blockquote>Ten?</blockquote>",
                ),
            ),
            (
                "in text nodes beside the quote, the fold starts at the introduction",
                "Yes, ten.<br>On Mon, Bob wrote:<br><blockquote>Ten?</blockquote>",
                Some("On Mon, Bob wrote:<br><blockquote>Ten?</blockquote>"),
            ),
        ];
        for (case, html, want) in cases {
            let got = html_tail(html).map(|(start, end)| &html[start..end]);
            assert_eq!(got, *want, "{case}");
        }
    }

    /// What renders nothing before a quote is not something written above it.
    #[test]
    fn a_message_that_is_nothing_but_a_quote_has_no_tail_whatever_is_before_it() {
        for html in [
            "<meta charset=\"utf-8\"><blockquote>Ten?</blockquote>",
            "<style>p { margin: 0 }</style><blockquote>Ten?</blockquote>",
            "<head><title>x</title><link rel=\"a\"><base href=\"b\"></head><blockquote>Ten?</blockquote>",
            "<script>var a = 1;</script><blockquote>Ten?</blockquote>",
            "<a name=\"top\"></a><blockquote>Ten?</blockquote>",
            "<img alt=\"\"><img src=\"\"><blockquote>Ten?</blockquote>",
            "<span> </span><span>&nbsp;</span><blockquote>Ten?</blockquote>",
            "<div>\u{200b}\u{feff}</div><blockquote>Ten?</blockquote>",
        ] {
            assert_eq!(html_tail(html), None, "{html}");
        }
        // What shows something is something.
        for html in [
            "<img src=\"cid:logo\"><blockquote>Ten?</blockquote>",
            "<a href=\"x\">Hi</a><blockquote>Ten?</blockquote>",
        ] {
            let got = html_tail(html).map(|(start, end)| &html[start..end]);
            assert_eq!(got, Some("<blockquote>Ten?</blockquote>"), "{html}");
        }
    }

    /// A forwarded message is the payload of the mail, and its quotes are its own.
    #[test]
    fn a_forwarded_message_is_not_a_tail() {
        for (case, html) in [
            (
                "gmail",
                "<div dir=\"ltr\">FYI<br><br><div class=\"gmail_quote\"><div dir=\"ltr\" class=\"gmail_attr\">---------- Forwarded message ---------<br>From: <b>Ada</b><br>Subject: Ten?<br></div><br><br>Ten?</div></div>",
            ),
            (
                "gmail in German",
                "<p>FYI</p><div class=\"gmail_quote\"><div class=\"gmail_attr\">---------- Weitergeleitete Nachricht ---------<br>Von: Ada<br></div><blockquote>Zehn?</blockquote></div>",
            ),
            (
                "thunderbird",
                "<p>FYI</p><div class=\"moz-forward-container\"><br>-------- Forwarded Message --------<table><tr><td>Subject:</td><td>Ten?</td></tr></table><blockquote>Ten?</blockquote></div>",
            ),
            (
                "a forward with a quote inside",
                "<p>FYI</p><div class=\"gmail_quote\"><div class=\"gmail_attr\">---------- Forwarded message ---------<br></div><div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Bob wrote:<br></div><blockquote>Ten?</blockquote></div></div>",
            ),
            (
                "apple",
                "<p>FYI</p><div>Begin forwarded message:</div><blockquote type=\"cite\">Ten?</blockquote>",
            ),
        ] {
            assert_eq!(html_tail(html), None, "{case}");
        }
        // A reply to a forward is still a reply.
        let html = "<p>Thanks.</p><div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Ada wrote:<br></div><blockquote>---------- Forwarded message ---------<br>Ten?</blockquote></div>";
        let got = html_tail(html).map(|(start, end)| &html[start..end]);
        assert_eq!(
            got,
            html.get(html.find("<div class=\"gmail_quote").unwrap_or(0)..)
        );
    }

    /// `&amp;` is read last, so an escaped entity is text and not the character it names.
    #[test]
    fn an_escaped_entity_stays_text() {
        assert_eq!(decoded("&amp;lt;b&amp;gt;"), "&lt;b&gt;");
        assert_eq!(decoded("&amp;amp;"), "&amp;");
        assert_eq!(
            decoded("a&nbsp;b &lt;c&gt; &amp; &quot;&#39;"),
            "a b <c> & \"'"
        );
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

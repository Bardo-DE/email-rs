//! The parse of a message, counted: how many elements the HTML parser builds for it, and how
//! deep it nests them.
//!
//! What a parser builds can be far more than the markup says. It repairs misnested formatting
//! elements by cloning them (`<a><div></a>` nests one level deeper each round), and a stale
//! formatting element is rebuilt in front of the next text, so a run of `<div><b i=N></div>` with
//! a different `N` each time builds a quadratic number of elements. No count of the tags a sender
//! wrote bounds that; only the parser's own tree builder knows what it does. So the markup is
//! parsed here by html5ever's tree builder, the one ammonia uses (a fragment in a `div`, the
//! default options), into a [`TreeSink`] that keeps no content: only which element is whose
//! child, so that the depth is the real tree's. The markup is fed in chunks, and after each one
//! the parse stops and is refused if it has built more elements than four for each byte of
//! the markup (and a little over; `Limit::Elements`) or nested deeper than [`Limits::max_depth`] (`Limit::Depth`). The work done
//! before a refusal is the work of at most one more chunk, so a message built to make the parser
//! spend quadratic time is refused after a few kilobytes of it.
//!
//! The same count is made of what each cleaning pass wrote, so the markup this crate returns is
//! never deeper than `max_depth`. Nothing here recurses: the tree builder keeps a stack of open
//! elements, and the depth is read from parent links without recursion.

use crate::{Error, Limit, Limits, Result};
use html5ever::driver::{ParseOpts, parse_fragment};
use html5ever::interface::{Attribute, ElementFlags, QuirksMode};
use html5ever::tendril::StrTendril;
use html5ever::tendril::stream::TendrilSink;
use html5ever::tree_builder::{NodeOrText, TreeSink};
use html5ever::{ExpandedName, LocalName, Namespace, QualName, local_name, ns};
use std::borrow::Cow;
use std::cell::RefCell;

/// How much markup is fed to the parser between two checks. Quadratic work is bounded by the
/// square of this, not of the message.
const CHUNK: usize = 4096;

/// How many elements a message may build for each byte of it. Real mail repairs its markup by
/// reconstructing unclosed formatting elements (`<font>`, `<b>`) in front of the text of every
/// block, so a sloppy newsletter builds a few elements per short block; four per byte is far
/// above that and far below what the quadratic attacks build.
const ELEMENTS_PER_BYTE: usize = 4;

/// How many elements a message may build beyond [`ELEMENTS_PER_BYTE`]: the document's own root
/// and the context element, and the few a short message implies (`<table>` makes a `tbody`).
const ELEMENT_SLACK: usize = 256;

/// The most elements the counter will hold, whatever the budget, so that the memory of the count
/// is bounded (about 40 bytes for each: some 300 MB) and not four for each byte of a 16 MiB
/// message. Ordinary mail of that size builds far fewer.
const ELEMENT_CAP: usize = 1 << 23;

/// Refuse `html` whose parse builds more elements than four for each byte (and a little over), or
/// nests them deeper than `limits.max_depth()`.
///
/// # Errors
///
/// [`Limit::Depth`] when the tree is deeper than `max_depth` (also when it was refused for its
/// element count, if it is), [`Limit::Elements`] when it has more elements than the budget.
pub(crate) fn check(html: &str, limits: &Limits) -> Result<()> {
    let max_depth = limits.max_depth();
    let budget = html
        .len()
        .saturating_mul(ELEMENTS_PER_BYTE)
        .saturating_add(ELEMENT_SLACK)
        .min(ELEMENT_CAP);
    let mut parser = parse_fragment(
        Counter::default(),
        ParseOpts::default(),
        QualName::new(None, ns!(html), local_name!("div")),
        Vec::new(),
        false,
    );
    let mut rest = html;
    while !rest.is_empty() {
        let (chunk, tail) = split_chunk(rest);
        parser.process(StrTendril::from_slice(chunk));
        rest = tail;
        parser.tokenizer.sink.sink.check(budget, max_depth)?;
    }
    parser.finish().check_end(budget, max_depth)
}

/// `text` cut after about [`CHUNK`] bytes, at a character boundary.
fn split_chunk(text: &str) -> (&str, &str) {
    let cut = (CHUNK..=CHUNK.saturating_add(3))
        .find(|at| text.is_char_boundary(*at))
        .unwrap_or(text.len());
    text.split_at_checked(cut).unwrap_or((text, ""))
}

/// A node in the counter's arena, or none (a link that points nowhere).
const NIL: u32 = u32::MAX;

/// A depth not yet known, and one of a node that is not in the document's tree.
const UNKNOWN: u32 = u32::MAX;
const DETACHED: u32 = u32::MAX - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Document,
    /// A template's contents, which hang off the template element and add no depth.
    Fragment,
    Element,
}

/// The links of one node in the tree: parent, first and last child, previous and next sibling,
/// as indexes into the arena.
#[derive(Debug, Clone, Copy)]
struct Node {
    kind: Kind,
    parent: u32,
    first: u32,
    last: u32,
    prev: u32,
    next: u32,
    /// The template contents of a template element.
    contents: u32,
    /// The depth when it was attached: right for the node, stale for what was under it if the
    /// tree was rearranged since. The exact depth is read from the links.
    depth: u32,
    /// A MathML `annotation-xml` whose `encoding` marks it an HTML integration point, which
    /// the tree builder asks the sink for: it decides whether markup inside parses as HTML.
    integration_point: bool,
}

impl Node {
    fn new(kind: Kind) -> Node {
        Node {
            kind,
            parent: NIL,
            first: NIL,
            last: NIL,
            prev: NIL,
            next: NIL,
            contents: NIL,
            depth: 0,
            integration_point: false,
        }
    }
}

fn link(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(NIL)
}

fn index(link: u32) -> Option<usize> {
    if link == NIL {
        None
    } else {
        usize::try_from(link).ok()
    }
}

/// The tree the parser builds, as links only.
#[derive(Debug)]
struct Arena {
    nodes: Vec<Node>,
    /// Elements created, the document's root and the context element included.
    elements: usize,
    /// The deepest an element was when it was attached, counting the document's root.
    deepest: u32,
}

impl Arena {
    fn node(&self, at: u32) -> Option<&Node> {
        index(at).and_then(|at| self.nodes.get(at))
    }

    fn edit(&mut self, at: u32, change: impl FnOnce(&mut Node)) {
        if let Some(node) = index(at).and_then(|at| self.nodes.get_mut(at)) {
            change(node);
        }
    }

    fn add(&mut self, node: Node) -> u32 {
        let at = link(self.nodes.len());
        self.nodes.push(node);
        at
    }

    /// Take `child` out of its parent's children.
    fn detach(&mut self, child: u32) {
        let Some(&Node {
            parent, prev, next, ..
        }) = self.node(child)
        else {
            return;
        };
        if parent == NIL {
            return;
        }
        if prev == NIL {
            self.edit(parent, |it| it.first = next);
        } else {
            self.edit(prev, |it| it.next = next);
        }
        if next == NIL {
            self.edit(parent, |it| it.last = prev);
        } else {
            self.edit(next, |it| it.prev = prev);
        }
        self.edit(child, |it| {
            it.parent = NIL;
            it.prev = NIL;
            it.next = NIL;
        });
    }

    /// Set what `child`'s depth is under `parent`.
    fn settle(&mut self, child: u32, parent: u32) {
        let above = self.node(parent).map_or(0, |it| it.depth);
        let depth = match self.node(child).map(|it| it.kind) {
            Some(Kind::Element) => above.saturating_add(1),
            _ => above,
        };
        self.edit(child, |it| it.depth = depth);
        self.deepest = self.deepest.max(depth);
    }

    /// `child` as `parent`'s last child.
    fn append(&mut self, parent: u32, child: u32) {
        if self.node(parent).is_none() || self.node(child).is_none() {
            return;
        }
        self.detach(child);
        let last = self.node(parent).map_or(NIL, |it| it.last);
        self.edit(child, |it| {
            it.parent = parent;
            it.prev = last;
            it.next = NIL;
        });
        if last == NIL {
            self.edit(parent, |it| it.first = child);
        } else {
            self.edit(last, |it| it.next = child);
        }
        self.edit(parent, |it| it.last = child);
        self.settle(child, parent);
    }

    /// `child` as the sibling before `sibling`.
    fn insert_before(&mut self, sibling: u32, child: u32) {
        let Some(&Node { parent, prev, .. }) = self.node(sibling) else {
            return;
        };
        if parent == NIL || self.node(child).is_none() || sibling == child {
            return;
        }
        self.detach(child);
        // Detaching `child` may have been the sibling's own neighbour.
        let prev = self.node(sibling).map_or(prev, |it| it.prev);
        self.edit(child, |it| {
            it.parent = parent;
            it.prev = prev;
            it.next = sibling;
        });
        self.edit(sibling, |it| it.prev = child);
        if prev == NIL {
            self.edit(parent, |it| it.first = child);
        } else {
            self.edit(prev, |it| it.next = child);
        }
        self.settle(child, parent);
    }

    /// Every child of `from` as the last children of `to`.
    fn reparent_children(&mut self, from: u32, to: u32) {
        if from == to || self.node(to).is_none() {
            return;
        }
        let Some(&Node { first, last, .. }) = self.node(from) else {
            return;
        };
        if first == NIL {
            return;
        }
        let mut cursor = first;
        while let Some(&Node { next, .. }) = self.node(cursor) {
            self.edit(cursor, |it| it.parent = to);
            self.settle(cursor, to);
            cursor = next;
        }
        let to_last = self.node(to).map_or(NIL, |it| it.last);
        self.edit(first, |it| it.prev = to_last);
        if to_last == NIL {
            self.edit(to, |it| it.first = first);
        } else {
            self.edit(to_last, |it| it.next = first);
        }
        self.edit(to, |it| it.last = last);
        self.edit(from, |it| {
            it.first = NIL;
            it.last = NIL;
        });
    }

    /// How deep the elements in the document's tree really nest, by their parent links: the
    /// document's root element is not counted, so `<div><div></div></div>` is 2.
    ///
    /// Elements that are in no tree of the document (the parser's context element, a template's
    /// contents under a template that is itself not in the tree) are not counted.
    fn exact_depth(&self) -> usize {
        let mut depths = vec![UNKNOWN; self.nodes.len()];
        let mut path: Vec<usize> = Vec::new();
        let mut deepest = 0;
        for start in 0..self.nodes.len() {
            path.clear();
            let mut cursor = Some(start);
            // The depth of what stands above the top of the path, when it is known.
            let mut above = None;
            while let Some(at) = cursor {
                match depths.get(at) {
                    Some(&known) if known != UNKNOWN => {
                        above = Some(known);
                        break;
                    }
                    _ => {}
                }
                path.push(at);
                // More steps than nodes is a cycle, which the links never make.
                if path.len() > self.nodes.len() {
                    break;
                }
                cursor = self.nodes.get(at).and_then(|node| index(node.parent));
            }
            for &at in path.iter().rev() {
                let kind = self.nodes.get(at).map(|node| node.kind);
                let depth = match (above, kind) {
                    (Some(DETACHED), _) => DETACHED,
                    (Some(above), Some(Kind::Element)) => above.saturating_add(1),
                    (Some(above), _) => above,
                    (None, Some(Kind::Document)) => 0,
                    (None, _) => DETACHED,
                };
                if let Some(slot) = depths.get_mut(at) {
                    *slot = depth;
                }
                if depth != DETACHED && kind == Some(Kind::Element) {
                    deepest = deepest.max(depth);
                }
                above = Some(depth);
            }
        }
        usize::try_from(deepest).map_or(usize::MAX, |it| it.saturating_sub(1))
    }
}

/// A handle to a node: its place in the arena and its name, which the tree builder asks for.
#[derive(Debug, Clone)]
struct Handle {
    at: u32,
    ns: Namespace,
    local: LocalName,
}

impl Handle {
    fn unnamed(at: u32) -> Handle {
        Handle {
            at,
            ns: ns!(),
            local: LocalName::from(""),
        }
    }
}

/// The tree sink: keeps the shape of the tree and how many elements it has, and nothing of what
/// is in them (text, comments, attributes and the doctype are not stored).
#[derive(Debug)]
struct Counter {
    arena: RefCell<Arena>,
}

impl Default for Counter {
    fn default() -> Counter {
        Counter {
            arena: RefCell::new(Arena {
                nodes: vec![Node::new(Kind::Document)],
                elements: 0,
                deepest: 0,
            }),
        }
    }
}

impl Counter {
    /// After a chunk: refuse a tree with more elements than `budget` or deeper than `max_depth`.
    fn check(&self, budget: usize, max_depth: usize) -> Result<()> {
        let mut arena = self.arena.borrow_mut();
        if arena.elements > budget {
            return Err(Error::limit(if arena.exact_depth() > max_depth {
                Limit::Depth
            } else {
                Limit::Elements
            }));
        }
        let attached = usize::try_from(arena.deepest.saturating_sub(1)).unwrap_or(usize::MAX);
        if attached > max_depth {
            // The depth noted as an element was attached is not the tree's once the parser has
            // moved things; read the tree's own, and go on from that.
            let exact = arena.exact_depth();
            if exact > max_depth {
                return Err(Error::limit(Limit::Depth));
            }
            arena.deepest = u32::try_from(exact.saturating_add(1)).unwrap_or(u32::MAX);
        }
        Ok(())
    }

    /// After the whole markup: the same, with the tree's own depth.
    fn check_end(self, budget: usize, max_depth: usize) -> Result<()> {
        let arena = self.arena.into_inner();
        let exact = arena.exact_depth();
        if exact > max_depth {
            Err(Error::limit(Limit::Depth))
        } else if arena.elements > budget {
            Err(Error::limit(Limit::Elements))
        } else {
            Ok(())
        }
    }
}

impl TreeSink for Counter {
    type Handle = Handle;
    type Output = Counter;
    type ElemName<'a> = ExpandedName<'a>;

    fn finish(self) -> Counter {
        self
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> Handle {
        Handle::unnamed(0)
    }

    fn elem_name<'a>(&'a self, target: &'a Handle) -> ExpandedName<'a> {
        ExpandedName {
            ns: &target.ns,
            local: &target.local,
        }
    }

    fn create_element(
        &self,
        name: QualName,
        _attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Handle {
        let mut arena = self.arena.borrow_mut();
        arena.elements = arena.elements.saturating_add(1);
        let mut element = Node::new(Kind::Element);
        // Recorded at creation, as ammonia's own tree does: later attributes do not change it.
        element.integration_point = flags.mathml_annotation_xml_integration_point;
        let at = arena.add(element);
        if flags.template {
            let mut fragment = Node::new(Kind::Fragment);
            fragment.parent = at;
            let contents = arena.add(fragment);
            arena.edit(at, |it| it.contents = contents);
        }
        Handle {
            at,
            ns: name.ns,
            local: name.local,
        }
    }

    fn create_comment(&self, _text: StrTendril) -> Handle {
        Handle::unnamed(NIL)
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Handle {
        Handle::unnamed(NIL)
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        if let NodeOrText::AppendNode(child) = child {
            self.arena.borrow_mut().append(parent.at, child.at);
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Handle,
        prev_element: &Handle,
        child: NodeOrText<Handle>,
    ) {
        let has_parent = self
            .arena
            .borrow()
            .node(element.at)
            .is_some_and(|it| it.parent != NIL);
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
    }

    fn get_template_contents(&self, target: &Handle) -> Handle {
        let contents = self
            .arena
            .borrow()
            .node(target.at)
            .map_or(NIL, |it| it.contents);
        Handle::unnamed(contents)
    }

    fn same_node(&self, x: &Handle, y: &Handle) -> bool {
        x.at == y.at
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Handle, new_node: NodeOrText<Handle>) {
        if let NodeOrText::AppendNode(node) = new_node {
            self.arena.borrow_mut().insert_before(sibling.at, node.at);
        }
    }

    fn add_attrs_if_missing(&self, _target: &Handle, _attrs: Vec<Attribute>) {}

    fn remove_from_parent(&self, target: &Handle) {
        self.arena.borrow_mut().detach(target.at);
    }

    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        self.arena
            .borrow_mut()
            .reparent_children(node.at, new_parent.at);
    }

    /// Without this the tree builder reads every `annotation-xml` as no integration point and
    /// builds a different tree from ammonia's (markup in `<annotation-xml encoding="text/html">`
    /// nests as HTML there), so the bound would not be on the tree that is cleaned.
    fn is_mathml_annotation_xml_integration_point(&self, target: &Handle) -> bool {
        self.arena
            .borrow()
            .node(target.at)
            .is_some_and(|it| it.integration_point)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(html: &str, max_depth: usize) -> Option<Limit> {
        match check(html, &Limits::default().with_max_depth(max_depth))
            .err()?
            .kind()
        {
            crate::ErrorKind::LimitExceeded(limit) => Some(*limit),
            _ => None,
        }
    }

    #[test]
    fn nesting_is_counted_without_the_fragment_root() {
        assert_eq!(refused("<div><div>x</div></div>", 2), None);
        assert_eq!(refused("<div><div>x</div></div>", 1), Some(Limit::Depth));
        assert_eq!(refused("", 0), None);
        assert_eq!(refused("plain text, no element", 0), None);
    }

    /// An end tag the parser ignores closes nothing, however the markup spells it.
    #[test]
    fn end_tags_with_nothing_to_close_do_not_lower_the_depth() {
        for open in ["object", "marquee", "applet", "template", "table><td"] {
            let html = format!("<{open}>x</div>").repeat(300);
            assert_eq!(refused(&html, 64), Some(Limit::Depth), "{open}");
        }
    }

    /// The count is of elements built, which is how many a repaired tree has, not how many tags.
    #[test]
    fn stale_formatting_elements_rebuilt_without_end_are_counted() {
        let mut html = String::new();
        for n in 0..2000 {
            html.push_str(&format!("<div><b i={n}></div>"));
        }
        assert_eq!(refused(&html, 100_000), Some(Limit::Elements));
    }

    #[test]
    fn a_template_holds_its_contents_apart_but_counts_them() {
        let html = format!("<template>{}</template>", "<div>".repeat(40));
        assert_eq!(refused(&html, 100), None);
        assert_eq!(refused(&html, 10), Some(Limit::Depth));
    }

    /// What ammonia's own tree holds, by reasoning from the spec, as `ammonia::rcdom` is not
    /// public without `--cfg ammonia_unstable` and no `markup5ever_rcdom` is in the lock file:
    /// the depth of each markup (the root the fragment parse adds not counted), and that the
    /// counter agrees both with a limit at that depth and with one below it.
    #[test]
    fn the_counted_tree_is_the_one_the_spec_builds() {
        let cases: [(&str, usize); 15] = [
            // An annotation-xml with an HTML encoding is an integration point: the section and
            // the div are children of it, however the encoding is spelled.
            (
                r#"<math><annotation-xml encoding="text/html"><section><div>"#,
                4,
            ),
            (
                r#"<math><annotation-xml encoding="TEXT/HTML"><section><div>"#,
                4,
            ),
            (
                r#"<math><annotation-xml x=y encoding="Application/XHTML+xml"><div>"#,
                3,
            ),
            // Any other encoding is not: the div breaks out of the math and sits at the top, and
            // the deepest branch is the math and its annotation-xml, left behind.
            (r#"<math><annotation-xml encoding="text/plain"><div>"#, 2),
            ("<math><annotation-xml><div>", 2),
            ("<svg><foreignObject><div><p>x", 4),
            ("<svg><desc><div>", 3),
            ("<template><div><p>x</p></div></template>", 3),
            ("<table><tr><td>x", 4),
            ("<table><td><table><td>x", 8),
            // A formatting element reopened after its end tag does not nest.
            ("<b><i></b>x</i>", 2),
            ("<select><option>a<option>b</select>", 2),
            // Scripting is on, as in ammonia's parser: a noscript holds text.
            ("<noscript><div><div>x</div></div></noscript>", 1),
            ("<p>a<p>b<p>c", 1),
            ("plain", 0),
        ];
        for (html, depth) in cases {
            assert_eq!(refused(html, depth), None, "at {depth}: {html}");
            if depth > 0 {
                assert_eq!(
                    refused(html, depth - 1),
                    Some(Limit::Depth),
                    "below {depth}: {html}"
                );
            }
        }
    }

    /// The sender's sections inside an annotation-xml that is an HTML integration point nest
    /// for real, and a div in them does not break out of it; a counter blind to that sees a
    /// flat tree here.
    #[test]
    fn markup_nested_through_annotation_xml_is_refused_by_depth() {
        let unit = format!(
            r#"<math><annotation-xml encoding="text/html">{}<div>"#,
            "<section>".repeat(128)
        );
        let html = unit.repeat(128);
        assert_eq!(refused(&html, 256), Some(Limit::Depth));
        assert_eq!(refused(&html, 1000), Some(Limit::Depth));
        // The same with an encoding that is no integration point breaks out of the math each
        // round: no deeper than the rounds and one unit's own nesting.
        assert_eq!(
            refused(&html.replace("text/html", "text/plain"), 1000),
            None
        );
    }

    /// Mail that is sloppy but ordinary is inside the element budget: ten formatting elements
    /// left open in a paragraph are rebuilt in front of the text of each next paragraph, eleven
    /// elements for the eight bytes of `</p><p>x`, more than one for each byte.
    #[test]
    fn sloppy_formatting_rebuilt_in_every_block_is_inside_the_budget() {
        let mut html = String::from("<p>");
        for tag in [
            "b", "i", "u", "em", "strong", "font", "small", "big", "s", "strike",
        ] {
            html.push_str(&format!("<{tag}>"));
        }
        html.push_str(&"</p><p>x".repeat(2000));
        assert_eq!(refused(&html, 256), None);
        let sparse = format!(
            "{}{}",
            &html[..html.len() - 2000 * 8],
            "</p><div>x</div>".repeat(2000)
        );
        assert_eq!(refused(&sparse, 256), None);
    }

    #[test]
    fn split_chunks_end_on_character_boundaries() {
        let text = "é".repeat(CHUNK);
        let (head, tail) = split_chunk(&text);
        assert!(head.len() >= CHUNK && head.len() + tail.len() == text.len());
        assert_eq!(split_chunk("short"), ("short", ""));
    }
}

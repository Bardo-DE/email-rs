//! The quoted tail of plain text.
//!
//! Read from the end, line by line, without collecting the lines: the tail is what the last lines
//! are, so the work is the length of the tail and the few lines above it, plus one forward pass
//! for Outlook's divider. Nothing is allocated for a line that is not read as an introduction, a
//! divider or a header.

use crate::{Limits, attribution, clients};
use std::ops::Range;

/// The lines of `text` with where each starts, last first.
fn lines_rev(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split_inclusive('\n')
        .rev()
        .scan(text.len(), |at, line| {
            *at = at.saturating_sub(line.len());
            Some((*at, line))
        })
}

fn blank(line: &str) -> bool {
    line.trim().is_empty()
}

fn quoted(line: &str) -> bool {
    line.trim_start().starts_with('>')
}

/// Where the first of the lines that introduce a quote starting at `first` begins, when there is
/// such a line above it ("On Mon, 3 Jun 2026, Ada Lovelace\n<ada@x> wrote:"): the line before
/// the blank ones above `first`, and the one before that when a client wrapped the sentence
/// ([`attribution::wrapped`]: a line above that is a sentence of its own is not part of it).
fn introduction(text: &str, first: usize) -> Option<usize> {
    let mut above = lines_rev(text.get(..first)?).skip_while(|(_, line)| blank(line));
    let (one, line) = above.next()?;
    if !attribution::is_attribution(line) {
        return None;
    }
    Some(
        above
            .next()
            .filter(|(_, half)| attribution::wrapped(half, line))
            .map_or(one, |(half_at, _)| half_at),
    )
}

/// Whether what follows Outlook's divider line is the header block of a quoted message and
/// nothing that could be the writer's own: a header line (`From:`, `Sent:`, ... in the words of
/// the word list), more header lines and blank ones, and then only lines marked with `>` or
/// blank ones, or nothing.
fn quoted_message(rest: &str) -> bool {
    let mut lines = rest.lines().skip_while(|line| blank(line)).peekable();
    lines
        .peek()
        .is_some_and(|line| attribution::is_header(line))
        && lines
            .skip_while(|line| blank(line) || attribution::is_header(line))
            .all(|line| blank(line) || quoted(line))
}

/// Where Outlook's divider starts, when it is the start of a quoted message that is known to be
/// quoted throughout: the first divider line that the header block of the message it quotes
/// follows, blank lines between aside, with nothing under the block but lines marked with `>`.
/// A divider with no header under it is a line someone typed, and what is written under it is
/// theirs.
///
/// Outlook writes the message it quotes with no marker on its lines, so an answer written under
/// it cannot be told from it. The crate reads mail from strangers and folds only what is known
/// to be quoted: when a line under the headers is not marked, nothing of the divider is folded.
fn divider(text: &str) -> Option<usize> {
    text.split_inclusive('\n')
        .scan(0_usize, |at, line| {
            let start = *at;
            *at += line.len();
            Some((start, line, *at))
        })
        .filter(|(_, line, _)| attribution::is_divider(line))
        .find_map(|(start, _, next)| quoted_message(text.get(next..)?).then_some(start))
}

pub(crate) fn tail(text: &str, limits: &Limits) -> Option<Range<usize>> {
    if text.len() > limits.max_input() {
        return None;
    }
    // A run of `>` lines at the end, blank lines among and after them.
    let first = lines_rev(text)
        .take_while(|(_, line)| quoted(line) || blank(line))
        .filter(|(_, line)| quoted(line))
        .map(|(at, _)| at)
        .last();
    let marked = first.map(|first| introduction(text, first).unwrap_or(first));
    let divider = divider(text);
    let start = match (marked, divider) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    // Something written above it, or there is nothing to read.
    let above = text.get(..start)?;
    if above.trim().is_empty() {
        return None;
    }
    // A forwarded message is what the mail is about, not a quote of an earlier one.
    if above
        .lines()
        .any(|line| !quoted(line) && clients::is_forward_line(line))
    {
        return None;
    }
    Some(start..text.len())
}

#[cfg(test)]
mod tests {
    use super::tail;
    use crate::Limits;

    fn text_tail(text: &str) -> Option<&str> {
        tail(text, &Limits::default()).map(|range| &text[range])
    }

    /// A line above an introduction is joined to it only when it is the unfinished start of one.
    #[test]
    fn a_line_above_an_introduction_is_kept_unless_it_is_the_start_of_it() {
        assert_eq!(
            text_tail("Thanks\nada@example.test wrote:\n> hi\n"),
            Some("ada@example.test wrote:\n> hi\n")
        );
        assert_eq!(
            text_tail("Thanks\n<ada@example.test> wrote:\n> hi\n"),
            Some("<ada@example.test> wrote:\n> hi\n")
        );
        assert_eq!(
            text_tail(
                "Yes.\nOn Mon, 3 Jun 2026 at 10:00, Ada Lovelace\n<ada@example.test> wrote:\n> hi\n"
            ),
            Some("On Mon, 3 Jun 2026 at 10:00, Ada Lovelace\n<ada@example.test> wrote:\n> hi\n")
        );
        // A finished sentence is not the start of one, whatever it holds.
        assert_eq!(
            text_tail("See you at 10.\nada@example.test wrote:\n> hi\n"),
            Some("ada@example.test wrote:\n> hi\n")
        );
    }

    /// Outlook's divider starts a tail when the header block of the quoted message follows it
    /// and nothing under the block is unmarked.
    #[test]
    fn a_divider_is_a_tail_when_headers_and_marked_lines_follow_it() {
        let text = "Fine.\n\n-----Original Message-----\nFrom: Ada\nSent: Monday\nSubject: Ten?\n\n> Ten?\n>\n> Thanks\n";
        assert_eq!(
            text_tail(text),
            Some(
                "-----Original Message-----\nFrom: Ada\nSent: Monday\nSubject: Ten?\n\n> Ten?\n>\n> Thanks\n"
            )
        );
        let in_german = "Gut.\n\n-----Ursprüngliche Nachricht-----\n\nVon: Ada\n\n> Zehn?\n";
        assert_eq!(
            text_tail(in_german),
            Some("-----Ursprüngliche Nachricht-----\n\nVon: Ada\n\n> Zehn?\n")
        );
        // Nothing under the headers is nothing that could be the writer's.
        let bare = "Fine.\n\n-----Original Message-----\nFrom: Ada\nSubject: Ten?\n";
        assert_eq!(
            text_tail(bare),
            Some("-----Original Message-----\nFrom: Ada\nSubject: Ten?\n")
        );
    }

    /// Outlook marks no line of the message it quotes, so what is under its headers could be an
    /// answer: nothing is folded.
    #[test]
    fn a_divider_over_an_unmarked_message_hides_nothing() {
        for text in [
            "Fine.\n\n-----Original Message-----\nFrom: Ada\nSent: Monday\nSubject: Ten?\n\nTen?\n",
            "Gut.\n\n-----Ursprüngliche Nachricht-----\n\nVon: Ada\n\nZehn?\n",
            // Marked lines with an answer under them.
            "Fine.\n\n-----Original Message-----\nFrom: Ada\n\n> Ten?\n\nSee you at ten.\n",
            // Marked lines with an answer between.
            "Fine.\n\n-----Original Message-----\nFrom: Ada\n\nSee you.\n> Ten?\n",
        ] {
            let folded = text_tail(text);
            assert!(
                folded.is_none_or(|tail| !tail.contains("-----")),
                "{text:?}: {folded:?}"
            );
        }
    }

    /// A marked run under an unmarked message is a tail by the usual rule, and only that run.
    #[test]
    fn marked_lines_under_an_unmarked_message_are_a_tail_of_their_own() {
        let text = "Fine.\n\n-----Original Message-----\nFrom: Ada\n\nSee you.\n\n> Ten?\n";
        assert_eq!(text_tail(text), Some("> Ten?\n"));
    }

    /// A divider with nothing under it that is a header is a line someone wrote, and a reply
    /// written under it is theirs.
    #[test]
    fn a_divider_without_headers_hides_nothing() {
        for text in [
            "Look for the line -----Original Message----- in the mail.\n",
            "Fine.\n-----Original Message-----\nI wrote the answer here.\n\nSee you.\n",
            "Fine.\n\n-----Original Message-----\n\nThe reply is below this line.\n",
            "Fine.\n\n-----Original Message-----\nHello: Ada\n\nTen.\n",
        ] {
            assert_eq!(text_tail(text), None, "{text:?}");
        }
        // A divider typed in the text, and a real, marked one further down.
        let text = "Fine.\n-----Original Message-----\nnot a header\n\n-----Original Message-----\nFrom: Ada\n\n> Ten?\n";
        assert_eq!(
            text_tail(text),
            Some("-----Original Message-----\nFrom: Ada\n\n> Ten?\n")
        );
    }

    /// A message that forwards one is the payload, whether or not its lines are quoted.
    #[test]
    fn a_forwarded_message_is_not_a_tail() {
        for text in [
            "FYI\n\n---------- Forwarded message ---------\nFrom: Ada\n\n> Ten?\n",
            "FYI\n\n-------- Forwarded Message --------\nSubject: Ten?\n\n> Ten?\n",
            "FYI\n\nBegin forwarded message:\n\n> From: Ada\n> Ten?\n",
            "FYI\n\n---------- Weitergeleitete Nachricht ---------\nVon: Ada\n\n> Zehn?\n",
        ] {
            assert_eq!(text_tail(text), None, "{text:?}");
        }
        // A reply to a forward quotes its marker, which is the quote's own.
        let text =
            "Thanks.\n\nOn Mon, Ada wrote:\n> ---------- Forwarded message ---------\n> Ten?\n";
        assert_eq!(
            text_tail(text),
            Some("On Mon, Ada wrote:\n> ---------- Forwarded message ---------\n> Ten?\n")
        );
    }

    /// An introduction with a mark that shows nothing round it is one.
    #[test]
    fn marks_that_show_nothing_do_not_hide_the_introduction() {
        let text = "Yes.\n\nOn Mon, Ada wrote:\u{200f}\n> Ten?\n";
        assert_eq!(
            text_tail(text),
            Some("On Mon, Ada wrote:\u{200f}\n> Ten?\n")
        );
    }
}

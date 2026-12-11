//! The quoted tail of plain text.
//!
//! Read from the end, line by line, without collecting the lines: the tail is what the last lines
//! are, so the work is the length of the tail and the few lines above it, plus one forward pass
//! for Outlook's divider. Nothing is allocated for a line.

use crate::{Limits, attribution};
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
/// the blank ones above `first`, and the one before that when a client wrapped the sentence.
fn introduction(text: &str, first: usize) -> Option<usize> {
    let mut above = lines_rev(text.get(..first)?).skip_while(|(_, line)| blank(line));
    let (one, line) = above.next()?;
    if !attribution::is_attribution(line) {
        return None;
    }
    // A client that wraps the line leaves its first half above, unfinished (no full stop, no
    // colon, as "On Mon, 3 Jun 2026 at 10:00, Ada Lovelace" is), and the second half starts
    // mid-sentence: with the address's `<`, or a small letter.
    let continues = line
        .trim_start()
        .starts_with(|c: char| c == '<' || c.is_lowercase());
    if continues && let Some((half_at, half)) = above.next() {
        let half = half.trim();
        if !half.is_empty() && !half.ends_with(['.', '!', '?', ':', '：']) {
            return Some(half_at);
        }
    }
    Some(one)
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
    // Outlook's divider, wherever the first one is.
    let divider = text
        .split_inclusive('\n')
        .scan(0_usize, |at, line| {
            let start = *at;
            *at += line.len();
            Some((start, line))
        })
        .find(|(_, line)| attribution::is_divider(line))
        .map(|(at, _)| at);
    let start = match (marked, divider) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    // Something written above it, or there is nothing to read.
    if text.get(..start)?.trim().is_empty() {
        return None;
    }
    Some(start..text.len())
}

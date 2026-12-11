# email-quote

[![Crates.io](https://img.shields.io/crates/v/email-quote)](https://crates.io/crates/email-quote)
[![docs.rs](https://img.shields.io/docsrs/email-quote)](https://docs.rs/email-quote)
[![CI](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-orange)](https://github.com/Bardo-DE/email-rs#minimum-supported-rust-version-msrv)

Where the quoted tail of an email reply starts, in plain text and in HTML, and the line that
introduces it ("On Monday, Ada wrote:", "Am Dienstag schrieb Cy:") in the languages of its word
list. Pure functions of the text, with no I/O and no runtime dependencies (the word lists are
compiled into the crate when it is built, with the `toml` build-dependency, and nothing is parsed
when it runs): what you do with the range (fold it behind a toggle, strip it, count it) is yours. The matching is a heuristic built
on what mail clients write, and `None` is always the safe answer.

```sh
cargo add email-quote
```

```toml
[dependencies]
email-quote = "0.1"
```

```rust
use email_quote::{Limits, html_tail, is_attribution, text_tail};

fn main() {
    let limits = Limits::default();

    let text = "Sounds good.\n\nOn Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n";
    let tail = text_tail(text, &limits).expect("a quoted tail");
    assert_eq!(&text[tail], "On Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n");

    let html = "<p>Sounds good.</p>\
                <div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Ada wrote:</div>\
                <blockquote>Ten?</blockquote></div>";
    let tail = html_tail(html, &limits).expect("a quoted tail");
    assert!(html[tail].starts_with("<div class=\"gmail_quote\">"));

    assert!(is_attribution("Le 3 mars, Bea a écrit :"));
}
```

Only a tail is found: the last thing a message holds, when it is a quote. A reply written under
or between the quoted parts is not a tail. Plain text is read for `>` lines and Outlook's
divider with its header block under it when the message under it is marked with `>`, HTML for `<blockquote>`, the quote containers of Gmail, Yahoo, Proton Mail and
Thunderbird, and Outlook's reply header when the message after it is held in a quote. Outlook marks the message it quotes in no way of its own, so nothing unmarked is folded: an answer under it could not be told apart. A forwarded message is the payload and has no tail. `Limits` bounds the input size and the markup nesting;
past either there is no tail. The documentation on [docs.rs](https://docs.rs/email-quote) covers
the heuristics, the languages, the standards (there is none for where a quote starts), and the
limits.

## Features

None.

## Minimum supported Rust version

1.98.

## License

MIT or Apache-2.0, at your option.

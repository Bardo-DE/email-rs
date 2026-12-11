# email-quote

Where the quoted tail of an email reply starts, in plain text and in HTML, and the line that
introduces it ("On Monday, Ada wrote:", "Am Dienstag schrieb Cy:") in the languages of its word
list. Pure functions of the text, with no I/O and no runtime dependencies: what you do with the range (fold it
behind a toggle, strip it, count it) is yours.

```rust
let html = "<p>Sounds good.</p>\
            <div class=\"gmail_quote\"><div class=\"gmail_attr\">On Mon, Ada wrote:</div>\
            <blockquote>Ten?</blockquote></div>";
let limits = email_quote::Limits::default();
let tail = email_quote::html_tail(html, &limits).expect("a quoted tail");
assert!(html[tail].starts_with("<div class=\"gmail_quote\">"));

let text = "Sounds good.\n\nOn Mon, 3 Jun 2026, Ada wrote:\n> Ten?\n";
assert_eq!(email_quote::text_tail(text, &limits), Some(14..text.len()));

assert!(email_quote::is_attribution("Le 3 mars, Bea a écrit :"));
```

## What is a tail

Only a tail: the last thing a message holds, when it is a quote. A quote with the reply written
under it or between its parts is not a tail, and a message that is nothing but a quote has
nothing above to read, so neither is found. `None` is always the safe answer.

- **Plain text:** a run of `>` lines at the end, with the line or two before it that introduce
  it, or Outlook's `-----Original Message-----` divider (in the language of the client:
  "Ursprüngliche Nachricht", "Message d'origine", "Mensaje original"...) and everything under it.
- **HTML:** a `<blockquote>`, a block a mail client marks as a quote (`gmail_quote`,
  `yahoo_quoted`, `protonmail_quote`, `moz-forward-container`) or Outlook's reply header
  (`divRplyFwdMsg`, `appendonsend`) and what follows it, with the line that introduces it
  (`gmail_attr`, `moz-cite-prefix`, or a short line ending in "wrote:" or its kin). It is looked
  for in the last block, down through the blocks that hold blocks.

The range starts and ends at a tag boundary, so wrapping it keeps the markup well formed.

## Input

The HTML is read as [ammonia](https://crates.io/crates/ammonia) serializes it: quoted attributes,
closed elements, no comments. Run [`email-sanitize`](https://crates.io/crates/email-sanitize)
first, as a program showing mail should anyway. Other markup is read as well as it can be and
never panics. The reader decodes only the entities that matter to spaces and markup (`&nbsp;`,
`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&#160;`), so an introduction written with another
entity is not recognised.

`Limits` bounds what a stranger's message can cost: `max_input` (4 MiB) and `max_depth` (256
elements of nesting). Past either there is no tail. Set them with
`Limits::default().with_max_input(..)` and read them with `max_input()`. A reply is some tens of
kilobytes, so 4 MiB is generous; the markup reader keeps about 100 bytes for each tag or text run,
so the limit also bounds its memory (about 140 MB at the worst), while the text reader keeps
nothing per line.

## The words

The phrases that end an introduction are in `attribution.toml`, one entry per language (English,
French, German, Spanish, Italian, Swedish/Danish/Norwegian, Dutch, Polish, Portuguese, Finnish,
Chinese, Russian, Japanese, Korean, Turkish, Czech, Slovak, Slovenian, Catalan, Romanian, Greek,
Indonesian/Malay and Vietnamese), written into the crate when it is built: `languages()` lists
them and `is_attribution` is the one matcher. A phrase is matched as a whole word, outside a URL,
followed by at most a short name and the colon that ends the line (`:` or full-width `：`; the
colon is required). `rewrote` does not match `wrote`, and "See what Ada wrote below" is not an
introduction. The titles Outlook writes over the quoted message are in the same file, and the
classes and ids clients mark quotes with in `clients.toml`; the build fails on a phrase that is
not lower case or is listed twice.

A client that writes the date and the sender with no verb at all (Gmail in some languages) has
nothing to match and is recognised by its HTML class only; the list holds forms real clients
write, not every language.

## Features

None.

Licensed under MIT or Apache-2.0, at your option.

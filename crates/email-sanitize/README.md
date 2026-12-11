# email-sanitize

[![Crates.io](https://img.shields.io/crates/v/email-sanitize)](https://crates.io/crates/email-sanitize)
[![docs.rs](https://img.shields.io/docsrs/email-sanitize)](https://docs.rs/email-sanitize)
[![CI](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-orange)](https://github.com/Bardo-DE/email-rs#minimum-supported-rust-version-msrv)

Untrusted email HTML made safe to show, with no I/O: an allowlist sanitizer on
[ammonia](https://crates.io/crates/ammonia), a CSS scrub that takes out everything that fetches
or runs, and limits on what it will read. Built for showing mail from strangers in a sealed
frame. The output carries no script, no event handler, no `javascript:` URL and, with remote
images blocked (the default), nothing that fetches from the network.

```sh
cargo add email-sanitize
```

```toml
[dependencies]
email-sanitize = "0.1"
```

```rust
use email_sanitize::{Css, RemoteImages, Sanitizer};

fn main() -> Result<(), email_sanitize::Error> {
    let sanitizer = Sanitizer::builder()
        .remote_images(RemoteImages::Blocked)
        .css(Css::Scrubbed)
        .reserved_prefix("app-")
        .build()?;

    let safe = sanitizer.sanitize(
        r#"<p onclick="steal()" class="app-inset">See <img src="https://tracker.test/p.gif"> the notes.</p>"#,
    )?;
    assert!(!safe.as_str().contains("onclick"));
    assert!(!safe.as_str().contains("tracker.test"));
    assert!(!safe.as_str().contains("app-"));
    // The one image was dropped, and counted: ask the reader before loading it.
    assert_eq!(safe.blocked_remote(), 1);
    Ok(())
}
```

Build a `Sanitizer` once and share it: it is `Send + Sync` and cheap to clone. Markup past a
size, nesting or element-count limit is refused with an error (the parse is counted before the
cleaning runs, so markup built to make the parser blow up is refused early), and the caller shows
the message as text. Show the output in a sealed frame or a box that contains its painting. The
documentation on [docs.rs](https://docs.rs/email-sanitize) covers what is kept and dropped and
why, the standards followed, how hostile input is bounded, and the defaults.

## Features

None.

## Minimum supported Rust version

1.98.

## License

MIT or Apache-2.0, at your option.

# email-sanitize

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
size or nesting limit is refused with an error, and the caller shows the message as text. The
documentation on [docs.rs](https://docs.rs/email-sanitize) covers what is kept and dropped and
why, the standards followed, how hostile input is bounded, and the defaults.

## Features

None.

## Minimum supported Rust version

1.98.

## License

MIT or Apache-2.0, at your option.

# email-rs

[![CI](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-orange)](#minimum-supported-rust-version-msrv)
[![dependency status](https://deps.rs/repo/github/Bardo-DE/email-rs/status.svg)](https://deps.rs/repo/github/Bardo-DE/email-rs)

What an email client needs after the parse. [mail-parser](https://crates.io/crates/mail-parser)
turns a message into its parts; these crates tell you what to do with them.

This repository contains the following crates:

| Name | Description | Links |
| --- | --- | --- |
| [email-headers](crates/email-headers) | What a message's headers mean: whether the sender checked out, how to unsubscribe, whether a read receipt is asked for | [![Crates.io](https://img.shields.io/crates/v/email-headers)](https://crates.io/crates/email-headers) [![docs.rs](https://img.shields.io/docsrs/email-headers)](https://docs.rs/email-headers) |
| [email-crypto](crates/email-crypto) | Encrypted and signed email, in OpenPGP and S/MIME | [![Crates.io](https://img.shields.io/crates/v/email-crypto)](https://crates.io/crates/email-crypto) [![docs.rs](https://img.shields.io/docsrs/email-crypto)](https://docs.rs/email-crypto) |
| [email-sanitize](crates/email-sanitize) | Email HTML made safe to show | [![Crates.io](https://img.shields.io/crates/v/email-sanitize)](https://crates.io/crates/email-sanitize) [![docs.rs](https://img.shields.io/docsrs/email-sanitize)](https://docs.rs/email-sanitize) |
| [email-quote](crates/email-quote) | Where the quoted part of a reply begins | [![Crates.io](https://img.shields.io/crates/v/email-quote)](https://crates.io/crates/email-quote) [![docs.rs](https://img.shields.io/docsrs/email-quote)](https://docs.rs/email-quote) |
| [bimi](crates/bimi) | Whether a message may show its sender's logo | [![Crates.io](https://img.shields.io/crates/v/bimi)](https://crates.io/crates/bimi) [![docs.rs](https://img.shields.io/docsrs/bimi)](https://docs.rs/bimi) |

None of them touch the network, the disk or the clock, and all of them are built to read mail
from strangers.

## How to build

```bash
cargo build --workspace --all-features
cargo test --workspace --all-features
```

## Minimum supported Rust version (MSRV)

1.98, checked in CI on every change.

## License

MIT or Apache-2.0, at your option.

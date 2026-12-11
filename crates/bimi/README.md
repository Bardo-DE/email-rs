# bimi

[![Crates.io](https://img.shields.io/crates/v/bimi)](https://crates.io/crates/bimi)
[![docs.rs](https://img.shields.io/docsrs/bimi)](https://docs.rs/bimi)
[![CI](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Bardo-DE/email-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-orange)](https://github.com/Bardo-DE/email-rs#minimum-supported-rust-version-msrv)

Brand Indicators for Message Identification, with no I/O: the BIMI assertion record a domain
publishes at `default._bimi.<domain>`, the DMARC policy record it rests on (RFC 7489 §6.3,
§6.6.3), and the rule that says whether that policy is strict enough to show the sender's logo.
The DNS lookups, the fetch of the logo and the check of its certificate are yours; this reads
the TXT strings you give it, never panics on them, and bounds the work with a `Limits` value.

```sh
cargo add bimi
```

```toml
[dependencies]
bimi = "0.1"
```

```rust
use bimi::{AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, Limits, enforced};

fn main() {
    let limits = Limits::default();

    // The TXT strings at `default._bimi.<domain>` and `_dmarc.<domain>`, one string per record
    // (a record DNS split into 255-byte character-strings is concatenated first).
    let bimi_txts = ["v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem"];
    let record = BimiRecord::select(bimi_txts, &limits)
        .expect("one BIMI record")
        .expect("a usable one");
    assert_eq!(record.location.unwrap().to_string(), "https://brand.example/logo.svg");

    let dmarc_txts = ["v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@brand.example"];
    let dmarc = DmarcRecord::select(dmarc_txts, &limits)
        .expect("one DMARC record")
        .expect("a policy");
    assert_eq!(dmarc.policy, DmarcPolicy::Reject);
    assert!(enforced(AuthorDomain::Organizational(Some(&dmarc))));
}
```

A logo needs `p=reject`, or `p=quarantine` with `pct=100`, for the author domain and for the
organizational domain. That the message passed DMARC is for you to establish from its
authentication results. Checking the Verified Mark Certificate at the `a=` URL is in the `vmc`
feature of [`email-crypto`](https://docs.rs/email-crypto).

## Features

None.

## Minimum supported Rust version

1.98.

## License

MIT or Apache-2.0, at your option.

## Documentation

The standards table, what is not supported and why, every limit and the reasons for the
defaults are on [docs.rs](https://docs.rs/bimi).

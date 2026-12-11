//! Fuzz targets for the email-rs crates, as functions of bytes.
//!
//! Each target is one `pub fn <target>(data: &[u8])` holding its whole body, so the same code
//! runs under libFuzzer (`fuzz/fuzz_targets/<target>.rs`) and in a stable test that replays the
//! corpus (`fuzz/tests/corpus.rs`). A target asserts what the crate documents, not only that it
//! returns: a bound that holds, a refusal that names its limit, a result that agrees with
//! another way of reading the same bytes. Where an assertion is an inference from the docs
//! rather than a sentence of them, the comment on it says so.
//!
//! | Target | Crate | Input |
//! | --- | --- | --- |
//! | [`headers_message`] | `email-headers` | a whole message |
//! | [`headers_bytes`] | `email-headers` | header bytes, a link, a message to re-date |
//! | [`bimi_records`] | `bimi` | TXT records, one per line |
//! | [`sanitize_html`] | `email-sanitize` | HTML |
//! | [`sanitize_css`] | `email-sanitize` | CSS |
//! | [`quote_text`] | `email-quote` | plain text |
//! | [`quote_html`] | `email-quote` | HTML |
//! | [`crypto_smime`] | `email-crypto` | a whole message |
//! | [`crypto_openpgp`] | `email-crypto` | a whole message |
//! | [`crypto_keys`] | `email-crypto` | key, certificate, PKCS#12 and mark certificate files |
#![forbid(unsafe_code)]

mod crypto;
mod headers;
mod markup;
mod quote;
mod records;
mod sanitize;
pub mod seeds;

pub use crypto::{crypto_keys, crypto_openpgp, crypto_smime};
pub use headers::{headers_bytes, headers_message};
pub use quote::{quote_html, quote_text};
pub use records::bimi_records;
pub use sanitize::{sanitize_css, sanitize_html};

/// A fuzz target: it panics when an input breaks a promise of the crate it runs.
pub type Target = fn(&[u8]);

/// Every target, by name: what the corpus replay runs each directory of `fuzz/corpus` through.
pub const TARGETS: &[(&str, Target)] = &[
    ("headers_message", headers_message),
    ("headers_bytes", headers_bytes),
    ("bimi_records", bimi_records),
    ("sanitize_html", sanitize_html),
    ("sanitize_css", sanitize_css),
    ("quote_text", quote_text),
    ("quote_html", quote_html),
    ("crypto_smime", crypto_smime),
    ("crypto_openpgp", crypto_openpgp),
    ("crypto_keys", crypto_keys),
];

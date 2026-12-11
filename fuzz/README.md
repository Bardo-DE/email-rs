# Fuzzing email-rs

Ten libFuzzer targets, one per parsing entry point of the workspace. Each target is a
function in `src/lib.rs` (`pub fn <target>(data: &[u8])`) that feeds arbitrary bytes to
the crate and asserts what the crate documents: no panic, limits honoured, and the
security properties (a sanitized document carries no script, a refused input says why).
`fuzz_targets/<target>.rs` only calls that function.

| Target | Crate | What it feeds |
| --- | --- | --- |
| `headers_message` | email-headers | a whole message: Authentication-Results, List-*, receipts |
| `headers_bytes` | email-headers | raw header bytes, mailto and https URIs, legacy charsets, Date and Resent |
| `bimi_records` | bimi | BIMI and DMARC TXT records |
| `sanitize_html` | email-sanitize | an HTML document |
| `sanitize_css` | email-sanitize | a stylesheet and a declaration list |
| `quote_text` | email-quote | a plain-text reply |
| `quote_html` | email-quote | an HTML reply |
| `crypto_smime` | email-crypto | S/MIME messages (signed, enveloped, BER) |
| `crypto_openpgp` | email-crypto | OpenPGP messages, armor, packets, Autocrypt |
| `crypto_keys` | email-crypto | certificates, PKCS#8, PKCS#12, OpenPGP keys, mark certificates |

## Run one target

The fuzzer needs a nightly toolchain and `cargo install cargo-fuzz`. With nightly active
(for example `rustup override set nightly` inside `fuzz/`):

```sh
cargo fuzz run headers_message fuzz/corpus/headers_message -- -max_total_time=60 -rss_limit_mb=2048
```

New inputs the fuzzer finds go into the corpus directory you pass first; commit only the
ones worth keeping (small, and covering something the seeds do not). Crashes land in
`fuzz/artifacts/<target>/`. CI runs every target this way for a minute.

## Stable replay

`tests/corpus.rs` runs on stable, without libFuzzer:

```sh
cargo test --manifest-path fuzz/Cargo.toml --locked
```

For every file in `corpus/<target>/` it runs the target on the file as it is, on each
truncation at every eighth of its length, and with one byte flipped, so the regression
corpus is checked on every push. The fuzz crate is outside the workspace (`exclude` in the
root `Cargo.toml`) and keeps its own `Cargo.lock`: create it once with
`cargo generate-lockfile --manifest-path fuzz/Cargo.toml` and commit it.

The seeds that need the fixture keys (a sealed message the fixture identity can open)
cannot be written by hand: `cargo test --manifest-path fuzz/Cargo.toml --test corpus -- --ignored write_valid_seeds`
writes them into the corpus, and `the_valid_seeds_run_clean` checks they decrypt or verify.

## Add a crash as a regression

1. Take the file CI uploaded (artifact `fuzz-crash-<target>`) or `fuzz/artifacts/<target>/crash-...`.
2. Minimise it: `cargo fuzz tmin <target> <file>`.
3. Fix the crate, not the target. If the target's assertion is what is wrong, say why in the
   commit.
4. Copy the minimised file to `fuzz/corpus/<target>/<what-it-attacks>.<ext>` (a descriptive
   name, under 64 KiB) and run the stable replay above: it fails before the fix and passes
   after.

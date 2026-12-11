# bimi

Brand Indicators for Message Identification, with no I/O: the BIMI assertion record a domain
publishes at `default._bimi.<domain>`, and the rule that says whether the DMARC policy behind a
message is strict enough to show its sender's logo. The DNS lookups, the fetch of the logo and
the check of its certificate are yours; this reads the TXT strings you give it.

```rust
use bimi::{AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, Limits, enforced};

let limits = Limits::default();

// The TXT strings at `default._bimi.<domain>` and `_dmarc.<domain>`, one string per record
// (a record DNS split into 255-byte character-strings is concatenated first).
let bimi_txts = ["v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem"];
let record = BimiRecord::select(bimi_txts, &limits).expect("one BIMI record").expect("a usable one");
assert_eq!(record.location.unwrap().to_string(), "https://brand.example/logo.svg");

let dmarc_txts = ["v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@brand.example"];
let dmarc = DmarcRecord::select(dmarc_txts, &limits).expect("one DMARC record").expect("a policy");
assert_eq!(dmarc.policy, DmarcPolicy::Reject);
assert!(enforced(AuthorDomain::Organizational(Some(&dmarc))));
```

## What is decided

- `v=BIMI1` must come first and be exact; tag names are any case; tags this crate does not know
  are ignored; `l` and `a` appear at most once and are each empty or one `https:` URL with a host,
  no credentials and at most `Limits::max_url_len` bytes. A comma-separated list (an older draft) is
  refused rather than guessed at. The URLs are `http::Uri` values: http 1.x is a public
  dependency of this crate.
- A TXT string is a candidate when it opens with `v=BIMI1` (or `v=DMARC1`), whatever its length;
  the others are skipped. `select` returns `None` for no candidate or several (the draft, and
  RFC 7489 §6.6.3 for DMARC, have several records mean none), and `Some(Err(_))` when the one
  candidate is not usable. Candidates are counted before any is parsed. Both `select`s take any
  iterator of strings, and a TXT record split into 255-byte character-strings must be
  concatenated by the caller first.
- In a DMARC record only `p` is required: a malformed `sp` or `pct` is ignored and takes its
  default (`sp` follows `p`, `pct` is 100), as RFC 7489 §6.3 has it.
- A logo needs a DMARC policy at enforcement: `reject`, or `quarantine` applied to all mail
  (`pct=100`), for the author domain and for the organizational domain (`enforced`, given an
  `AuthorDomain` naming the records found). That the message passed DMARC for the author domain
  is for the caller to establish from its own authentication results: pass `enforced` only for
  messages that did.
- A TXT string longer than `Limits::max_record_len` is refused unread, and a name with more than
  `Limits::max_records` strings is read as having no record.

Licensed under MIT or Apache-2.0, at your option.

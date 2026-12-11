//! Brand Indicators for Message Identification (BIMI): the record a domain publishes, and the
//! rule that says whether the DMARC policy behind a message is strict enough to show its
//! sender's logo.
//!
//! You look up two TXT names yourself, `default._bimi.<domain>` and `_dmarc.<domain>`, and give
//! the strings to this crate. It returns the logo and evidence URLs ([`BimiRecord`]), the
//! DMARC policy the logo rests on ([`DmarcRecord`]), and a yes or no for whether that policy
//! allows a logo at all ([`enforced`]).
//!
//! # Design
//!
//! - **No I/O.** The DNS lookups, the fetch of the logo and of the evidence document, and the
//!   check of the certificate are the caller's. This crate reads TXT strings and nothing else.
//! - **No unsafe code, and no panic on any input.** Every byte reaching this crate came out of
//!   DNS. The crate denies `unwrap`, `expect`, `panic!` and slice indexing outside tests.
//! - **Bounded work.** [`Limits`] bounds the length of a record, the number of records and the
//!   length of a URL.
//! - **Refuses rather than guesses.** A BIMI record whose `l` or `a` is not exactly one `https:`
//!   URL (with a host and no credentials) is an error, not a best effort; a comma-separated
//!   list, which an older draft allowed, is refused. Several records at one name are read as
//!   none.
//!
//! The BIMI record grammar is that of the BIMI specification
//! (draft-brand-indicators-for-message-identification, "BIMI Assertion Record Definition"). The
//! code does not say which revision of the draft it follows; the rules it applies are the
//! assertion record's `v`, `l` and `a` tags.
//!
//! # Getting started
//!
//! ```
//! use bimi::{AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, Limits, enforced};
//!
//! let limits = Limits::default();
//!
//! // The TXT strings at `default._bimi.<domain>` and `_dmarc.<domain>`, one string per record
//! // (a record DNS split into 255-byte character-strings is concatenated first).
//! let bimi_txts = ["v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem"];
//! let record = BimiRecord::select(bimi_txts, &limits)
//!     .expect("one BIMI record")
//!     .expect("a usable one");
//! assert_eq!(record.location.unwrap().to_string(), "https://brand.example/logo.svg");
//!
//! let dmarc_txts = ["v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@brand.example"];
//! let dmarc = DmarcRecord::select(dmarc_txts, &limits)
//!     .expect("one DMARC record")
//!     .expect("a policy");
//! assert_eq!(dmarc.policy, DmarcPolicy::Reject);
//! assert!(enforced(AuthorDomain::Organizational(Some(&dmarc))));
//! ```
//!
//! When the author domain is below the organizational domain, give both records:
//!
//! ```
//! use bimi::{AuthorDomain, DmarcRecord, enforced};
//!
//! let organizational: DmarcRecord = "v=DMARC1; p=reject; sp=quarantine; pct=100".parse().unwrap();
//! let own: DmarcRecord = "v=DMARC1; p=reject".parse().unwrap();
//! assert!(enforced(AuthorDomain::Subdomain {
//!     own: Some(&own),
//!     organizational: Some(&organizational),
//! }));
//! ```
//!
//! # What a logo needs
//!
//! BIMI shows a logo only for mail that passed DMARC, from a domain whose published policy
//! is at enforcement. This crate decides the second part. That the message itself passed DMARC
//! for its author domain is for the caller to establish from its own authentication results
//! (the `email-headers` crate reads them): call [`enforced`] only for messages that did.
//!
//! Enforcement means `p=reject`, or `p=quarantine` with `pct=100` (a quarantine applied to
//! only a share of mail is not enforcement; a reject is, whatever its `pct`). It is required at
//! both levels: the organizational domain's record must be at enforcement for the domain
//! itself (`p`) and for its subdomains (`sp`, which follows `p` when absent), and the author
//! domain's own record, when it publishes one, must be at enforcement too. No record, or one at
//! `p=none`, anywhere in that chain means no logo.
//!
//! The marks themselves are checked elsewhere. Checking a Verified Mark Certificate (the
//! document at the `a=` URL) is in the `vmc` feature of the
//! [`email-crypto`](https://docs.rs/email-crypto) crate, which reads a certificate and so
//! needs its S/MIME support. This crate only says where the evidence is.
//!
//! # Standards
//!
//! | Specification | What this crate does with it | Status |
//! | --- | --- | --- |
//! | BIMI specification (draft-brand-indicators-for-message-identification), assertion record | The record at `default._bimi.<domain>`: `v=BIMI1` first and exact, `l` (logo) and `a` (evidence) at most once each, empty or one `https:` URL. | implemented for those tags |
//! | [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489#section-6.3) §6.3 | The DMARC record's `v`, `p`, `sp` and `pct`; a malformed `sp` or `pct` (`pct` is one to three digits, 0 to 100) is ignored and takes its default; a `p`, `sp` or `pct` given twice is [`ErrorKind::Repeated`]. | partial: other tags (`rua`, `ruf`, `adkim`, `aspf`, `fo`, `rf`, `ri`) are read past and dropped |
//! | [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3) §6.6.3 | Record selection: every string starting `v=DMARC1` is a candidate; none or several means no policy. Which record governs an author domain below the organizational domain ([`AuthorDomain`]). | partial: the caller finds the organizational domain and does the lookups |
//!
//! ## Not supported, and why
//!
//! - **DNS lookups.** The caller's: this crate has no resolver, and a transient DNS failure is
//!   not something it can tell apart from no record.
//! - **Finding the organizational domain.** It needs the Public Suffix List, which changes; the
//!   caller says which case it is by choosing an [`AuthorDomain`] variant.
//! - **Whether the message passed DMARC.** That comes from the receiving server's
//!   authentication results, not from a DNS record.
//! - **Fetching the logo or the evidence document**, and checking an SVG: the caller's, and
//!   [`BimiRecord::location`] and [`BimiRecord::evidence`] are URLs only.
//! - **Verifying the Verified Mark Certificate.** In the `vmc` feature of `email-crypto`.
//! - **A comma-separated list in `l=`.** An older draft allowed two URLs; the record is refused
//!   rather than guessed at.
//! - **Tags other than `v`, `l` and `a`.** Read past and ignored, so a newer draft's tags do not
//!   spoil a record.
//! - **DMARC's `pct` as a sample.** The percentage is not rolled against a random draw: it only
//!   decides whether a quarantine counts as enforcement.
//!
//! # Untrusted input
//!
//! | Limit | Default | Bounds | When hit |
//! | --- | --- | --- | --- |
//! | [`max_record_len`](Limits::max_record_len) | 4096 bytes | one TXT string | a candidate over it is [`ErrorKind::TooLong`], before its tags are looked at; a string that is not a candidate is skipped whatever its length. |
//! | [`max_records`](Limits::max_records) | 64 | the TXT strings looked at in one `select` | a name with more is read as having no record: `select` returns `None`. |
//! | [`max_url_len`](Limits::max_url_len) | 2048 bytes | one `l=` or `a=` URL | [`ErrorKind::TooLong`]. |
//!
//! `select` takes the strings from any iterator and stops after [`Limits::max_records`] plus one
//! of them. To see whether a string is a candidate, it reads only up to the first `;`. Time is
//! linear in the bytes of the strings read, at most `max_records` of them. A record that is
//! parsed is copied once, at most `max_record_len` bytes.
//!
//! No function here panics on any input.
//!
//! # Defaults and why
//!
//! - **A malformed `sp` or `pct` does not void a DMARC record.** RFC 7489 §6.3 says to ignore
//!   such a tag; `sp` then follows `p` and `pct` is 100. Only a missing or unknown `p` is an
//!   error ([`ErrorKind::NoPolicy`]), which for a logo is the same answer as no enforcement. A `p`,
//!   `sp` or `pct` given twice is not malformed but ambiguous, and voids the record
//!   ([`ErrorKind::Repeated`]) rather than letting the first one win.
//! - **Several candidates are no record, and are counted before any is parsed.** A record that
//!   does not parse cannot make another look like the only one.
//! - **A candidate is any string that opens with the version tag**, whatever follows and
//!   however long it is. Other TXT strings at the same name (an SPF record, a site
//!   verification token) are skipped without being read.
//! - **A BIMI record that is not usable is an error, not `None`.** `select` returns
//!   `Some(Err(_))` so a caller can tell a broken record from no record.
//! - **The record's URLs are [`http::Uri`] values**, the type an HTTP client takes. http 1.x is a
//!   public dependency.
//! - **The limits are generous for real records.** A BIMI or DMARC record is a short tag list.
//!
//! # Crate features
//!
//! None. The crate has no cargo features.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

mod error;
mod limits;
mod record;

pub use error::{Error, ErrorKind, Result};
/// The URL type of [`BimiRecord`]'s `location` and `evidence`.
pub use http;
pub use limits::Limits;
pub use record::{AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, enforced};

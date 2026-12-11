//! The two DNS records a brand logo rests on: the BIMI assertion record and the DMARC policy
//! record, read from their TXT strings, and whether a message may show a logo at all.
//!
//! BIMI's assertion record (draft-brand-indicators-for-message-identification, "BIMI Assertion
//! Record Definition") is a tag list like DKIM's: `v=BIMI1; l=<https URL of an SVG>; a=<https
//! URL of the evidence document>`. `v` must come first and be exactly `BIMI1`; tags this reader
//! does not know are ignored. DMARC's (RFC 7489 §6.3) is the same shape, `v=DMARC1; p=reject;
//! sp=…; pct=…`.

use crate::{Error, ErrorKind, Limits, Result};
use http::Uri;
use http::uri::Scheme;
use std::fmt;
use std::str::FromStr;

// The record grammar's wire text, in one place: the version each record opens with and the tags
// this reader keeps. Tag names compare without regard to case; versions are exact.

/// The `v` tag, which opens every record (the BIMI draft's "BIMI Assertion Record Definition";
/// RFC 7489 §6.3 for DMARC).
const VERSION_TAG: &str = "v";
/// The version of a BIMI assertion record.
const BIMI_VERSION: &str = "BIMI1";
/// The version of a DMARC record (RFC 7489 §6.3).
const DMARC_VERSION: &str = "DMARC1";
/// BIMI's `l` tag: where the logo is.
const LOCATION_TAG: &str = "l";
/// BIMI's `a` tag: where the evidence document is.
const EVIDENCE_TAG: &str = "a";
/// DMARC's `p` tag: the domain's policy (RFC 7489 §6.3).
const POLICY_TAG: &str = "p";
/// DMARC's `sp` tag: its subdomains' policy (RFC 7489 §6.3).
const SUBDOMAIN_POLICY_TAG: &str = "sp";
/// DMARC's `pct` tag: the share of failing mail the policy applies to (RFC 7489 §6.3).
const PERCENT_TAG: &str = "pct";
/// What `pct` is when it is absent or unusable, and the most it can be (RFC 7489 §6.3).
const FULL_PERCENT: u8 = 100;

/// A domain's BIMI assertion record (the BIMI draft's "BIMI Assertion Record Definition").
///
/// The URLs are [`http::Uri`]s (http 1.x is a public dependency of this crate), each checked to
/// be `https:`, to have a host, to carry no credentials and to be at most
/// [`Limits::max_url_len`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BimiRecord {
    /// Where the logo is: an `https:` URL. `None` when `l=` is empty or absent.
    pub location: Option<Uri>,
    /// Where the evidence document (a Verified Mark Certificate) is: an `https:` URL. `None`
    /// when `a=` is empty or absent, which is a self-asserted logo that nobody vouched for.
    pub evidence: Option<Uri>,
}

impl FromStr for BimiRecord {
    type Err = Error;

    /// [`BimiRecord::parse`] with [`Limits::default`].
    ///
    /// # Errors
    ///
    /// As [`BimiRecord::parse`].
    fn from_str(txt: &str) -> Result<BimiRecord> {
        BimiRecord::parse(txt, &Limits::default())
    }
}

impl BimiRecord {
    /// One TXT string, as a BIMI record: the draft's grammar, with `v=BIMI1` first, tag names in
    /// any case, unknown tags ignored, and `l` and `a` each at most once and each empty or one
    /// `https:` URL without credentials.
    ///
    /// A TXT record that DNS split into 255-byte character-strings must be concatenated first.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotBimi`] when it does not open with `v=BIMI1`; then
    /// [`ErrorKind::TooLong`] past [`Limits::max_record_len`], [`ErrorKind::Malformed`] for a
    /// part that is not `name=value`, [`ErrorKind::Repeated`] for a tag given twice and
    /// [`ErrorKind::NotHttps`] for a URL that is not acceptable, and [`ErrorKind::TooLong`] for
    /// one longer than [`Limits::max_url_len`].
    ///
    /// # Examples
    ///
    /// ```
    /// use bimi::{BimiRecord, ErrorKind, Limits};
    ///
    /// let record = BimiRecord::parse("v=BIMI1; l=https://brand.example/logo.svg; a=", &Limits::default()).unwrap();
    /// assert!(record.location.is_some() && record.evidence.is_none());
    ///
    /// let err = BimiRecord::parse("v=BIMI1; l=http://brand.example/logo.svg", &Limits::default()).unwrap_err();
    /// assert!(matches!(err.kind(), ErrorKind::NotHttps(_)));
    /// ```
    pub fn parse(txt: &str, limits: &Limits) -> Result<BimiRecord> {
        if !opens_with(txt, BIMI_VERSION) {
            return Err(Error::new(ErrorKind::NotBimi));
        }
        let (location, evidence) = tag_list(txt, limits)?.into_iter().skip(1).try_fold(
            (None, None),
            |(location, evidence): (Option<Option<Uri>>, Option<Option<Uri>>), (name, value)| {
                match name.as_str() {
                    LOCATION_TAG if location.is_none() => {
                        Ok((Some(https_or_empty(&value, limits)?), evidence))
                    }
                    EVIDENCE_TAG if evidence.is_none() => {
                        Ok((location, Some(https_or_empty(&value, limits)?)))
                    }
                    LOCATION_TAG | EVIDENCE_TAG | VERSION_TAG => {
                        Err(Error::new(ErrorKind::Repeated(name)))
                    }
                    _ => Ok((location, evidence)),
                }
            },
        )?;
        Ok(BimiRecord {
            location: location.flatten(),
            evidence: evidence.flatten(),
        })
    }

    /// The one BIMI record among the TXT strings found at a name, read.
    ///
    /// A string is a candidate when it opens with the `v=BIMI1` tag, whatever else it holds or
    /// how long it is; the rest are not BIMI and are skipped. `None` when there is no candidate,
    /// and when there is more than one (or the name has more than [`Limits::max_records`] strings): the
    /// draft has a receiver treat several records as none, since which one the domain meant
    /// cannot be known. `Some(Err(_))` when the one candidate is not a usable record.
    ///
    /// A TXT record that DNS split into 255-byte character-strings must be concatenated into one
    /// string by the caller before it is given here.
    ///
    /// # Examples
    ///
    /// ```
    /// use bimi::{BimiRecord, Limits};
    ///
    /// let txts = ["v=spf1 -all", "v=BIMI1; l=https://brand.example/logo.svg"];
    /// let record = BimiRecord::select(txts, &Limits::default())
    ///     .expect("one BIMI record")
    ///     .expect("a usable one");
    /// assert_eq!(record.location.unwrap().host(), Some("brand.example"));
    /// ```
    #[must_use]
    pub fn select<S: AsRef<str>>(
        txts: impl IntoIterator<Item = S>,
        limits: &Limits,
    ) -> Option<Result<BimiRecord>> {
        sole_candidate(txts, BIMI_VERSION, limits)
            .map(|txt| BimiRecord::parse(txt.as_ref(), limits))
    }
}

/// Whether the first tag of `txt` is `v=<version>`: the test of what a TXT string is, before
/// anything else (length, the rest of the tags) is looked at.
fn opens_with(txt: &str, version: &str) -> bool {
    let first = txt.split(';').next().unwrap_or_default();
    first.split_once('=').is_some_and(|(name, value)| {
        name.trim().eq_ignore_ascii_case(VERSION_TAG) && value.trim() == version
    })
}

/// The one string that opens with `v=<version>`, or `None` when there is none, several, or more
/// than [`Limits::max_records`] strings.
fn sole_candidate<S: AsRef<str>>(
    txts: impl IntoIterator<Item = S>,
    version: &str,
    limits: &Limits,
) -> Option<S> {
    txts.into_iter()
        .enumerate()
        .try_fold(None, |found, (index, txt)| {
            if index >= limits.max_records() {
                Err(())
            } else if !opens_with(txt.as_ref(), version) {
                Ok(found)
            } else if found.is_some() {
                Err(())
            } else {
                Ok(Some(txt))
            }
        })
        .ok()
        .flatten()
}

/// `value` as `Some(url)`, `None` when empty, or an error when it is anything but one `https:`
/// URL with a host and no credentials. A comma-separated list (an older draft allowed two) is
/// refused rather than guessed at.
fn https_or_empty(value: &str, limits: &Limits) -> Result<Option<Uri>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > limits.max_url_len() {
        return Err(Error::new(ErrorKind::TooLong));
    }
    let bad = || Error::new(ErrorKind::NotHttps(value.to_owned()));
    if value.contains(',') || value.chars().any(char::is_whitespace) {
        return Err(bad());
    }
    let uri = value.parse::<Uri>().map_err(|_| bad())?;
    let https = uri.scheme() == Some(&Scheme::HTTPS);
    let has_host = uri.host().is_some_and(|host| !host.is_empty());
    let credentials = uri
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'));
    if https && has_host && !credentials {
        Ok(Some(uri))
    } else {
        Err(bad())
    }
}

/// `pct`'s ABNF, `1*3DIGIT` (RFC 7489 §6.3): one to three ASCII digits, no sign.
fn is_percent_digits(text: &str) -> bool {
    (1..=3).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// `name=value; name=value`, names lower case and values trimmed. An error when the text is past
/// [`Limits::max_record_len`] or a part has no `=` or an empty name.
fn tag_list(txt: &str, limits: &Limits) -> Result<Vec<(String, String)>> {
    if txt.len() > limits.max_record_len() {
        return Err(Error::new(ErrorKind::TooLong));
    }
    txt.split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part
                .split_once('=')
                .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() {
                return Err(Error::new(ErrorKind::Malformed));
            }
            Ok((name, value.trim().to_owned()))
        })
        .collect()
}

/// What a DMARC record asks receivers to do with mail that fails (RFC 7489 §6.3 `p` and `sp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DmarcPolicy {
    /// `none`: no action.
    None,
    /// `quarantine`: treat with suspicion.
    Quarantine,
    /// `reject`: refuse.
    Reject,
}

impl DmarcPolicy {
    /// Every policy, for reading the word one is written as.
    const ALL: [DmarcPolicy; 3] = [
        DmarcPolicy::None,
        DmarcPolicy::Quarantine,
        DmarcPolicy::Reject,
    ];

    /// The word DMARC writes it as (RFC 7489 §6.3): `none`, `quarantine` or `reject`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DmarcPolicy::None => "none",
            DmarcPolicy::Quarantine => "quarantine",
            DmarcPolicy::Reject => "reject",
        }
    }
}

impl FromStr for DmarcPolicy {
    type Err = Error;

    /// A policy word (RFC 7489 §6.3): `none`, `quarantine` or `reject`, without regard to case.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NoPolicy`] for any other word.
    fn from_str(word: &str) -> Result<DmarcPolicy> {
        DmarcPolicy::ALL
            .into_iter()
            .find(|policy| policy.as_str().eq_ignore_ascii_case(word))
            .ok_or(Error::new(ErrorKind::NoPolicy))
    }
}

impl fmt::Display for DmarcPolicy {
    /// The word DMARC writes it as: see [`DmarcPolicy::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A domain's DMARC policy record ([RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.3)):
/// the parts BIMI reads (`p`, `sp`, `pct`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DmarcRecord {
    /// `p`: the domain's own policy.
    pub policy: DmarcPolicy,
    /// `sp`: its subdomains', when it states one; `None` means they follow `policy` (RFC 7489
    /// §6.3), as it does for an `sp` that is not a policy word.
    pub subdomain_policy: Option<DmarcPolicy>,
    /// `pct`: the share of failing mail the policy applies to, 0 to 100; 100 when absent or not
    /// one to three digits with a value in that range (RFC 7489 §6.3 ignores such a tag).
    pub percent: u8,
}

impl FromStr for DmarcRecord {
    type Err = Error;

    /// [`DmarcRecord::parse`] with [`Limits::default`].
    ///
    /// # Errors
    ///
    /// As [`DmarcRecord::parse`].
    fn from_str(txt: &str) -> Result<DmarcRecord> {
        DmarcRecord::parse(txt, &Limits::default())
    }
}

impl DmarcRecord {
    /// One TXT string, as a DMARC record. Tags other than `v` and `p` are optional: a malformed
    /// `sp` or `pct` is ignored and takes its default, as RFC 7489 §6.3 has it, rather than
    /// voiding the record.
    ///
    /// A TXT record that DNS split into 255-byte character-strings must be concatenated first.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotDmarc`] when it does not open with `v=DMARC1`; then
    /// [`ErrorKind::TooLong`] past [`Limits::max_record_len`], [`ErrorKind::Malformed`] for a part
    /// that is not `name=value`, [`ErrorKind::Repeated`] for a `p`, `sp` or `pct` given twice
    /// (RFC 7489 §6.3), and [`ErrorKind::NoPolicy`] when `p` is missing or not a policy
    /// word (§6.6.3 would read a missing `p` as `none` in some cases; as far as a logo is
    /// concerned that is the same answer).
    ///
    /// # Examples
    ///
    /// ```
    /// use bimi::{DmarcPolicy, DmarcRecord, Limits};
    ///
    /// let record = DmarcRecord::parse("v=DMARC1; p=quarantine; sp=reject; pct=50", &Limits::default()).unwrap();
    /// assert_eq!(record.policy, DmarcPolicy::Quarantine);
    /// assert_eq!(record.subdomain_policy, Some(DmarcPolicy::Reject));
    /// assert_eq!(record.percent, 50);
    /// ```
    pub fn parse(txt: &str, limits: &Limits) -> Result<DmarcRecord> {
        if !opens_with(txt, DMARC_VERSION) {
            return Err(Error::new(ErrorKind::NotDmarc));
        }
        let tags = tag_list(txt, limits)?;
        // RFC 7489 §6.3: a tag given twice makes the record invalid, not its first value the answer.
        if let Some(tag) = [POLICY_TAG, SUBDOMAIN_POLICY_TAG, PERCENT_TAG]
            .into_iter()
            .find(|tag| tags.iter().skip(1).filter(|(name, _)| name == tag).count() > 1)
        {
            return Err(Error::new(ErrorKind::Repeated(tag.to_owned())));
        }
        let find = |tag: &str| {
            tags.iter()
                .skip(1)
                .find(|(name, _)| name == tag)
                .map(|(_, value)| value.as_str())
        };
        let policy = find(POLICY_TAG)
            .and_then(|word| word.parse::<DmarcPolicy>().ok())
            .ok_or_else(|| Error::new(ErrorKind::NoPolicy))?;
        let subdomain_policy =
            find(SUBDOMAIN_POLICY_TAG).and_then(|word| word.parse::<DmarcPolicy>().ok());
        let percent = find(PERCENT_TAG)
            .filter(|n| is_percent_digits(n))
            .and_then(|n| n.parse::<u8>().ok())
            .filter(|n| *n <= FULL_PERCENT)
            .unwrap_or(FULL_PERCENT);
        Ok(DmarcRecord {
            policy,
            subdomain_policy,
            percent,
        })
    }

    /// The DMARC record among the TXT strings at `_dmarc.<domain>`, read: [RFC 7489 §6.6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3) takes
    /// every string that begins with `v=DMARC1` as a candidate, and a receiver uses no policy
    /// unless there is exactly one. The candidates are counted before any is parsed, so a record
    /// that does not parse cannot make another look like the only one.
    ///
    /// `None` when there is no candidate, more than one, or more than [`Limits::max_records`] strings;
    /// `Some(Err(_))` when the one candidate has no usable policy.
    ///
    /// A TXT record that DNS split into 255-byte character-strings must be concatenated into one
    /// string by the caller before it is given here.
    ///
    /// # Examples
    ///
    /// ```
    /// use bimi::{DmarcPolicy, DmarcRecord, Limits};
    ///
    /// let txts = ["v=DMARC1; p=reject; rua=mailto:d@brand.example"];
    /// let record = DmarcRecord::select(txts, &Limits::default())
    ///     .expect("one DMARC record")
    ///     .expect("with a policy");
    /// assert_eq!(record.policy, DmarcPolicy::Reject);
    /// ```
    #[must_use]
    pub fn select<S: AsRef<str>>(
        txts: impl IntoIterator<Item = S>,
        limits: &Limits,
    ) -> Option<Result<DmarcRecord>> {
        sole_candidate(txts, DMARC_VERSION, limits)
            .map(|txt| DmarcRecord::parse(txt.as_ref(), limits))
    }
}

/// The DMARC records that govern a message's author domain, for [`enforced`]
/// ([RFC 7489 §6.6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorDomain<'a> {
    /// The author domain is itself the organizational domain; its record is the only one.
    Organizational(Option<&'a DmarcRecord>),
    /// The author domain is below the organizational domain.
    Subdomain {
        /// The record at `_dmarc.<author domain>`, `None` when it publishes none.
        own: Option<&'a DmarcRecord>,
        /// The record at the organizational domain's `_dmarc`, `None` when it publishes none.
        organizational: Option<&'a DmarcRecord>,
    },
}

/// Whether the DMARC policy that governs the author domain is at enforcement, as BIMI requires
/// before any logo is shown: `reject`, or `quarantine` applied to all mail (`pct=100`).
///
/// For an organizational domain its record is the policy. For a subdomain, its own record
/// governs when it has one; otherwise the organizational domain's `sp`, else its `p` (RFC 7489
/// §6.6.3). In both cases the organizational domain's record must itself be at enforcement,
/// for the domain (`p`) and for its subdomains (`sp`, which follows `p` when absent), so no
/// record, or one at `none`, anywhere in the chain means no logo. The `pct` of a record applies
/// to each policy it states.
///
/// Whether the message passed DMARC for the author domain is the caller's to establish from the
/// receiver's authentication results; this decides only whether the published policy is strict
/// enough to show a logo at all.
///
/// # Examples
///
/// ```
/// use bimi::{AuthorDomain, DmarcRecord, enforced};
///
/// let reject: DmarcRecord = "v=DMARC1; p=reject".parse().unwrap();
/// let none: DmarcRecord = "v=DMARC1; p=none".parse().unwrap();
/// assert!(enforced(AuthorDomain::Organizational(Some(&reject))));
/// assert!(!enforced(AuthorDomain::Organizational(Some(&none))));
/// assert!(!enforced(AuthorDomain::Organizational(None)));
/// assert!(enforced(AuthorDomain::Subdomain { own: None, organizational: Some(&reject) }));
/// ```
#[must_use]
pub fn enforced(author: AuthorDomain<'_>) -> bool {
    let strict = |policy: DmarcPolicy, percent: u8| match policy {
        DmarcPolicy::Reject => true,
        DmarcPolicy::Quarantine => percent == FULL_PERCENT,
        DmarcPolicy::None => false,
    };
    let record_strict = |record: &DmarcRecord, subdomains: bool| {
        let policy = if subdomains {
            record.subdomain_policy.unwrap_or(record.policy)
        } else {
            record.policy
        };
        strict(policy, record.percent)
    };
    match author {
        AuthorDomain::Organizational(record) => record.is_some_and(|r| record_strict(r, false)),
        AuthorDomain::Subdomain {
            own,
            organizational,
        } => {
            let Some(org) = organizational else {
                return false;
            };
            let org_ok = record_strict(org, false) && record_strict(org, true);
            let governing = own.is_none_or(|own| record_strict(own, false));
            org_ok && governing
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Uri {
        text.parse().unwrap()
    }

    fn record(l: Option<&str>, a: Option<&str>) -> Result<BimiRecord> {
        Ok(BimiRecord {
            location: l.map(url),
            evidence: a.map(url),
        })
    }

    fn err(kind: ErrorKind) -> Result<BimiRecord> {
        Err(Error::from(kind))
    }

    #[test]
    fn a_bimi_record_is_read_by_the_drafts_grammar() {
        let svg = "https://brand.example/logo.svg";
        let pem = "https://brand.example/vmc.pem";
        let cases: &[(&str, &str, Result<BimiRecord>)] = &[
            (
                "both",
                "v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem",
                record(Some(svg), Some(pem)),
            ),
            (
                "no evidence",
                "v=BIMI1; l=https://brand.example/logo.svg",
                record(Some(svg), None),
            ),
            (
                "empty evidence",
                "v=BIMI1; l=https://brand.example/logo.svg; a=;",
                record(Some(svg), None),
            ),
            ("declined", "v=BIMI1; l=; a=;", record(None, None)),
            (
                "spaces and an unknown tag",
                "  v = BIMI1 ;  x=whatever;l = https://brand.example/logo.svg ; ",
                record(Some(svg), None),
            ),
            (
                "tag names are any case",
                "v=BIMI1; L=https://brand.example/logo.svg; A=https://brand.example/vmc.pem",
                record(Some(svg), Some(pem)),
            ),
            (
                "not first",
                "l=https://brand.example/logo.svg; v=BIMI1",
                err(ErrorKind::NotBimi),
            ),
            (
                "another version",
                "v=BIMI2; l=https://brand.example/logo.svg",
                err(ErrorKind::NotBimi),
            ),
            (
                "lower-case version",
                "v=bimi1; l=https://brand.example/logo.svg",
                err(ErrorKind::NotBimi),
            ),
            (
                "spf",
                "v=spf1 include:_spf.example -all",
                err(ErrorKind::NotBimi),
            ),
            (
                "plain http",
                "v=BIMI1; l=http://brand.example/logo.svg",
                err(ErrorKind::NotHttps(
                    "http://brand.example/logo.svg".to_owned(),
                )),
            ),
            (
                "two locations",
                "v=BIMI1; l=https://a.example/1.svg,https://b.example/2.svg",
                err(ErrorKind::NotHttps(
                    "https://a.example/1.svg,https://b.example/2.svg".to_owned(),
                )),
            ),
            (
                "a data url",
                "v=BIMI1; l=data:image/svg+xml,<svg/>",
                err(ErrorKind::NotHttps("data:image/svg+xml,<svg/>".to_owned())),
            ),
            (
                "no host",
                "v=BIMI1; l=https:///logo.svg",
                err(ErrorKind::NotHttps("https:///logo.svg".to_owned())),
            ),
            (
                "a relative reference",
                "v=BIMI1; l=/logo.svg",
                err(ErrorKind::NotHttps("/logo.svg".to_owned())),
            ),
            (
                "repeated",
                "v=BIMI1; l=https://brand.example/logo.svg; l=https://brand.example/logo.svg",
                err(ErrorKind::Repeated("l".to_owned())),
            ),
            ("no equals", "v=BIMI1; garbage", err(ErrorKind::Malformed)),
            ("empty name", "v=BIMI1; =x", err(ErrorKind::Malformed)),
        ];
        for (name, txt, want) in cases {
            assert_eq!(&txt.parse::<BimiRecord>(), want, "case: {name}");
        }
    }

    #[test]
    fn a_url_past_the_limit_is_too_long_not_not_https() {
        let txt = format!(
            "v=BIMI1; l=https://brand.example/{}",
            "a".repeat(Limits::default().max_url_len())
        );
        assert_eq!(
            txt.parse::<BimiRecord>().unwrap_err().kind(),
            &ErrorKind::TooLong
        );
        let evidence = txt.replace("l=", "a=");
        assert_eq!(
            evidence.parse::<BimiRecord>().unwrap_err().kind(),
            &ErrorKind::TooLong
        );
    }

    #[test]
    fn several_records_are_none() {
        let one = "v=BIMI1; l=https://brand.example/logo.svg".to_owned();
        let spf = "v=spf1 -all".to_owned();
        assert_eq!(
            BimiRecord::select(&[spf.clone(), one.clone()], &Limits::default()),
            Some(record(Some("https://brand.example/logo.svg"), None))
        );
        assert_eq!(
            BimiRecord::select(&[one.clone(), one], &Limits::default()),
            None
        );
        assert_eq!(BimiRecord::select(&[spf], &Limits::default()), None);
        assert_eq!(BimiRecord::select(&[] as &[&str], &Limits::default()), None);
    }

    #[test]
    fn an_unrelated_string_is_not_a_candidate_whatever_its_length() {
        let one = "v=BIMI1; l=https://brand.example/logo.svg";
        let huge = format!(
            "v=spf1 {}",
            "a".repeat(Limits::default().max_record_len() * 2)
        );
        assert_eq!(
            BimiRecord::select([huge.as_str(), one], &Limits::default()),
            Some(record(Some("https://brand.example/logo.svg"), None))
        );
    }

    #[test]
    fn a_malformed_candidate_is_reported_not_dropped() {
        assert_eq!(
            BimiRecord::select(["v=spf1 -all", "v=BIMI1; garbage"], &Limits::default()),
            Some(err(ErrorKind::Malformed))
        );
        let huge = format!(
            "v=BIMI1; l=https://brand.example/{}",
            "a".repeat(Limits::default().max_record_len())
        );
        assert_eq!(
            BimiRecord::select([huge], &Limits::default()),
            Some(err(ErrorKind::TooLong))
        );
        // a malformed candidate still counts: two candidates are none
        assert_eq!(
            BimiRecord::select(
                ["v=BIMI1; garbage", "v=BIMI1; l=https://brand.example/a.svg"],
                &Limits::default()
            ),
            None
        );
    }

    fn dmarc(p: DmarcPolicy, sp: Option<DmarcPolicy>, pct: u8) -> DmarcRecord {
        DmarcRecord {
            policy: p,
            subdomain_policy: sp,
            percent: pct,
        }
    }

    #[test]
    fn a_dmarc_record_is_read_for_its_policy() {
        use DmarcPolicy as D;
        let cases: &[(&str, Option<DmarcRecord>)] = &[
            ("v=DMARC1; p=reject", Some(dmarc(D::Reject, None, 100))),
            (
                "v=DMARC1; p=quarantine; sp=none; pct=50; rua=mailto:d@example.com",
                Some(dmarc(D::Quarantine, Some(D::None), 50)),
            ),
            ("v=DMARC1;p=NONE", Some(dmarc(D::None, None, 100))),
            ("v=DMARC1; rua=mailto:d@example.com", None),
            ("v=DMARC1; p=bounce", None),
            ("p=reject; v=DMARC1", None),
            ("v=spf1 -all", None),
        ];
        for (txt, want) in cases {
            assert_eq!(&txt.parse::<DmarcRecord>().ok(), want, "{txt}");
        }
    }

    #[test]
    fn a_malformed_sp_or_pct_takes_its_default_and_keeps_the_record() {
        use DmarcPolicy as D;
        let cases: &[(&str, DmarcRecord)] = &[
            ("v=DMARC1; p=reject; pct=101", dmarc(D::Reject, None, 100)),
            ("v=DMARC1; p=reject; pct=abc", dmarc(D::Reject, None, 100)),
            ("v=DMARC1; p=reject; pct=-1", dmarc(D::Reject, None, 100)),
            ("v=DMARC1; p=reject; pct=", dmarc(D::Reject, None, 100)),
            ("v=DMARC1; p=reject; pct=+50", dmarc(D::Reject, None, 100)),
            ("v=DMARC1; p=reject; pct=0050", dmarc(D::Reject, None, 100)),
            ("v=DMARC1; p=reject; pct=050", dmarc(D::Reject, None, 50)),
            ("v=DMARC1; p=reject; sp=maybe", dmarc(D::Reject, None, 100)),
            (
                "v=DMARC1; p=quarantine; sp=; pct=x",
                dmarc(D::Quarantine, None, 100),
            ),
            (
                "v=DMARC1; p=reject; sp=quarantine; pct=7",
                dmarc(D::Reject, Some(D::Quarantine), 7),
            ),
        ];
        for (txt, want) in cases {
            assert_eq!(&txt.parse::<DmarcRecord>().unwrap(), want, "{txt}");
        }
    }

    #[test]
    fn a_repeated_p_sp_or_pct_voids_the_record() {
        for (txt, tag) in [
            ("v=DMARC1; p=reject; p=none", "p"),
            ("v=DMARC1; p=reject; sp=none; sp=reject", "sp"),
            ("v=DMARC1; p=reject; pct=10; pct=100", "pct"),
        ] {
            assert_eq!(
                txt.parse::<DmarcRecord>().unwrap_err().kind(),
                &ErrorKind::Repeated(tag.to_owned()),
                "{txt}"
            );
        }
        // A tag the reader does not use may repeat.
        assert!(
            "v=DMARC1; p=reject; rua=a; rua=b"
                .parse::<DmarcRecord>()
                .is_ok()
        );
        // `select` treats it as a record with no policy.
        let txts = ["v=DMARC1; p=reject; p=none"];
        assert!(matches!(
            DmarcRecord::select(txts, &Limits::default()),
            Some(Err(_))
        ));
    }

    #[test]
    fn a_dmarc_record_without_a_policy_is_an_error_of_that_kind() {
        assert_eq!(
            "v=DMARC1; rua=mailto:d@example.com"
                .parse::<DmarcRecord>()
                .unwrap_err()
                .kind(),
            &ErrorKind::NoPolicy
        );
        assert_eq!(
            "v=DMARC1; p=reject; garbage"
                .parse::<DmarcRecord>()
                .unwrap_err()
                .kind(),
            &ErrorKind::Malformed
        );
        assert_eq!(
            "v=spf1 -all".parse::<DmarcRecord>().unwrap_err().kind(),
            &ErrorKind::NotDmarc
        );
    }

    #[test]
    fn two_dmarc_candidates_are_none_even_when_one_does_not_parse() {
        // RFC 7489 §6.6.3: count the strings that begin with v=DMARC1, then parse the one.
        assert_eq!(
            DmarcRecord::select(
                ["v=DMARC1; rua=x", "v=DMARC1; p=reject"],
                &Limits::default()
            ),
            None
        );
        let two = ["v=DMARC1; p=reject", "v=DMARC1; p=none"];
        assert_eq!(
            DmarcRecord::select(two, &Limits::default()),
            None,
            "two records are none"
        );
        assert_eq!(
            DmarcRecord::select(["v=spf1 -all", "v=DMARC1; p=reject"], &Limits::default()),
            Some(Ok(dmarc(DmarcPolicy::Reject, None, 100)))
        );
        assert_eq!(
            DmarcRecord::select(["v=DMARC1; rua=x"], &Limits::default())
                .map(|r| r.unwrap_err().kind().clone()),
            Some(ErrorKind::NoPolicy)
        );
        assert_eq!(
            DmarcRecord::select(&[] as &[&str], &Limits::default()),
            None
        );
    }

    #[test]
    fn a_policy_is_written_as_dmarc_writes_it() {
        assert_eq!(DmarcPolicy::None.to_string(), "none");
        assert_eq!(DmarcPolicy::Quarantine.to_string(), "quarantine");
        assert_eq!(DmarcPolicy::Reject.to_string(), "reject");
    }

    #[test]
    fn only_a_policy_at_enforcement_allows_a_logo() {
        use AuthorDomain::{Organizational as Org, Subdomain as Sub};
        use DmarcPolicy as D;
        let reject = dmarc(D::Reject, None, 100);
        let quarantine = dmarc(D::Quarantine, None, 100);
        let partial = dmarc(D::Quarantine, None, 50);
        let none = dmarc(D::None, None, 100);
        let loose_subs = dmarc(D::Reject, Some(D::None), 100);
        let strict_subs = dmarc(D::None, Some(D::Reject), 100);
        let partial_subs = dmarc(D::Reject, Some(D::Quarantine), 50);
        let cases: &[(&str, AuthorDomain, bool)] = &[
            ("org reject", Org(Some(&reject)), true),
            ("org quarantine", Org(Some(&quarantine)), true),
            ("org quarantine at half", Org(Some(&partial)), false),
            ("org none", Org(Some(&none)), false),
            ("no record", Org(None), false),
            (
                "sub under org reject",
                Sub {
                    own: None,
                    organizational: Some(&reject),
                },
                true,
            ),
            (
                "sub under org sp=none",
                Sub {
                    own: None,
                    organizational: Some(&loose_subs),
                },
                false,
            ),
            (
                "sub under org p=none sp=reject",
                Sub {
                    own: None,
                    organizational: Some(&strict_subs),
                },
                false,
            ),
            (
                "sub under org quarantine at half",
                Sub {
                    own: None,
                    organizational: Some(&partial),
                },
                false,
            ),
            (
                "sub whose org sp is partial quarantine",
                Sub {
                    own: None,
                    organizational: Some(&partial_subs),
                },
                false,
            ),
            (
                "sub with its own reject",
                Sub {
                    own: Some(&reject),
                    organizational: Some(&reject),
                },
                true,
            ),
            (
                "sub with its own none",
                Sub {
                    own: Some(&none),
                    organizational: Some(&reject),
                },
                false,
            ),
            (
                "sub with its own reject, org at none",
                Sub {
                    own: Some(&reject),
                    organizational: Some(&none),
                },
                false,
            ),
            (
                "sub with no org record",
                Sub {
                    own: Some(&reject),
                    organizational: None,
                },
                false,
            ),
            (
                "nothing published",
                Sub {
                    own: None,
                    organizational: None,
                },
                false,
            ),
        ];
        for (name, author, want) in cases {
            assert_eq!(enforced(*author), *want, "case: {name}");
        }
    }

    #[test]
    fn a_url_with_credentials_is_not_a_logo_location() {
        let txt = "v=BIMI1; l=https://user:pw@brand.example/logo.svg";
        assert!(matches!(
            txt.parse::<BimiRecord>().unwrap_err().kind(),
            ErrorKind::NotHttps(_)
        ));
        let txt = "v=BIMI1; l=https://user@brand.example/logo.svg";
        assert!(matches!(
            txt.parse::<BimiRecord>().unwrap_err().kind(),
            ErrorKind::NotHttps(_)
        ));
    }

    #[test]
    fn a_record_past_the_length_limit_is_refused_unread() {
        let txt = format!(
            "v=BIMI1; l=https://brand.example/{}",
            "a".repeat(Limits::default().max_record_len())
        );
        assert_eq!(
            txt.parse::<BimiRecord>().unwrap_err().kind(),
            &ErrorKind::TooLong
        );
        let dmarc = format!(
            "v=DMARC1; p=reject; rua={}",
            "a".repeat(Limits::default().max_record_len())
        );
        assert_eq!(
            dmarc.parse::<DmarcRecord>().unwrap_err().kind(),
            &ErrorKind::TooLong
        );
    }

    #[test]
    fn a_name_with_too_many_records_has_none() {
        let one = "v=BIMI1; l=https://brand.example/logo.svg".to_owned();
        let spf = "v=spf1 -all".to_owned();
        let mut many = vec![spf; Limits::default().max_records()];
        many.push(one);
        assert_eq!(BimiRecord::select(&many, &Limits::default()), None);
    }
}

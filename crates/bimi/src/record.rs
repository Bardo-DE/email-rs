//! The two DNS records a brand logo rests on: the BIMI assertion record and the DMARC policy
//! record, read from their TXT strings, and whether a message may show a logo at all.
//!
//! BIMI's assertion record (draft-brand-indicators-for-message-identification, "BIMI Assertion
//! Record Definition") is a tag list like DKIM's: `v=BIMI1; l=<https URL of an SVG>; a=<https
//! URL of the evidence document>`. `v` must come first and be exactly `BIMI1`; tags this reader
//! does not know are ignored. DMARC's (RFC 7489 §6.3) is the same shape, `v=DMARC1; p=reject;
//! sp=…; pct=…`.

use crate::wire::{
    BIMI_VERSION, DMARC_VERSION, EVIDENCE_TAG, LOCATION_TAG, PERCENT_TAG, POLICY_TAG,
    SUBDOMAIN_POLICY_TAG, VERSION_TAG,
};
use crate::{BimiUrl, Error, ErrorKind, Limits, Result, Selection, Tag};
use std::fmt;
use std::str::FromStr;

/// What `pct` is when it is absent or unusable, and the most it can be (RFC 7489 §6.3).
const FULL_PERCENT: u8 = 100;

/// A domain's BIMI assertion record (the BIMI draft's "BIMI Assertion Record Definition").
///
/// The URLs are [`BimiUrl`]s, each `https:`, with a host, no credentials and at most
/// [`Limits::max_url_len`] bytes. The domain owner wrote them: see [`BimiUrl`] for what to
/// refuse before fetching one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BimiRecord {
    /// Where the logo is. `None` when `l=` is empty or absent.
    pub location: Option<BimiUrl>,
    /// Where the evidence document (a Verified Mark Certificate) is. `None` when `a=` is empty
    /// or absent, which is a self-asserted logo that nobody vouched for.
    pub evidence: Option<BimiUrl>,
    /// Whether the domain **declines** to have a logo: `l=` is present and empty
    /// (`v=BIMI1; l=;`). A declination is a record, not a missing one: it means this domain
    /// has no logo, and a receiver does not fall back to another domain's record (the
    /// organizational domain's) to find one. A record with no `l` tag at all is not a
    /// declination.
    pub declined: bool,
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
    /// [`BimiUrl`]. An empty `l=` is a declination ([`BimiRecord::declined`]).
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
    /// assert_eq!(err.kind(), ErrorKind::NotHttps);
    /// ```
    pub fn parse(txt: &str, limits: &Limits) -> Result<BimiRecord> {
        if !opens_with(txt, BIMI_VERSION) {
            return Err(Error::new(ErrorKind::NotBimi));
        }
        let (location, evidence) = tag_list(txt, limits)?.into_iter().skip(1).try_fold(
            (None, None),
            |(location, evidence): (Option<Option<BimiUrl>>, Option<Option<BimiUrl>>),
             (name, value)| {
                match name.as_str() {
                    LOCATION_TAG if location.is_none() => {
                        Ok((Some(https_or_empty(&value, limits)?), evidence))
                    }
                    EVIDENCE_TAG if evidence.is_none() => {
                        Ok((location, Some(https_or_empty(&value, limits)?)))
                    }
                    LOCATION_TAG => Err(Error::new(ErrorKind::Repeated(Tag::Location))),
                    EVIDENCE_TAG => Err(Error::new(ErrorKind::Repeated(Tag::Evidence))),
                    VERSION_TAG => Err(Error::new(ErrorKind::Repeated(Tag::Version))),
                    _ => Ok((location, evidence)),
                }
            },
        )?;
        Ok(BimiRecord {
            declined: matches!(location, Some(None)),
            location: location.flatten(),
            evidence: evidence.flatten(),
        })
    }

    /// The one BIMI record among the TXT strings found at a name, read.
    ///
    /// A string is a candidate when it opens with the `v=BIMI1` tag, whatever else it holds or
    /// how long it is; the rest are not BIMI and are skipped. [`Selection::Absent`] when there
    /// is no candidate; [`Selection::Ambiguous`] when there is more than one (or the name has
    /// more than [`Limits::max_records`] strings): the draft has a receiver treat several
    /// records as none, since which one the domain meant cannot be known;
    /// [`Selection::Invalid`] when the one candidate is not a usable record. A declination
    /// (`l=` empty) is a [`Selection::Record`] with [`BimiRecord::declined`] set.
    ///
    /// A TXT record that DNS split into 255-byte character-strings must be concatenated into one
    /// string by the caller before it is given here.
    ///
    /// # Examples
    ///
    /// ```
    /// use bimi::{BimiRecord, Limits, Selection};
    ///
    /// let txts = ["v=spf1 -all", "v=BIMI1; l=https://brand.example/logo.svg"];
    /// let Selection::Record(record) = BimiRecord::select(txts, &Limits::default()) else {
    ///     panic!("one usable BIMI record");
    /// };
    /// assert_eq!(record.location.unwrap().as_uri().host(), Some("brand.example"));
    /// ```
    #[must_use]
    pub fn select<S: AsRef<str>>(
        txts: impl IntoIterator<Item = S>,
        limits: &Limits,
    ) -> Selection<BimiRecord> {
        match sole_candidate(txts, BIMI_VERSION, limits) {
            Candidates::None => Selection::Absent,
            Candidates::Several => Selection::Ambiguous,
            Candidates::One(txt) => match BimiRecord::parse(txt.as_ref(), limits) {
                Ok(record) => Selection::Record(record),
                Err(error) => Selection::Invalid(error),
            },
        }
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

/// How many strings open with `v=<version>`.
enum Candidates<S> {
    None,
    One(S),
    /// More than one, or more strings than [`Limits::max_records`].
    Several,
}

/// The one string that opens with `v=<version>`, or what else there was.
fn sole_candidate<S: AsRef<str>>(
    txts: impl IntoIterator<Item = S>,
    version: &str,
    limits: &Limits,
) -> Candidates<S> {
    txts.into_iter()
        .enumerate()
        .try_fold(Candidates::None, |found, (index, txt)| {
            if index >= limits.max_records() {
                Err(())
            } else if !opens_with(txt.as_ref(), version) {
                Ok(found)
            } else if matches!(found, Candidates::One(_)) {
                Err(())
            } else {
                Ok(Candidates::One(txt))
            }
        })
        .unwrap_or(Candidates::Several)
}

/// `value` as `Some(url)`, `None` when empty, or an error when it is anything but one
/// [`BimiUrl`].
fn https_or_empty(value: &str, limits: &Limits) -> Result<Option<BimiUrl>> {
    let value = value.trim();
    if value.is_empty() {
        Ok(None)
    } else {
        BimiUrl::parse(value, limits).map(Some)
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
    /// Whether an `sp` or `pct` was present and malformed, and so ignored as RFC 7489 §6.3 has
    /// it. For DMARC itself that is the right reading; for a logo it is a privilege, so
    /// [`enforced`] gives such a record no enforcement: an `sp` the domain meant as `none` or a
    /// `pct` it meant as 10 must not be read as the stricter default.
    pub malformed: bool,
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
    /// voiding the record, and [`DmarcRecord::malformed`] says so (a record with one earns no
    /// enforcement from [`enforced`]).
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
        if let Some((_, tag)) = [
            (POLICY_TAG, Tag::Policy),
            (SUBDOMAIN_POLICY_TAG, Tag::SubdomainPolicy),
            (PERCENT_TAG, Tag::Percent),
        ]
        .into_iter()
        .find(|(name, _)| tags.iter().skip(1).filter(|(have, _)| have == name).count() > 1)
        {
            return Err(Error::new(ErrorKind::Repeated(tag)));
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
            find(SUBDOMAIN_POLICY_TAG).map(|word| word.parse::<DmarcPolicy>().ok());
        let percent = find(PERCENT_TAG).map(|n| {
            Some(n)
                .filter(|n| is_percent_digits(n))
                .and_then(|n| n.parse::<u8>().ok())
                .filter(|n| *n <= FULL_PERCENT)
        });
        Ok(DmarcRecord {
            policy,
            malformed: matches!(subdomain_policy, Some(None)) || matches!(percent, Some(None)),
            subdomain_policy: subdomain_policy.flatten(),
            percent: percent.flatten().unwrap_or(FULL_PERCENT),
        })
    }

    /// The DMARC record among the TXT strings at `_dmarc.<domain>`, read: [RFC 7489 §6.6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3) takes
    /// every string that begins with `v=DMARC1` as a candidate, and a receiver uses no policy
    /// unless there is exactly one. The candidates are counted before any is parsed, so a record
    /// that does not parse cannot make another look like the only one.
    ///
    /// [`Selection::Absent`] when there is no candidate, [`Selection::Ambiguous`] when there is
    /// more than one (or more than [`Limits::max_records`] strings), [`Selection::Invalid`] when
    /// the one candidate has no usable policy.
    ///
    /// A TXT record that DNS split into 255-byte character-strings must be concatenated into one
    /// string by the caller before it is given here.
    ///
    /// # Examples
    ///
    /// ```
    /// use bimi::{DmarcPolicy, DmarcRecord, Limits, Selection};
    ///
    /// let txts = ["v=DMARC1; p=reject; rua=mailto:d@brand.example"];
    /// let Selection::Record(record) = DmarcRecord::select(txts, &Limits::default()) else {
    ///     panic!("one DMARC record with a policy");
    /// };
    /// assert_eq!(record.policy, DmarcPolicy::Reject);
    /// ```
    #[must_use]
    pub fn select<S: AsRef<str>>(
        txts: impl IntoIterator<Item = S>,
        limits: &Limits,
    ) -> Selection<DmarcRecord> {
        match sole_candidate(txts, DMARC_VERSION, limits) {
            Candidates::None => Selection::Absent,
            Candidates::Several => Selection::Ambiguous,
            Candidates::One(txt) => match DmarcRecord::parse(txt.as_ref(), limits) {
                Ok(record) => Selection::Record(record),
                Err(error) => Selection::Invalid(error),
            },
        }
    }
}

/// The DMARC records that govern a message's author domain, for [`enforced`]
/// ([RFC 7489 §6.6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorDomain<'a> {
    /// The author domain is itself the organizational domain; its record is the only one, and
    /// `None` (no record, several, or one that is broken: [`Selection::record`]) is no
    /// enforcement.
    Organizational(Option<&'a DmarcRecord>),
    /// The author domain is below the organizational domain.
    Subdomain {
        /// What `_dmarc.<author domain>` came to. [`Selection::Absent`] means the subdomain
        /// publishes none and the organizational domain's policy governs. Several records or a
        /// broken one are not absent: the subdomain published something, nobody can tell what,
        /// and it does not inherit.
        own: &'a Selection<DmarcRecord>,
        /// The record at the organizational domain's `_dmarc`, `None` when it publishes none
        /// (or none that is usable).
        organizational: Option<&'a DmarcRecord>,
    },
}

/// Whether the DMARC policy that governs the author domain is at enforcement, as BIMI requires
/// before any logo is shown: `reject`, or `quarantine` applied to all mail (`pct=100`).
///
/// For an organizational domain its record is the policy. For a subdomain, its own record
/// governs when it has one; with none ([`Selection::Absent`]) the organizational domain's `sp`
/// governs, else its `p` (RFC 7489 §6.6.3). In both cases the organizational domain's record must
/// itself be at enforcement, for the domain (`p`) and for its subdomains (`sp`, which follows
/// `p` when absent), so no record, or one at `none`, anywhere in the chain means no logo. The
/// `pct` of a record applies to each policy it states.
///
/// Doubt is no enforcement, because enforcement unlocks a logo:
/// - a subdomain whose own record is ambiguous (several) or invalid is not enforced, and does
///   not inherit the organizational policy;
/// - a record with a malformed `sp` or `pct` ([`DmarcRecord::malformed`]) is not enforced,
///   though DMARC itself would read it with the defaults.
///
/// The `reject` and `quarantine` rule follows the BIMI draft's DMARC enforcement requirement
/// (draft-brand-indicators-for-message-identification): a domain at `p=quarantine` must apply it
/// to all mail (`pct=100`), a domain at `p=reject` is at enforcement whatever its `pct`. This
/// crate does not pin a revision of the draft.
///
/// Whether the message passed DMARC for the author domain is the caller's to establish from the
/// receiver's authentication results; this decides only whether the published policy is strict
/// enough to show a logo at all.
///
/// # Examples
///
/// ```
/// use bimi::{AuthorDomain, DmarcRecord, Selection, enforced};
///
/// let reject: DmarcRecord = "v=DMARC1; p=reject".parse().unwrap();
/// let none: DmarcRecord = "v=DMARC1; p=none".parse().unwrap();
/// assert!(enforced(AuthorDomain::Organizational(Some(&reject))));
/// assert!(!enforced(AuthorDomain::Organizational(Some(&none))));
/// assert!(!enforced(AuthorDomain::Organizational(None)));
/// let absent = Selection::Absent;
/// assert!(enforced(AuthorDomain::Subdomain { own: &absent, organizational: Some(&reject) }));
/// let ambiguous = Selection::Ambiguous;
/// assert!(!enforced(AuthorDomain::Subdomain { own: &ambiguous, organizational: Some(&reject) }));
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
        !record.malformed && strict(policy, record.percent)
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
            let governing = match own {
                Selection::Absent => true,
                Selection::Record(own) => record_strict(own, false),
                Selection::Ambiguous | Selection::Invalid(_) => false,
            };
            org_ok && governing
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> BimiUrl {
        text.parse().unwrap()
    }

    fn record(l: Option<&str>, a: Option<&str>) -> Result<BimiRecord> {
        Ok(BimiRecord {
            location: l.map(url),
            evidence: a.map(url),
            declined: false,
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
            (
                "declined",
                "v=BIMI1; l=; a=;",
                Ok(BimiRecord {
                    location: None,
                    evidence: None,
                    declined: true,
                }),
            ),
            (
                "declined, with no evidence tag",
                "v=BIMI1; l=",
                Ok(BimiRecord {
                    location: None,
                    evidence: None,
                    declined: true,
                }),
            ),
            (
                "no l tag is no logo, not a declination",
                "v=BIMI1; a=",
                record(None, None),
            ),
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
                err(ErrorKind::NotHttps),
            ),
            (
                "two locations",
                "v=BIMI1; l=https://a.example/1.svg,https://b.example/2.svg",
                err(ErrorKind::NotHttps),
            ),
            (
                "a data url",
                "v=BIMI1; l=data:image/svg+xml,<svg/>",
                err(ErrorKind::NotHttps),
            ),
            (
                "no host",
                "v=BIMI1; l=https:///logo.svg",
                err(ErrorKind::NotHttps),
            ),
            (
                "a relative reference",
                "v=BIMI1; l=/logo.svg",
                err(ErrorKind::NotHttps),
            ),
            (
                "repeated",
                "v=BIMI1; l=https://brand.example/logo.svg; l=https://brand.example/logo.svg",
                err(ErrorKind::Repeated(Tag::Location)),
            ),
            (
                "repeated evidence",
                "v=BIMI1; a=; a=",
                err(ErrorKind::Repeated(Tag::Evidence)),
            ),
            ("no equals", "v=BIMI1; garbage", err(ErrorKind::Malformed)),
            ("empty name", "v=BIMI1; =x", err(ErrorKind::Malformed)),
        ];
        for (name, txt, want) in cases {
            assert_eq!(&txt.parse::<BimiRecord>(), want, "case: {name}");
        }
    }

    #[test]
    fn an_error_carries_no_text_from_the_record() {
        // The attacker's text is not in the error, whatever it says.
        let hostile = "v=BIMI1; l=http://evil.example/\u{202e}\u{1b}[31m";
        let error = hostile.parse::<BimiRecord>().unwrap_err();
        assert_eq!(error.to_string(), "not a single https URL");
        assert_eq!(error.kind(), ErrorKind::NotHttps);
        assert_eq!(
            Error::from(ErrorKind::Repeated(Tag::Percent)).to_string(),
            "the tag pct appears twice"
        );
        // `ErrorKind` is `Copy`: reading it takes nothing from the error.
        let kind = error.kind();
        assert_eq!(kind, error.kind());
    }

    #[test]
    fn a_url_past_the_limit_is_too_long_not_not_https() {
        let txt = format!(
            "v=BIMI1; l=https://brand.example/{}",
            "a".repeat(Limits::default().max_url_len())
        );
        assert_eq!(
            txt.parse::<BimiRecord>().unwrap_err().kind(),
            ErrorKind::TooLong
        );
        let evidence = txt.replace("l=", "a=");
        assert_eq!(
            evidence.parse::<BimiRecord>().unwrap_err().kind(),
            ErrorKind::TooLong
        );
    }

    #[test]
    fn several_records_are_ambiguous_and_none_is_absent() {
        let one = "v=BIMI1; l=https://brand.example/logo.svg".to_owned();
        let spf = "v=spf1 -all".to_owned();
        assert_eq!(
            BimiRecord::select(&[spf.clone(), one.clone()], &Limits::default()),
            Selection::Record(record(Some("https://brand.example/logo.svg"), None).unwrap())
        );
        assert_eq!(
            BimiRecord::select(&[one.clone(), one], &Limits::default()),
            Selection::Ambiguous
        );
        assert_eq!(
            BimiRecord::select(&[spf], &Limits::default()),
            Selection::Absent
        );
        assert_eq!(
            BimiRecord::select(&[] as &[&str], &Limits::default()),
            Selection::Absent
        );
    }

    #[test]
    fn a_declination_is_a_record_and_no_record_is_absent() {
        let declined = BimiRecord::select(["v=BIMI1; l=;"], &Limits::default());
        assert!(declined.record().is_some_and(|record| record.declined));
        assert_eq!(
            BimiRecord::select(["v=spf1 -all"], &Limits::default()),
            Selection::Absent
        );
        assert_eq!(declined.record().and_then(|r| r.location.as_ref()), None);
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
            Selection::Record(record(Some("https://brand.example/logo.svg"), None).unwrap())
        );
    }

    #[test]
    fn a_malformed_candidate_is_reported_not_dropped() {
        assert_eq!(
            BimiRecord::select(["v=spf1 -all", "v=BIMI1; garbage"], &Limits::default()),
            Selection::Invalid(Error::from(ErrorKind::Malformed))
        );
        let huge = format!(
            "v=BIMI1; l=https://brand.example/{}",
            "a".repeat(Limits::default().max_record_len())
        );
        assert_eq!(
            BimiRecord::select([huge], &Limits::default()),
            Selection::Invalid(Error::from(ErrorKind::TooLong))
        );
        // a malformed candidate still counts: two candidates are ambiguous
        assert_eq!(
            BimiRecord::select(
                ["v=BIMI1; garbage", "v=BIMI1; l=https://brand.example/a.svg"],
                &Limits::default()
            ),
            Selection::Ambiguous
        );
    }

    fn dmarc(p: DmarcPolicy, sp: Option<DmarcPolicy>, pct: u8) -> DmarcRecord {
        DmarcRecord {
            policy: p,
            subdomain_policy: sp,
            percent: pct,
            malformed: false,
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
    fn a_malformed_sp_or_pct_takes_its_default_and_is_marked() {
        use DmarcPolicy as D;
        let marked = |mut record: DmarcRecord| {
            record.malformed = true;
            record
        };
        let cases: &[(&str, DmarcRecord)] = &[
            (
                "v=DMARC1; p=reject; pct=101",
                marked(dmarc(D::Reject, None, 100)),
            ),
            (
                "v=DMARC1; p=reject; pct=abc",
                marked(dmarc(D::Reject, None, 100)),
            ),
            (
                "v=DMARC1; p=reject; pct=-1",
                marked(dmarc(D::Reject, None, 100)),
            ),
            (
                "v=DMARC1; p=reject; pct=",
                marked(dmarc(D::Reject, None, 100)),
            ),
            (
                "v=DMARC1; p=reject; pct=+50",
                marked(dmarc(D::Reject, None, 100)),
            ),
            (
                "v=DMARC1; p=reject; pct=0050",
                marked(dmarc(D::Reject, None, 100)),
            ),
            ("v=DMARC1; p=reject; pct=050", dmarc(D::Reject, None, 50)),
            (
                "v=DMARC1; p=reject; sp=maybe",
                marked(dmarc(D::Reject, None, 100)),
            ),
            (
                "v=DMARC1; p=quarantine; sp=; pct=x",
                marked(dmarc(D::Quarantine, None, 100)),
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
            ("v=DMARC1; p=reject; p=none", Tag::Policy),
            (
                "v=DMARC1; p=reject; sp=none; sp=reject",
                Tag::SubdomainPolicy,
            ),
            ("v=DMARC1; p=reject; pct=10; pct=100", Tag::Percent),
        ] {
            assert_eq!(
                txt.parse::<DmarcRecord>().unwrap_err().kind(),
                ErrorKind::Repeated(tag),
                "{txt}"
            );
        }
        // A tag the reader does not use may repeat.
        assert!(
            "v=DMARC1; p=reject; rua=a; rua=b"
                .parse::<DmarcRecord>()
                .is_ok()
        );
        // `select` treats it as a record with no usable policy.
        let txts = ["v=DMARC1; p=reject; p=none"];
        assert!(matches!(
            DmarcRecord::select(txts, &Limits::default()),
            Selection::Invalid(_)
        ));
    }

    #[test]
    fn a_dmarc_record_without_a_policy_is_an_error_of_that_kind() {
        assert_eq!(
            "v=DMARC1; rua=mailto:d@example.com"
                .parse::<DmarcRecord>()
                .unwrap_err()
                .kind(),
            ErrorKind::NoPolicy
        );
        assert_eq!(
            "v=DMARC1; p=reject; garbage"
                .parse::<DmarcRecord>()
                .unwrap_err()
                .kind(),
            ErrorKind::Malformed
        );
        assert_eq!(
            "v=spf1 -all".parse::<DmarcRecord>().unwrap_err().kind(),
            ErrorKind::NotDmarc
        );
    }

    #[test]
    fn two_dmarc_candidates_are_ambiguous_even_when_one_does_not_parse() {
        // RFC 7489 §6.6.3: count the strings that begin with v=DMARC1, then parse the one.
        assert_eq!(
            DmarcRecord::select(
                ["v=DMARC1; rua=x", "v=DMARC1; p=reject"],
                &Limits::default()
            ),
            Selection::Ambiguous
        );
        let two = ["v=DMARC1; p=reject", "v=DMARC1; p=none"];
        assert_eq!(
            DmarcRecord::select(two, &Limits::default()),
            Selection::Ambiguous,
            "two records are none"
        );
        assert_eq!(
            DmarcRecord::select(["v=spf1 -all", "v=DMARC1; p=reject"], &Limits::default()),
            Selection::Record(dmarc(DmarcPolicy::Reject, None, 100))
        );
        assert_eq!(
            DmarcRecord::select(["v=DMARC1; rua=x"], &Limits::default()),
            Selection::Invalid(Error::from(ErrorKind::NoPolicy))
        );
        assert_eq!(
            DmarcRecord::select(&[] as &[&str], &Limits::default()),
            Selection::Absent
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
        let mut broken_pct = dmarc(D::Reject, None, 100);
        broken_pct.malformed = true;
        let absent = Selection::Absent;
        let own_reject = Selection::Record(reject.clone());
        let own_none = Selection::Record(none.clone());
        let own_broken = Selection::Record(broken_pct.clone());
        let ambiguous = Selection::Ambiguous;
        let invalid = Selection::Invalid(Error::from(ErrorKind::NoPolicy));
        let cases: &[(&str, AuthorDomain, bool)] = &[
            ("org reject", Org(Some(&reject)), true),
            ("org quarantine", Org(Some(&quarantine)), true),
            ("org quarantine at half", Org(Some(&partial)), false),
            ("org none", Org(Some(&none)), false),
            ("org with a malformed pct", Org(Some(&broken_pct)), false),
            ("no record", Org(None), false),
            (
                "sub under org reject",
                Sub {
                    own: &absent,
                    organizational: Some(&reject),
                },
                true,
            ),
            (
                "sub under org sp=none",
                Sub {
                    own: &absent,
                    organizational: Some(&loose_subs),
                },
                false,
            ),
            (
                "sub under org p=none sp=reject",
                Sub {
                    own: &absent,
                    organizational: Some(&strict_subs),
                },
                false,
            ),
            (
                "sub under org quarantine at half",
                Sub {
                    own: &absent,
                    organizational: Some(&partial),
                },
                false,
            ),
            (
                "sub whose org sp is partial quarantine",
                Sub {
                    own: &absent,
                    organizational: Some(&partial_subs),
                },
                false,
            ),
            (
                "sub under an org record with a malformed pct",
                Sub {
                    own: &absent,
                    organizational: Some(&broken_pct),
                },
                false,
            ),
            (
                "sub with its own reject",
                Sub {
                    own: &own_reject,
                    organizational: Some(&reject),
                },
                true,
            ),
            (
                "sub with its own none",
                Sub {
                    own: &own_none,
                    organizational: Some(&reject),
                },
                false,
            ),
            (
                "sub with its own record with a malformed pct",
                Sub {
                    own: &own_broken,
                    organizational: Some(&reject),
                },
                false,
            ),
            (
                "sub with several records of its own does not inherit",
                Sub {
                    own: &ambiguous,
                    organizational: Some(&reject),
                },
                false,
            ),
            (
                "sub with a broken record of its own does not inherit",
                Sub {
                    own: &invalid,
                    organizational: Some(&reject),
                },
                false,
            ),
            (
                "sub with its own reject, org at none",
                Sub {
                    own: &own_reject,
                    organizational: Some(&none),
                },
                false,
            ),
            (
                "sub with no org record",
                Sub {
                    own: &own_reject,
                    organizational: None,
                },
                false,
            ),
            (
                "nothing published",
                Sub {
                    own: &absent,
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
    fn a_broken_sp_or_pct_earns_no_enforcement_from_a_real_record() {
        for txt in [
            "v=DMARC1; p=reject; pct=abc",
            "v=DMARC1; p=reject; sp=maybe",
            "v=DMARC1; p=quarantine; pct=1000",
        ] {
            let selected = DmarcRecord::select([txt], &Limits::default());
            assert!(
                !enforced(AuthorDomain::Organizational(selected.record())),
                "{txt}"
            );
        }
    }

    #[test]
    fn a_url_with_credentials_is_not_a_logo_location() {
        for txt in [
            "v=BIMI1; l=https://user:pw@brand.example/logo.svg",
            "v=BIMI1; l=https://user@brand.example/logo.svg",
        ] {
            assert_eq!(
                txt.parse::<BimiRecord>().unwrap_err().kind(),
                ErrorKind::NotHttps
            );
        }
    }

    #[test]
    fn a_record_past_the_length_limit_is_refused_unread() {
        let txt = format!(
            "v=BIMI1; l=https://brand.example/{}",
            "a".repeat(Limits::default().max_record_len())
        );
        assert_eq!(
            txt.parse::<BimiRecord>().unwrap_err().kind(),
            ErrorKind::TooLong
        );
        let dmarc = format!(
            "v=DMARC1; p=reject; rua={}",
            "a".repeat(Limits::default().max_record_len())
        );
        assert_eq!(
            dmarc.parse::<DmarcRecord>().unwrap_err().kind(),
            ErrorKind::TooLong
        );
    }

    #[test]
    fn a_name_with_too_many_records_is_ambiguous() {
        let one = "v=BIMI1; l=https://brand.example/logo.svg".to_owned();
        let spf = "v=spf1 -all".to_owned();
        let mut many = vec![spf; Limits::default().max_records()];
        many.push(one);
        assert_eq!(
            BimiRecord::select(&many, &Limits::default()),
            Selection::Ambiguous
        );
    }
}

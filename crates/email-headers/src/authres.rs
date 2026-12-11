//! What the receiving server says it checked about a message's sender: `Authentication-Results`
//! (RFC 8601), read for SPF (RFC 7208), DKIM (RFC 6376) and DMARC (RFC 7489).
//!
//! Pure, and read from the headers of a message the caller has parsed with
//! [`mail_parser::MessageParser`]. The field is read through [`Header::raw_value`], the bytes as
//! the server wrote them, so the form the caller's parser was configured to give the field cannot
//! change what is read. That is a security property: an RFC 2047 encoded word inside a comment or
//! a quoted string must never decode into `; dkim=pass`, as it would under
//! [`HeaderForm::Text`].
//!
//! A parser set to [`HeaderForm::Ignore`] for the field keeps the header with an empty parsed
//! value and its offsets, so it is read just the same.
//!
//! **Whose word it is decides everything.** The field is plain text, and anyone can write one
//! into a message before sending it. What makes a result worth showing is the server that wrote
//! it, named by the field's first word, its authserv-id. RFC 8601 §5 has the receiving server
//! remove any field that claims its own authserv-id and did not come from inside its own
//! boundary; §7.1 says a reader should otherwise ignore fields it cannot tie to a server it
//! trusts. So one field is read and the rest are ignored:
//! - with the receiving provider's domains known ([`Trusted::AuthservIds`]), the topmost field whose
//!   authserv-id is one of them. A receiving server prepends its fields, so everything a sender
//!   wrote lies below it, and one that claims the provider's name was removed on the way in (§5);
//! - with the provider's exact authserv-ids known ([`Trusted::ExactAuthservIds`]), the topmost
//!   field whose authserv-id is one of them, with no name under them accepted;
//! - with nothing known ([`Trusted::Unverified`]), the topmost field, whatever it names. That is
//!   no verification at all: it believes whatever the topmost field claims, and
//!   [`AuthenticationResults::basis`] says the result was read that way.
//!
//! Every other field is ignored whatever it says: a `dkim=pass` further down counts for nothing.
//!
//! An authserv-id is a host name: it must be dot-separated labels of letters, digits and hyphens
//! (RFC 5890's LDH labels, at most 63 bytes each and 253 in all). A field whose authserv-id is
//! anything else is not read, whatever the [`Trusted`] rule.

use crate::wire::{CR_BYTE, LF_BYTE};
use crate::{Error, ErrorKind, Limits};
use mail_parser::{Header, HeaderForm, HeaderName, Headers};
use std::fmt;
use std::str::FromStr;

/// The whole of a field that reports no result at all, after its authserv-id: nothing was
/// checked (RFC 8601 §2.2, `no-result`).
const NO_RESULTS: &str = "none";

/// Which server's `Authentication-Results` to believe, by the [authserv-id] (RFC 8601 §2.5) that
/// opens each field.
///
/// [authserv-id]: https://www.rfc-editor.org/rfc/rfc8601#section-2.5
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Trusted {
    /// The provider that received the mail is not known, so the topmost field is read and
    /// believed: **nothing is verified**. The result is whatever the topmost field claims, which
    /// came from the receiving server only if one wrote it and nobody wrote a field above it
    /// (the message came from a sender who wrote the field, or through a relay that did not
    /// strip one). Use it only to display a hint, never to decide anything that a forged
    /// `dmarc=pass` could unlock; [`AuthenticationResults::basis`] records that it was used.
    Unverified,
    /// The receiving provider's domains: an authserv-id is theirs when it is one of these or a
    /// name under one of them, compared by whole labels and without regard to case
    /// (`mx.example.com` is under `example.com`; `evil-example.com` is not). Build it with
    /// [`Trusted::authserv_ids`].
    AuthservIds(Vec<String>),
    /// The receiving provider's authserv-ids exactly: an authserv-id is theirs only when it is
    /// one of these, without regard to case. Nothing under them is accepted, which is what to
    /// use when the provider's servers write one known name and others may be named under its
    /// domain. Build it with [`Trusted::exact_authserv_ids`].
    ExactAuthservIds(Vec<String>),
}

/// Why the results of a field were believed: what [`Trusted`] rule picked it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrustBasis {
    /// [`Trusted::Unverified`]: the topmost field, whatever it named. Not verified.
    #[default]
    Unverified,
    /// [`Trusted::AuthservIds`] or [`Trusted::ExactAuthservIds`]: a field whose authserv-id is
    /// the receiving provider's.
    AuthservId,
}

impl Trusted {
    /// Trust the `Authentication-Results` fields of these domains (the receiving provider's), each
    /// lower-cased and without a trailing dot. An empty list trusts no field.
    ///
    /// ```
    /// use email_headers::Trusted;
    ///
    /// assert_eq!(
    ///     Trusted::authserv_ids(["Example.COM."]),
    ///     Trusted::AuthservIds(vec!["example.com".to_owned()])
    /// );
    /// ```
    #[must_use]
    pub fn authserv_ids<I>(domains: I) -> Trusted
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        Trusted::AuthservIds(names(domains))
    }

    /// Trust the `Authentication-Results` fields whose authserv-id is exactly one of these (the
    /// receiving provider's), each lower-cased and without a trailing dot. An empty list trusts
    /// no field.
    ///
    /// ```
    /// use email_headers::Trusted;
    ///
    /// assert_eq!(
    ///     Trusted::exact_authserv_ids(["MX.Example.com."]),
    ///     Trusted::ExactAuthservIds(vec!["mx.example.com".to_owned()])
    /// );
    /// ```
    #[must_use]
    pub fn exact_authserv_ids<I>(ids: I) -> Trusted
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        Trusted::ExactAuthservIds(names(ids))
    }

    /// Whether this rule believes a field whose authserv-id is `id` (lower case).
    fn believes(&self, id: &str) -> bool {
        match self {
            Trusted::Unverified => true,
            Trusted::AuthservIds(domains) => domains
                .iter()
                .any(|domain| under(id, &domain.to_ascii_lowercase())),
            Trusted::ExactAuthservIds(ids) => ids
                .iter()
                .any(|known| known.trim_end_matches('.').eq_ignore_ascii_case(id)),
        }
    }
}

/// `names`, each trimmed, without a trailing dot and lower case.
fn names<I>(names: I) -> Vec<String>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    names
        .into_iter()
        .map(|name| {
            name.as_ref()
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .collect()
}

/// What one method came to, in [RFC 8601's result words](https://www.rfc-editor.org/rfc/rfc8601#section-2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthResult {
    /// The check passed.
    Pass,
    /// The check failed.
    Fail,
    /// SPF's "probably not authorised".
    SoftFail,
    /// The check made no assertion.
    Neutral,
    /// The check found nothing to check: no SPF record, no DKIM signature, no DMARC policy.
    None,
    /// A transient failure while checking (a DNS timeout).
    TempError,
    /// The published record could not be read.
    PermError,
    /// DKIM's "the signature is good, and local policy refused it".
    Policy,
    /// A result word this reader does not know.
    Unknown,
}

impl AuthResult {
    /// Each result word RFC 8601 §2.7 gives, lower case, and what it means: the one table the
    /// words are read from. `hardfail` is an older spelling of SPF's `fail`. [`AuthResult::Unknown`]
    /// has no word.
    const WORDS: [(&'static str, AuthResult); 9] = [
        ("pass", AuthResult::Pass),
        ("fail", AuthResult::Fail),
        ("hardfail", AuthResult::Fail),
        ("softfail", AuthResult::SoftFail),
        ("neutral", AuthResult::Neutral),
        ("none", AuthResult::None),
        ("temperror", AuthResult::TempError),
        ("permerror", AuthResult::PermError),
        ("policy", AuthResult::Policy),
    ];
}

impl AuthResult {
    /// The word RFC 8601 §2.7 writes it as, lower case (`fail` for [`AuthResult::Fail`], not
    /// `hardfail`); `unknown` for [`AuthResult::Unknown`], which is no word.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        AuthResult::WORDS
            .iter()
            .find_map(|&(text, result)| (result == self).then_some(text))
            .unwrap_or("unknown")
    }
}

impl fmt::Display for AuthResult {
    /// The word it is written as: see [`AuthResult::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthResult {
    type Err = Error;

    /// An RFC 8601 result word (§2.7), without regard to case: `pass`, `fail` (and SPF's older
    /// `hardfail`), `softfail`, `neutral`, `none`, `temperror`, `permerror` or `policy`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotAuthResult`] for any other word; [`AuthResult::Unknown`] is what the
    /// readers of a field make of one, and is not a word.
    fn from_str(word: &str) -> Result<AuthResult, Error> {
        AuthResult::WORDS
            .iter()
            .find_map(|&(text, result)| text.eq_ignore_ascii_case(word).then_some(result))
            .ok_or(Error::new(ErrorKind::NotAuthResult))
    }
}

/// One method's outcome (RFC 8601's resinfo), and the domain it was about.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Resinfo {
    /// The method's result.
    pub result: AuthResult,
    /// The domain the check was about, lower case, when the field names one: SPF's
    /// `smtp.mailfrom` (or `smtp.helo`), DKIM's `header.d` (or `header.i`), DMARC's
    /// `header.from`. A DKIM pass is only as good as whose signature it was.
    pub domain: Option<String>,
}

impl Resinfo {
    /// A method's outcome, with the domain it was about.
    #[must_use]
    pub fn new(result: AuthResult, domain: Option<String>) -> Resinfo {
        Resinfo { result, domain }
    }
}

/// The trusted field's results. A method it does not mention is `None`.
///
/// ```
/// use email_headers::mail_parser::MessageParser;
/// use email_headers::{AuthResult, AuthenticationResults, Limits, Trusted};
///
/// let raw = b"Authentication-Results: mx.example.test; dkim=pass header.d=sender.test;\r\n \
///             dmarc=pass header.from=sender.test\r\nFrom: a@sender.test\r\n\r\n";
/// let message = MessageParser::new().parse(raw).unwrap();
/// let trusted = Trusted::authserv_ids(["example.test"]);
/// let results = AuthenticationResults::from_headers(
///     message.root().headers(),
///     &trusted,
///     &Limits::default(),
/// )
/// .unwrap();
/// assert_eq!(results.dkim.as_ref().unwrap().result, AuthResult::Pass);
/// assert!(results.dmarc_passed_for("sender.test"));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AuthenticationResults {
    /// Which [`Trusted`] rule picked the field: [`TrustBasis::Unverified`] means nothing was
    /// verified and the results are whatever the topmost field claimed.
    pub basis: TrustBasis,
    /// Who wrote it: the field's authserv-id, lower case. `None` when the field starts with a
    /// result rather than a name, which only [`Trusted::Unverified`] accepts.
    pub authserv_id: Option<String>,
    /// SPF (RFC 7208). `None` when the field has no SPF result, and also when it has two about
    /// the same property that differ (two `smtp.mailfrom` results): which one holds cannot be
    /// known, so neither is reported. A result about `smtp.mailfrom` and one about `smtp.helo`
    /// are about different things and may differ (RFC 8601 §2.7.2); the `smtp.mailfrom` result
    /// is the one reported, the `smtp.helo` result when it is the only one.
    pub spf: Option<Resinfo>,
    /// With several signatures (which is normal: a mailing service signs beside the sender), a
    /// passing one if there is one, else the first: the one to name. A DKIM pass says nothing
    /// about whose domain signed; read [`Self::dkim_results`] for that.
    pub dkim: Option<Resinfo>,
    /// Every DKIM result the field gives, in its order. Whether a pass vouches for the sender
    /// depends on whose domain signed, which [`Self::dkim`] alone cannot say when a mailing
    /// service signed as itself beside the sender's own signature.
    pub dkim_results: Vec<Resinfo>,
    /// DMARC (RFC 7489). `None` when the field has no DMARC result, and also when it has two
    /// that differ (a result and a different result, or the same result about two domains):
    /// ambiguous is not a pass.
    pub dmarc: Option<Resinfo>,
    /// The domain of the message's `From`, lower case, from the same bytes the field was read
    /// in: what a result's domain must match (DMARC's alignment, RFC 7489 §3.1) to speak for the
    /// sender shown. `None` when `From` is missing, when the message has more than one `From`
    /// field, or when the one names more than one address: which sender is shown cannot be
    /// known.
    pub from_domain: Option<String>,
}

impl AuthenticationResults {
    /// The results of the one `Authentication-Results` field in `headers` that `trusted`
    /// believes ([RFC 8601 §5, §7.1](https://www.rfc-editor.org/rfc/rfc8601#section-7.1)), or
    /// `None` when no field is trusted or the trusted one cannot be read. Only the topmost
    /// [`Limits::max_auth_fields`] fields are looked at.
    ///
    /// The topmost trusted field is the one read; if it cannot be read (an `authres-version`
    /// other than 1, nothing parseable) the answer is `None`, not the next field.
    ///
    /// Every field is read from [`Header::raw_value`], so the [`HeaderForm`] the caller's parser
    /// gave `Authentication-Results` (or [`HeaderForm::Ignore`], which keeps the header with an
    /// empty value) changes nothing. The `From` domain is read from the raw `From` the same
    /// way, as an address list. Charset repair of a legacy 8-bit message
    /// ([`decode_headers`](crate::decode_headers)) is the caller's, before it parses.
    ///
    /// ```
    /// use email_headers::mail_parser::MessageParser;
    /// use email_headers::{AuthResult, AuthenticationResults, Limits, Trusted};
    ///
    /// // The second field claims a pass, but it is not the provider's: it is ignored.
    /// let raw = b"Authentication-Results: mx.example.test; dkim=fail header.d=a.test\r\n\
    ///             Authentication-Results: mx.evil.test; dkim=pass header.d=a.test\r\n\r\n";
    /// let message = MessageParser::new().parse(raw).unwrap();
    /// let trusted = Trusted::authserv_ids(["example.test"]);
    /// let results =
    ///     AuthenticationResults::from_headers(message.root().headers(), &trusted, &Limits::default())
    ///         .unwrap();
    /// assert_eq!(results.dkim.unwrap().result, AuthResult::Fail);
    /// ```
    #[must_use]
    pub fn from_headers(
        headers: Headers<'_>,
        trusted: &Trusted,
        limits: &Limits,
    ) -> Option<AuthenticationResults> {
        // In the order they appear: the topmost is the first.
        let mut fields = headers
            .all(HeaderName::AuthenticationResults)
            .take(limits.max_auth_fields())
            .map(|header: Header<'_>| unfold(&String::from_utf8_lossy(header.raw_value())));
        let (field, basis) = match trusted {
            Trusted::Unverified => (fields.next()?, TrustBasis::Unverified),
            Trusted::AuthservIds(_) | Trusted::ExactAuthservIds(_) => (
                fields.find(|field| authserv_id(field).is_some_and(|id| trusted.believes(&id)))?,
                TrustBasis::AuthservId,
            ),
        };
        results(&field).map(|out| AuthenticationResults {
            basis,
            from_domain: from_domain(headers),
            ..out
        })
    }

    /// Whether the receiving server's word lets a message show `from_domain`'s logo, or
    /// anything else that rests on DMARC: DMARC passed, and passed for that domain
    /// (`header.from`, compared whole). Anything less (DMARC not checked, a pass the field does
    /// not tie to a domain, a pass for another domain) is no.
    ///
    /// ```
    /// use email_headers::{AuthResult, AuthenticationResults, Resinfo};
    ///
    /// let mut results = AuthenticationResults::default();
    /// results.dmarc = Some(Resinfo::new(AuthResult::Pass, Some("news.test".to_owned())));
    /// assert!(results.dmarc_passed_for("News.Test"));
    /// assert!(!results.dmarc_passed_for("other.test"));
    /// ```
    #[must_use]
    pub fn dmarc_passed_for(&self, from_domain: &str) -> bool {
        let from_domain = from_domain.trim_end_matches('.');
        self.dmarc.as_ref().is_some_and(|check| {
            check.result == AuthResult::Pass
                && check
                    .domain
                    .as_deref()
                    .is_some_and(|d| d.trim_end_matches('.').eq_ignore_ascii_case(from_domain))
        })
    }

    /// Whether DMARC passed for the domain of the `From` this was read with
    /// ([`Self::from_domain`]): [`Self::dmarc_passed_for`] on the stored domain. `false` when
    /// the message had no single `From` to name a domain.
    ///
    /// Like every result here it is only as good as [`Self::basis`]: under
    /// [`TrustBasis::Unverified`] it is a claim, not a verification.
    ///
    /// ```
    /// use email_headers::mail_parser::MessageParser;
    /// use email_headers::{AuthenticationResults, Limits, Trusted};
    ///
    /// let raw = b"Authentication-Results: mx.example.test; dmarc=pass header.from=a.test\r\n\
    ///             From: x@a.test\r\n\r\n";
    /// let message = MessageParser::new().parse(raw).unwrap();
    /// let trusted = Trusted::authserv_ids(["example.test"]);
    /// let results =
    ///     AuthenticationResults::from_headers(message.root().headers(), &trusted, &Limits::default())
    ///         .unwrap();
    /// assert!(results.dmarc_passes());
    /// ```
    #[must_use]
    pub fn dmarc_passes(&self) -> bool {
        self.from_domain
            .as_deref()
            .is_some_and(|domain| self.dmarc_passed_for(domain))
    }
}

/// The domain of the one address in the one `From`, read from its raw bytes. `None` when there
/// is no `From`, more than one, or the one names several addresses.
fn from_domain(headers: Headers<'_>) -> Option<String> {
    let mut froms = headers.all(HeaderName::From);
    let only = froms.next().filter(|_| froms.next().is_none())?;
    let parsed = only.parse_as(HeaderForm::Addresses);
    let list = parsed.value().as_address()?;
    if list.mailboxes().count() != 1 {
        return None;
    }
    let domain = domain_of(list.first()?.address()?);
    (!domain.is_empty()).then_some(domain)
}

/// Whether `host` is `domain` or a name under it, by whole labels.
fn under(host: &str, domain: &str) -> bool {
    let domain = domain.trim_end_matches('.');
    !domain.is_empty()
        && (host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.')))
}

/// A folded field on one line.
fn unfold(value: &str) -> String {
    value.replace([char::from(CR_BYTE), char::from(LF_BYTE), '\t'], " ")
}

/// What the first part of a field is.
enum Head {
    /// A result: the field has no authserv-id.
    Result,
    /// An authserv-id, lower case, with a version of 1 or none after it.
    Id(String),
    /// Not a part this reader understands: an authserv-id that is not a host name, or an
    /// authres-version other than 1 (RFC 8601 §2.2 has a reader ignore a version it does not
    /// know).
    Unreadable,
}

/// What `head`, the first `;`-part of a field, is.
fn read_head(head: &str) -> Head {
    if equals_outside_quotes(head) {
        return Head::Result;
    }
    let mut words = head.split_whitespace();
    let Some(first) = words.next() else {
        return Head::Unreadable;
    };
    let id = unquote(first).to_ascii_lowercase();
    if words.next().is_some_and(|version| version != "1") || !ldh_name(&id) {
        Head::Unreadable
    } else {
        Head::Id(id)
    }
}

/// Whether `text` has a `=` outside quoted strings.
fn equals_outside_quotes(text: &str) -> bool {
    text.chars()
        .scan(Quote::Out, |quote, c| {
            let before = *quote;
            *quote = before.after(c);
            Some(before == Quote::Out && c == '=')
        })
        .any(|equals| equals)
}

/// Whether `name` is a host name of LDH labels: dot-separated, each 1 to 63 letters, digits or
/// hyphens, not starting or ending with a hyphen, 253 bytes at most.
fn ldh_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// The field's authserv-id, lower case, or `None` when it has none (it opens with a result) or
/// it is not a host name.
fn authserv_id(field: &str) -> Option<String> {
    let bare = strip_comments(field);
    let parts = split_outside_quotes(&bare, ';');
    match read_head(parts.first()?) {
        Head::Id(id) => Some(id),
        Head::Result | Head::Unreadable => None,
    }
}

/// Read one field. `None` when it is not a field this reader understands: an authres-version
/// other than 1, an authserv-id that is no host name, or nothing parseable.
fn results(field: &str) -> Option<AuthenticationResults> {
    let bare = strip_comments(field);
    let parts = split_outside_quotes(&bare, ';');
    let (head, rest) = parts.split_first()?;
    // With no authserv-id the first part is already a result.
    let (authserv_id, leading) = match read_head(head) {
        Head::Result => (None, Some(*head)),
        Head::Id(id) => (Some(id), None),
        Head::Unreadable => return None,
    };
    let infos: Vec<(Method, Option<&'static str>, Resinfo)> = leading
        .into_iter()
        .chain(
            rest.iter()
                .map(|part| part.trim())
                .filter(|part| !part.eq_ignore_ascii_case(NO_RESULTS)),
        )
        .filter_map(resinfo)
        .collect();
    let of = |method: Method| {
        infos
            .iter()
            .filter(move |(kind, _, _)| *kind == method)
            .map(|(_, property, check)| (*property, check.clone()))
    };
    let plain = |method: Method| of(method).map(|(_, check)| check);
    Some(AuthenticationResults {
        basis: TrustBasis::default(),
        authserv_id,
        spf: unambiguous(Method::Spf, of(Method::Spf)),
        dkim: plain(Method::Dkim).fold(None, better),
        dkim_results: plain(Method::Dkim).collect(),
        dmarc: unambiguous(Method::Dmarc, of(Method::Dmarc)),
        from_domain: None,
    })
}

/// The one result `results` of `method` come to, or `None` when there is none or two that
/// are about the same thing differ: a result that says one thing and another is not a result to
/// believe, and never a pass.
///
/// What a result is about is the property that named its domain (RFC 8601 §2.7.2: an SPF result
/// is about `smtp.mailfrom` or `smtp.helo`, and a message commonly has one of each, which may
/// differ). Results about different properties do not contradict each other; two about the same
/// property do when they differ, and a result that names no property may be about any, so it
/// contradicts every result that differs from it. When they do not contradict, the one reported
/// is the first of [`Method::domain_properties`] that has a result (SPF: `smtp.mailfrom` over
/// `smtp.helo`), else the one that names no property.
fn unambiguous(
    method: Method,
    results: impl Iterator<Item = (Option<&'static str>, Resinfo)>,
) -> Option<Resinfo> {
    let results: Vec<(Option<&'static str>, Resinfo)> = results.collect();
    // The first result of each thing a result can be about, the unnamed one included.
    let firsts: Vec<(Option<&'static str>, &Resinfo)> = std::iter::once(None)
        .chain(method.domain_properties().iter().copied().map(Some))
        .filter_map(|property| {
            results
                .iter()
                .find(|(own, _)| *own == property)
                .map(|(_, check)| (property, check))
        })
        .collect();
    let agrees = results.iter().all(|(own, check)| {
        firsts.iter().all(|(property, first)| {
            let may_be_the_same_thing = own == property || own.is_none() || property.is_none();
            !may_be_the_same_thing || first == &check
        })
    });
    if !agrees {
        return None;
    }
    method
        .domain_properties()
        .iter()
        .copied()
        .map(Some)
        .chain(std::iter::once(None))
        .find_map(|property| {
            firsts
                .iter()
                .find(|(own, _)| *own == property)
                .map(|(_, check)| (*check).clone())
        })
}

/// The methods this reader keeps (RFC 8601 §2.7.1 to §2.7.3 name them, the registry in §6 the
/// properties each reports).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Spf,
    Dkim,
    Dmarc,
}

impl Method {
    /// Each kept method's name, lower case: the one place the wire text and the method meet.
    const NAMES: [(&'static str, Method); 3] = [
        ("spf", Method::Spf),
        ("dkim", Method::Dkim),
        ("dmarc", Method::Dmarc),
    ];

    /// The properties that name the domain a result of this method was about, by preference: the
    /// first one the result carries is the domain.
    fn domain_properties(self) -> &'static [&'static str] {
        match self {
            Method::Spf => &["smtp.mailfrom", "smtp.helo"],
            Method::Dkim => &["header.d", "header.i"],
            Method::Dmarc => &["header.from"],
        }
    }
}

impl FromStr for Method {
    type Err = ();

    /// The kept method `name` is, as [`method_spec`] has lower-cased it.
    fn from_str(name: &str) -> Result<Method, ()> {
        Method::NAMES
            .iter()
            .find_map(|&(text, method)| (text == name).then_some(method))
            .ok_or(())
    }
}

/// What a method has come to once `check`, its next result, is read: a second result for the
/// same method (several DKIM signatures) replaces the first only when it passes and the first
/// did not.
fn better(had: Option<Resinfo>, check: Resinfo) -> Option<Resinfo> {
    match had {
        Some(had) if had.result == AuthResult::Pass || check.result != AuthResult::Pass => {
            Some(had)
        }
        _ => Some(check),
    }
}

/// One `method=result ptype.property=value …`, and the method it is for. `None` for a part that
/// is no result or a method this reader does not keep.
fn resinfo(part: &str) -> Option<(Method, Option<&'static str>, Resinfo)> {
    let (method, result, rest) = method_spec(part)?;
    let props = properties(rest);
    let prop = |name: &str| {
        props
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| domain_of(value))
    };
    let kind: Method = method.parse().ok()?;
    // The property that named the domain, kept: what the result is about.
    let (property, domain) = kind
        .domain_properties()
        .iter()
        .find_map(|name| prop(name).map(|domain| (Some(*name), Some(domain))))
        .unwrap_or((None, None));
    Some((
        kind,
        property,
        Resinfo {
            result,
            domain: domain.filter(|d| !d.is_empty()),
        },
    ))
}

/// `method [/ version] = result`, lower case, and what follows it. White space around the `=`
/// and the `/` of this part is allowed (RFC 8601 §2.2's grammar allows it there); the properties
/// after it are read as `ptype.property=value` with none, so a stray `=` further along cannot
/// join words into a result.
fn method_spec(part: &str) -> Option<(String, AuthResult, &str)> {
    let (left, right) = part.split_once('=')?;
    let method = left.split('/').next()?.trim().to_ascii_lowercase();
    if method.is_empty() || !method.chars().all(keyword_char) {
        return None;
    }
    let right = right.trim_start();
    let end = right
        .find(|c: char| !keyword_char(c))
        .unwrap_or(right.len());
    let (result, rest) = right.split_at(end);
    Some((method, verdict(result), rest))
}

fn keyword_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// A result word as the readers take it: a word that is not one is [`AuthResult::Unknown`].
fn verdict(word: &str) -> AuthResult {
    word.parse().unwrap_or(AuthResult::Unknown)
}

/// `ptype.property=value` pairs, key lower case. `reason=` is a reasonspec, not a property, and
/// is skipped.
fn properties(rest: &str) -> Vec<(String, String)> {
    split_outside_quotes(rest, ' ')
        .into_iter()
        .filter_map(|word| {
            let (key, value) = word.split_once('=')?;
            let key = key.trim().to_ascii_lowercase();
            key.contains('.')
                .then(|| (key, unquote(value.trim()).to_owned()))
        })
        .collect()
}

/// The domain a property value names: after the `@` of an address, else the value itself.
fn domain_of(value: &str) -> String {
    value
        .rsplit_once('@')
        .map_or(value, |(_, domain)| domain)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn unquote(word: &str) -> &str {
    word.strip_prefix('"')
        .and_then(|w| w.strip_suffix('"'))
        .unwrap_or(word)
}

/// Where a scan of a field is: in plain text, inside a quoted string, just after a `\` inside
/// one, or inside a comment (how deep, and whether just after a `\`).
#[derive(Debug, Clone, Copy)]
enum Mode {
    Open,
    Quoted,
    QuotedPair,
    Comment(usize),
    CommentPair(usize),
}

/// What a scan does with `c`: where it is next, and the character it keeps, if any.
fn comment_step(mode: Mode, c: char) -> (Mode, Option<char>) {
    match (mode, c) {
        (Mode::Open, '"') => (Mode::Quoted, Some(c)),
        (Mode::Open, '(') => (Mode::Comment(1), Some(' ')),
        (Mode::Open, _) => (Mode::Open, Some(c)),
        (Mode::Quoted, '\\') => (Mode::QuotedPair, Some(c)),
        (Mode::Quoted, '"') => (Mode::Open, Some(c)),
        (Mode::Quoted, _) => (Mode::Quoted, Some(c)),
        (Mode::QuotedPair, _) => (Mode::Quoted, Some(c)),
        (Mode::Comment(depth), '\\') => (Mode::CommentPair(depth), None),
        (Mode::Comment(depth), '(') => (Mode::Comment(depth + 1), None),
        (Mode::Comment(1), ')') => (Mode::Open, None),
        (Mode::Comment(depth), ')') => (Mode::Comment(depth.saturating_sub(1)), None),
        (Mode::Comment(depth), _) | (Mode::CommentPair(depth), _) => (Mode::Comment(depth), None),
    }
}

/// `field` with every comment (RFC 5322 §3.2.2, nested, with quoted pairs) made a space. Quoted
/// strings are kept as they are, parentheses in them included. An unclosed comment runs to the
/// end.
fn strip_comments(field: &str) -> String {
    field
        .chars()
        .scan(Mode::Open, |mode, c| {
            let (next, kept) = comment_step(*mode, c);
            *mode = next;
            Some(kept)
        })
        .flatten()
        .collect()
}

/// Where a scan is with respect to quoted strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    Out,
    In,
    /// Just after a `\` inside a quoted string: the next character is plain.
    Pair,
}

impl Quote {
    /// Where the scan is after `c`.
    fn after(self, c: char) -> Quote {
        match (self, c) {
            (Quote::Pair, _) => Quote::In,
            (Quote::In, '\\') => Quote::Pair,
            (Quote::Out, '"') => Quote::In,
            (Quote::In, '"') => Quote::Out,
            (quote, _) => quote,
        }
    }
}

/// `text` split at `at` where it is not inside a quoted string, each piece trimmed and empty
/// pieces dropped.
fn split_outside_quotes(text: &str, at: char) -> Vec<&str> {
    let cuts: Vec<usize> = text
        .char_indices()
        .scan(Quote::Out, |quote, (index, c)| {
            let before = *quote;
            *quote = before.after(c);
            Some((before == Quote::Out && c == at).then_some(index))
        })
        .flatten()
        .collect();
    let starts = std::iter::once(0).chain(cuts.iter().map(|cut| cut + at.len_utf8()));
    let ends = cuts.iter().copied().chain(std::iter::once(text.len()));
    starts
        .zip(ends)
        .filter_map(|(start, end)| text.get(start..end))
        .map(str::trim)
        .filter(|piece| !piece.is_empty())
        .collect()
}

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
//! - with nothing known ([`Trusted::Topmost`]), the topmost field, whatever it names.
//!
//! Every other field is ignored whatever it says: a `dkim=pass` further down counts for nothing.

use crate::wire::{CR_BYTE, LF_BYTE};
use crate::{Error, ErrorKind, Limits};
use mail_parser::{Header, HeaderForm, HeaderName, Headers};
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
    /// The provider that received the mail is not known, so only the topmost field is read.
    Topmost,
    /// The receiving provider's domains: an authserv-id is theirs when it is one of these or a
    /// name under one of them, compared by whole labels and without regard to case
    /// (`mx.example.com` is under `example.com`; `evil-example.com` is not). Build it with
    /// [`Trusted::authserv_ids`].
    AuthservIds(Vec<String>),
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
        Trusted::AuthservIds(
            domains
                .into_iter()
                .map(|domain| {
                    domain
                        .as_ref()
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .collect(),
        )
    }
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
    /// Who wrote it: the field's authserv-id, lower case. `None` when the field starts with a
    /// result rather than a name, which only [`Trusted::Topmost`] accepts.
    pub authserv_id: Option<String>,
    /// SPF (RFC 7208).
    pub spf: Option<Resinfo>,
    /// With several signatures, a passing one if there is one, else the first: the one to name.
    pub dkim: Option<Resinfo>,
    /// Every DKIM result the field gives, in its order. Whether a pass vouches for the sender
    /// depends on whose domain signed, which [`Self::dkim`] alone cannot say when a mailing
    /// service signed as itself beside the sender's own signature.
    pub dkim_results: Vec<Resinfo>,
    /// DMARC (RFC 7489).
    pub dmarc: Option<Resinfo>,
    /// The domain of the message's `From`, lower case, from the same bytes the field was read
    /// in: what a result's domain must match (DMARC's alignment, RFC 7489 §3.1) to speak for the
    /// sender shown. `None` when `From` is missing or names more than one address.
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
        let field = headers
            .all(HeaderName::AuthenticationResults)
            .take(limits.max_auth_fields())
            .map(|header: Header<'_>| unfold(&String::from_utf8_lossy(header.raw_value())))
            .find(|field| match trusted {
                Trusted::Topmost => true,
                Trusted::AuthservIds(domains) => authserv_id(field).is_some_and(|id| {
                    domains
                        .iter()
                        .any(|domain| under(&id, &domain.to_ascii_lowercase()))
                }),
            })?;
        results(&field).map(|out| AuthenticationResults {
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
}

/// The domain of the one address in the last `From`, read from its raw bytes.
fn from_domain(headers: Headers<'_>) -> Option<String> {
    let parsed = headers
        .get(HeaderName::From)?
        .parse_as(HeaderForm::Addresses);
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

/// The field's authserv-id, lower case, or `None` when it has none: it opens with a result.
fn authserv_id(field: &str) -> Option<String> {
    let bare = tighten(&strip_comments(field));
    let word = split_outside_quotes(&bare, ';')
        .first()
        .copied()?
        .split_whitespace()
        .next()?;
    (!word.contains('=')).then(|| unquote(word).to_ascii_lowercase())
}

/// Read one field. `None` when it is not a field this reader understands: an authres-version
/// other than 1 (§2.2 has a reader ignore a version it does not know), or nothing parseable.
fn results(field: &str) -> Option<AuthenticationResults> {
    let bare = tighten(&strip_comments(field));
    let parts = split_outside_quotes(&bare, ';');
    let (head, rest) = parts.split_first()?;
    let mut words = head.split_whitespace();
    let first = words.next()?;
    // With no authserv-id the first part is already a result; with one, a version after it must
    // be 1.
    let (authserv_id, leading) = if first.contains('=') {
        (None, Some(*head))
    } else if words.next().is_some_and(|version| version.trim() != "1") {
        return None;
    } else {
        (Some(unquote(first).to_ascii_lowercase()), None)
    };
    let infos: Vec<(Method, Resinfo)> = leading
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
            .filter(move |(kind, _)| *kind == method)
            .map(|(_, check)| check.clone())
    };
    Some(AuthenticationResults {
        authserv_id,
        spf: of(Method::Spf).fold(None, better),
        dkim: of(Method::Dkim).fold(None, better),
        dkim_results: of(Method::Dkim).collect(),
        dmarc: of(Method::Dmarc).fold(None, better),
        from_domain: None,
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
fn resinfo(part: &str) -> Option<(Method, Resinfo)> {
    let (method, result, rest) = method_spec(part)?;
    let props = properties(rest);
    let prop = |name: &str| {
        props
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| domain_of(value))
    };
    let kind: Method = method.parse().ok()?;
    let domain = kind.domain_properties().iter().find_map(|name| prop(name));
    Some((
        kind,
        Resinfo {
            result,
            domain: domain.filter(|d| !d.is_empty()),
        },
    ))
}

/// `method [/ version] = result`, lower case, and what follows it.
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

/// [`tighten`]'s scan: where it is in quotes, whether the last character kept was a `=` or `/`
/// (so the spaces after it go), and the text so far.
struct Tight {
    quote: Quote,
    joined: bool,
    out: String,
}

/// `tight` with `c` read: a `=` or `/` outside quotes takes the spaces before it back out, and
/// spaces after it are not kept.
fn tighten_step(tight: Tight, c: char) -> Tight {
    let Tight {
        quote,
        joined,
        mut out,
    } = tight;
    let outside = quote == Quote::Out;
    let quote = quote.after(c);
    match c {
        '=' | '/' if outside => {
            out.truncate(out.trim_end_matches(' ').len());
            out.push(c);
            Tight {
                quote,
                joined: true,
                out,
            }
        }
        ' ' if outside && joined => Tight { quote, joined, out },
        _ => {
            out.push(c);
            Tight {
                quote,
                joined: false,
                out,
            }
        }
    }
}

/// `text` with the space around each `=` and `/` outside quoted strings taken out, so
/// `dkim = pass header.d = example.com` reads as `dkim=pass header.d=example.com`: the grammar
/// allows folding whitespace on both sides of either.
fn tighten(text: &str) -> String {
    text.chars()
        .fold(
            Tight {
                quote: Quote::Out,
                joined: false,
                out: String::with_capacity(text.len()),
            },
            tighten_step,
        )
        .out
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

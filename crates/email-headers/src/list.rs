//! What a list message says about leaving the list: `List-Unsubscribe` (RFC 2369),
//! `List-Unsubscribe-Post` (RFC 8058) and `List-Id` (RFC 2919); and about writing to it,
//! `List-Post` (RFC 2369), which a reply to the list is addressed to.
//!
//! Pure: this reads the headers of a message the caller has parsed with
//! [`mail_parser::MessageParser`], and says what could be done. Doing it, an HTTPS `POST` or a message
//! queued for sending, belongs to the caller. A link that is only a web
//! page is reported here and never fetched anywhere: a `GET` on an unsubscribe link is exactly
//! what a mail scanner does by accident, and exactly what a sender can use to confirm that an
//! address is read.
//!
//! Every field is read through [`Header::raw_value`], the bytes as written, so the
//! [`HeaderForm`] the caller's parser was configured to give these fields changes nothing; one
//! set to [`HeaderForm::Ignore`] keeps the header with an empty parsed value, and it is read all
//! the same.

use crate::header::value_text;
use crate::mailto::ListMailto;
use crate::wire::{HTTP, HTTPS, MAILTO};
use crate::{HttpsUrl, Limits};
use http::Uri;
use mail_parser::{Header, HeaderForm, HeaderName, Headers};
use std::str::FromStr;

/// Everything a message's list headers say.
///
/// ```
/// use email_headers::mail_parser::MessageParser;
/// use email_headers::{Limits, ListHeaders, Unsubscribe};
///
/// let raw = b"List-Id: News <news.example.test>\r\n\
///             List-Unsubscribe: <https://example.test/u/1>, <mailto:leave@example.test>\r\n\
///             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nbody";
/// let message = MessageParser::new().parse(raw).unwrap();
/// let list = ListHeaders::from_headers(message.root().headers(), &Limits::default());
/// assert_eq!(list.list_id.as_ref().unwrap().id, "news.example.test");
/// assert!(matches!(list.preferred(), Some(Unsubscribe::OneClick { .. })));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct ListHeaders {
    /// `List-Id`, when the message names the list it came through.
    pub list_id: Option<ListId>,
    /// The ways out this message offers, in the order its `List-Unsubscribe` gave them.
    /// Empty when it offers none that can be used.
    pub unsubscribe: Vec<Unsubscribe>,
    /// Where a message to the whole list goes: the one addr-spec of `List-Post`'s first usable
    /// `mailto:`, a link that names exactly one address (one that names several is not usable).
    /// `None` when the message has none, or says `NO` (RFC 2369 §3.4, a list nobody posts to).
    pub post_to: Option<String>,
}

/// `List-Id: Description <list.example.test>`
/// ([RFC 2919 §2](https://www.rfc-editor.org/rfc/rfc2919#section-2)). With several `List-Id`
/// fields the first is read. The id is a dot-atom (RFC 5322 `atext` and dots, no white space
/// inside) or there is no `ListId`; the description has its control characters removed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ListId {
    /// The phrase before the id, decoded. `None` when the sender gave only the id.
    pub description: Option<String>,
    /// The id itself, without its angle brackets.
    pub id: String,
}

impl ListId {
    /// A list id with the phrase before it, if any.
    #[must_use]
    pub fn new(description: Option<String>, id: impl Into<String>) -> ListId {
        ListId {
            description,
            id: id.into(),
        }
    }
}

/// One way to leave a list ([RFC 2369 §3.2](https://www.rfc-editor.org/rfc/rfc2369#section-3.2),
/// [RFC 8058](https://www.rfc-editor.org/rfc/rfc8058)).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unsubscribe {
    /// RFC 8058: an HTTPS `POST` of `List-Unsubscribe=One-Click` to `url` does it, with no page
    /// to visit and nothing to confirm.
    ///
    /// Only offered when the message has exactly one `List-Unsubscribe` field, holding exactly
    /// one `https:` URI, and exactly one `List-Unsubscribe-Post` field whose value is exactly
    /// `List-Unsubscribe=One-Click` ([`ONE_CLICK`]). With a second field of either name, a second
    /// `https:` URI, or any other value, the `https:` URIs are [`Unsubscribe::Web`] pages:
    /// which field a sender, a relay or the list meant cannot be known.
    ///
    /// **The `POST` is safe only after the caller has checked that a valid DKIM signature
    /// covers both fields** (RFC 8058 §3.1 requires the sender to sign `List-Unsubscribe` and
    /// `List-Unsubscribe-Post`; §3.2 has the receiver verify it before acting). Without that,
    /// anyone who can put a header in front of the message chooses where your `POST` goes.
    /// DKIM verification is not in this crate: [`AuthenticationResults`]' `dkim_results` says
    /// which signature the receiving server verified and whose domain it was, but whether the
    /// signature's `h=` list covers these two fields is the caller's to check against the
    /// signature itself. The request (RFC 8058 §3.2) carries no cookies, follows no redirects
    /// and sends no credentials; `url` has none in it, and the caller's client must add none.
    ///
    /// [`AuthenticationResults`]: crate::AuthenticationResults
    OneClick {
        /// Where the `POST` goes.
        url: HttpsUrl,
    },
    /// A message to send. The list's software reads it and takes the sender off. It names
    /// exactly one address, and its `cc` and `bcc` are dropped: the link is still offered, as a
    /// message to the list's address alone. Leaving a list is a message to the list's software,
    /// and a copy to someone else is not part of it. A link that names a second recipient
    /// (in its path or in `to=`) is not offered at all.
    Mailto(ListMailto),
    /// A page the person may open themselves. Shown, never fetched: see the module docs. Its
    /// URL has no credentials in it.
    Web {
        /// The page, as the header gives it.
        url: String,
    },
}

impl ListHeaders {
    /// The way out to take, when there is a choice: one-click, then a message, then a page.
    ///
    /// One-click first because it is the only one that is finished when it returns. A message
    /// is next because it is still done by the program, where a page needs the person.
    #[must_use]
    pub fn preferred(&self) -> Option<&Unsubscribe> {
        let rank = |method: &Unsubscribe| match method {
            Unsubscribe::OneClick { .. } => 0,
            Unsubscribe::Mailto(_) => 1,
            Unsubscribe::Web { .. } => 2,
        };
        // `min_by_key` keeps the first of equals, so header order breaks ties.
        self.unsubscribe.iter().min_by_key(|method| rank(method))
    }
}

/// The value [RFC 8058 §3.1](https://www.rfc-editor.org/rfc/rfc8058#section-3.1) requires of
/// `List-Unsubscribe-Post`, and the body the `POST` carries.
pub const ONE_CLICK: &str = "List-Unsubscribe=One-Click";

impl ListHeaders {
    /// Read the list headers of a parsed message's `headers`, with the bounds in `limits`: at
    /// most [`Limits::max_uris`] URIs of each header name, none longer than [`Limits::max_uri`].
    ///
    /// Never fails. A message with no list headers, or with ones that are malformed, has no way
    /// out to offer, which is an empty [`ListHeaders`] rather than an error.
    ///
    /// The URIs of `List-Unsubscribe` are counted together over all its fields: past
    /// [`Limits::max_uris`] the rest are ignored. `List-Post` is bounded the same way, over all
    /// its fields.
    ///
    /// ```
    /// use email_headers::mail_parser::MessageParser;
    /// use email_headers::{Limits, ListHeaders, Unsubscribe};
    ///
    /// // Without `List-Unsubscribe-Post`, an `https:` link is only a page.
    /// let raw = b"List-Unsubscribe: <https://example.test/u/1>\r\n\r\nbody";
    /// let message = MessageParser::new().parse(raw).unwrap();
    /// let list = ListHeaders::from_headers(message.root().headers(), &Limits::default());
    /// assert!(matches!(list.preferred(), Some(Unsubscribe::Web { .. })));
    /// ```
    #[must_use]
    pub fn from_headers(headers: Headers<'_>, limits: &Limits) -> ListHeaders {
        let values = |name: HeaderName<'static>| -> Vec<String> {
            headers
                .all(name)
                .map(|header: Header<'_>| value_text(header.raw_value()))
                .collect()
        };
        // The URI lists are read as written. RFC 2369 gives them no encoded words (RFC 2047 §5
        // allows those only in text and phrases), and decoding them would let a word that
        // decodes to `<` or `>` write a URI the sender never put in angle brackets.
        let unsubscribe_fields = values(HeaderName::ListUnsubscribe);
        // One more than the limit is read, to know whether a URI was cut off.
        let all: Vec<String> = unsubscribe_fields
            .iter()
            .flat_map(|value| uris_of(value, limits, limits.max_uris().saturating_add(1)))
            .take(limits.max_uris().saturating_add(1))
            .collect();
        let cut_off = all.len() > limits.max_uris();
        let uris: Vec<String> = all.into_iter().take(limits.max_uris()).collect();
        let one_click = !cut_off
            && matches!(unsubscribe_fields.as_slice(), [_])
            && matches!(
                values(HeaderName::ListUnsubscribePost).as_slice(),
                [post] if post == ONE_CLICK
            )
            && uris.iter().filter(|uri| is_https(uri)).count() == 1;
        ListHeaders {
            list_id: headers
                .all(HeaderName::ListId)
                .next()
                .and_then(|header| list_id(&phrase(header.raw_value()))),
            unsubscribe: methods(&uris, one_click, limits),
            post_to: values(HeaderName::ListPost)
                .iter()
                .scan(limits.max_uris(), |budget, value| {
                    let uris = uris_of(value, limits, *budget);
                    *budget -= uris.len();
                    Some(uris)
                })
                .find_map(|uris| posts_to(&uris, limits)),
        }
    }
}

/// A `List-Id` field's value (the bytes after the colon) with its RFC 2047 encoded words
/// decoded: the description before the id is a phrase, which is where encoded words belong.
fn phrase(value: &[u8]) -> String {
    let parsed = HeaderForm::Text.parse(value);
    parsed
        .value()
        .as_text()
        .map_or_else(|| value_text(value), str::to_owned)
}

/// The address one `List-Post` value posts to: that of the first `mailto:` among its `uris` that
/// names exactly one, since the URIs are alternatives (RFC 2369 §3.4), its `cc` and `bcc`
/// dropped for the reason [`Unsubscribe::Mailto`] drops them. `NO` has no URI and so none.
fn posts_to(uris: &[String], limits: &Limits) -> Option<String> {
    uris.iter().find_map(|uri| {
        let (scheme, rest) = uri.split_once(':')?;
        if !scheme.eq_ignore_ascii_case(MAILTO) {
            return None;
        }
        ListMailto::after_scheme(rest, limits).map(|mail| mail.address)
    })
}

/// `items` without any that repeats an earlier one, as `same` says.
fn distinct<T>(items: impl IntoIterator<Item = T>, same: impl Fn(&T, &T) -> bool) -> Vec<T> {
    items.into_iter().fold(Vec::new(), |mut kept, item| {
        if !kept.iter().any(|had| same(had, &item)) {
            kept.push(item);
        }
        kept
    })
}

/// The methods `uris` offer, in order, duplicates removed.
///
/// With `one_click` (see [`Unsubscribe::OneClick`]) the one `https:` URI is the one-click
/// target; otherwise every web link is a page.
fn methods(uris: &[String], one_click: bool, limits: &Limits) -> Vec<Unsubscribe> {
    distinct(
        uris.iter()
            .filter_map(|uri| method_of(uri, one_click, limits)),
        |had, method| had == method,
    )
}

/// Whether `uri` has the `https:` scheme, usable or not.
fn is_https(uri: &str) -> bool {
    uri.split_once(':')
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(HTTPS))
}

/// What one URI offers.
fn method_of(uri: &str, one_click: bool, limits: &Limits) -> Option<Unsubscribe> {
    let (scheme, rest) = uri.split_once(':')?;
    match scheme.to_ascii_lowercase().as_str() {
        MAILTO => ListMailto::after_scheme(rest, limits).map(Unsubscribe::Mailto),
        HTTPS if one_click => HttpsUrl::parse(uri, limits)
            .map(|url| Unsubscribe::OneClick { url })
            .ok()
            .or_else(|| web(uri)),
        HTTPS | HTTP => web(uri),
        // `ftp:`, `javascript:`, `data:`, and anything else nobody should act on.
        _ => None,
    }
}

/// A page: an `http:` or `https:` URI with a host and no credentials.
fn web(uri: &str) -> Option<Unsubscribe> {
    let parsed = Uri::from_str(uri).ok()?;
    let http = parsed
        .scheme_str()
        .is_some_and(|scheme| [HTTP, HTTPS].iter().any(|s| scheme.eq_ignore_ascii_case(s)));
    let host = parsed.host().is_some_and(|host| !host.is_empty());
    let credentials = parsed
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'));
    (http && host && !credentials).then(|| Unsubscribe::Web {
        url: uri.to_owned(),
    })
}

/// The URIs in one `List-Unsubscribe` (or `List-Post`) value, in order.
///
/// RFC 2369 puts each in angle brackets and says whitespace inside them is to be ignored, which
/// is what lets a long URL be folded. Text outside the brackets is comment. A value with no
/// brackets at all is one bare URI (some senders write it so), never a list: a comma is a
/// character of a URI, and reading it as a separator would let text after it name another.
///
/// At most `cap` are read, and one longer than [`Limits::max_uri`] is skipped, so the work and
/// the memory do not grow with a hostile header.
fn uris_of(value: &str, limits: &Limits, cap: usize) -> Vec<String> {
    let strip = |text: &str| -> String { text.chars().filter(|c| !c.is_whitespace()).collect() };
    let keep = |uri: &String| !uri.is_empty() && uri.len() <= limits.max_uri();
    if !value.contains('<') {
        return Some(strip(value))
            .filter(keep)
            .into_iter()
            .take(cap)
            .collect();
    }
    std::iter::successors(bracketed(value), |&(_, tail)| bracketed(tail))
        .map(|(inside, _)| strip(inside))
        .filter(keep)
        .take(cap)
        .collect()
}

/// The first `<…>` in `text`: what is inside, and what follows. `None` when there is none, or
/// it is never closed.
fn bracketed(text: &str) -> Option<(&str, &str)> {
    let (_, after) = text.split_once('<')?;
    after.split_once('>')
}

/// `Description <id>` (RFC 2919 §2). The id is required, and is a dot-atom; the description is
/// not, and has its control characters taken out (an encoded word can decode to a line break).
fn list_id(value: &str) -> Option<ListId> {
    let (before, after_open) = value.rsplit_once('<')?;
    let (inside, _) = after_open.split_once('>')?;
    let id = inside.trim();
    if !dot_atom(id) {
        return None;
    }
    let description: String = before.chars().filter(|c| !c.is_control()).collect();
    let description = description.trim().trim_matches('"').trim().to_owned();
    Some(ListId {
        description: (!description.is_empty()).then_some(description),
        id: id.to_owned(),
    })
}

/// RFC 5322 §3.2.3's dot-atom-text: `atext` characters in runs separated by single dots.
fn dot_atom(text: &str) -> bool {
    !text.is_empty()
        && text.split('.').all(|run| {
            !run.is_empty()
                && run
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c))
        })
}

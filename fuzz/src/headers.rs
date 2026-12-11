//! `email-headers`: the readers of a parsed header block, and the functions of bytes and text.

use email_headers::mail_parser::{HeaderForm, HeaderName, MessageParser};
use email_headers::{
    AuthResult, AuthenticationResults, ErrorKind, HttpsUrl, Limit, Limits, ListHeaders, ListMailto,
    MailtoUri, ReceiptRequest, Trusted, Unsubscribe, date, decode_headers,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The limits every reader is run with: the defaults, and bounds small enough for a fuzzer to
/// reach.
fn limits() -> [Limits; 2] {
    [
        Limits::default(),
        Limits::default()
            .with_max_headers(64)
            .with_max_uris(2)
            .with_max_uri(48)
            .with_max_recipients(2)
            .with_max_auth_fields(2)
            .with_max_notify_to(1)
            .with_max_charset_probe(16),
    ]
}

/// What the three readers of a parsed message say, to compare across parser configurations.
type Readings = (
    [Option<AuthenticationResults>; 3],
    ListHeaders,
    Option<ReceiptRequest>,
);

/// The three `Trusted` modes: the topmost field believed unverified, the fields of a named
/// provider's domains, and its exact authserv-ids.
fn trusted() -> [Trusted; 3] {
    [
        Trusted::Unverified,
        Trusted::authserv_ids(["example.test", "Mx.Example.COM."]),
        Trusted::exact_authserv_ids(["mx.example.test", "MX.Example.COM"]),
    ]
}

fn read(parser: &MessageParser, data: &[u8], limits: &Limits) -> Option<Readings> {
    let message = parser.parse(data)?;
    let root = message.root();
    let [unverified, under, exact] = trusted();
    Some((
        [
            AuthenticationResults::from_headers(root.headers(), &unverified, limits),
            AuthenticationResults::from_headers(root.headers(), &under, limits),
            AuthenticationResults::from_headers(root.headers(), &exact, limits),
        ],
        ListHeaders::from_headers(root.headers(), limits),
        ReceiptRequest::from_message(root, limits),
    ))
}

/// A parser that parses every field the readers look at in `form`, which the readers say cannot
/// change what they read.
fn parser_with(form: HeaderForm) -> MessageParser {
    [
        HeaderName::AuthenticationResults,
        HeaderName::ListUnsubscribe,
        HeaderName::ListUnsubscribePost,
        HeaderName::ListPost,
        HeaderName::ListId,
        HeaderName::From,
        HeaderName::ReturnPath,
        HeaderName::DispositionNotificationTo,
    ]
    .into_iter()
    .fold(MessageParser::new(), |parser, name| {
        parser.header(name, form)
    })
}

/// A whole message through `AuthenticationResults`, `ListHeaders` and `ReceiptRequest`, in both
/// `Trusted` modes, with the default limits and small ones.
///
/// Asserts the bounds of `Limits` on what comes back, and that the header form the caller's
/// parser gives a field does not change the answer (the crate reads each field's raw bytes).
pub fn headers_message(data: &[u8]) {
    let parser = MessageParser::new();
    for limits in limits() {
        let Some(readings) = read(&parser, data, &limits) else {
            continue;
        };
        let (auth, list, receipt) = &readings;
        for found in auth.iter().flatten() {
            check_authentication_results(found);
        }
        check_list(list, &limits, &field_counts(&parser, data));
        if let Some(ask) = receipt {
            check_receipt(ask, &limits);
        }
        for form in [HeaderForm::Text, HeaderForm::Raw, HeaderForm::Ignore] {
            if let Some(again) = read(&parser_with(form), data, &limits) {
                assert_eq!(
                    again, readings,
                    "reading under {form:?} differs from the default"
                );
            }
        }
    }
}

/// How many `List-Unsubscribe` and `List-Unsubscribe-Post` fields the message has.
fn field_counts(parser: &MessageParser, data: &[u8]) -> (usize, usize) {
    parser.parse(data).map_or((0, 0), |message| {
        let headers = message.root().headers();
        (
            headers.all(HeaderName::ListUnsubscribe).count(),
            headers.all(HeaderName::ListUnsubscribePost).count(),
        )
    })
}

fn has_upper(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_uppercase())
}

fn check_authentication_results(found: &AuthenticationResults) {
    // "Who wrote it: the field's authserv-id, lower case." "The domain ... lower case."
    for text in [&found.authserv_id, &found.from_domain]
        .into_iter()
        .flatten()
    {
        assert!(!has_upper(text), "not lower case: {text:?}");
    }
    let results = [&found.spf, &found.dmarc]
        .into_iter()
        .flatten()
        .chain(&found.dkim_results);
    for result in results {
        for domain in result.domain.iter() {
            assert!(!has_upper(domain), "not lower case: {domain:?}");
        }
    }
    // "With several signatures, a passing one if there is one, else the first."
    assert_eq!(found.dkim.is_some(), !found.dkim_results.is_empty());
    if found
        .dkim_results
        .iter()
        .any(|r| r.result == AuthResult::Pass)
    {
        assert_eq!(
            found.dkim.as_ref().map(|r| r.result),
            Some(AuthResult::Pass)
        );
    }
    if let Some(dkim) = &found.dkim {
        assert!(found.dkim_results.contains(dkim));
    }
    // DMARC alignment: a pass for a domain is a pass for that domain in any case.
    match found
        .dmarc
        .as_ref()
        .and_then(|d| d.domain.as_ref().map(|n| (d, n)))
    {
        Some((dmarc, domain)) if dmarc.result == AuthResult::Pass => {
            assert!(found.dmarc_passed_for(domain));
            assert!(found.dmarc_passed_for(&domain.to_ascii_uppercase()));
            assert!(!found.dmarc_passed_for(&format!("x{domain}")));
        }
        _ => assert!(!found.dmarc_passed_for("other.invalid")),
    }
}

fn check_list(
    list: &ListHeaders,
    limits: &Limits,
    (unsubscribe_fields, post_fields): &(usize, usize),
) {
    assert!(
        list.unsubscribe.len() <= limits.max_uris(),
        "{} unsubscribe methods past max_uris",
        list.unsubscribe.len()
    );
    let mut one_click = 0;
    let mut https_pages = 0;
    for method in &list.unsubscribe {
        match method {
            Unsubscribe::OneClick { url } => {
                one_click += 1;
                check_https_url(url, limits);
            }
            Unsubscribe::Mailto(mailto) => check_list_mailto(mailto, limits),
            Unsubscribe::Web { url } => {
                assert!(url.len() <= limits.max_uri(), "{url:?}");
                let lower = url.to_ascii_lowercase();
                assert!(
                    lower.starts_with("http://") || lower.starts_with("https://"),
                    "{url:?}"
                );
                https_pages += usize::from(lower.starts_with("https://"));
            }
            _ => {}
        }
    }
    // One-click only when the message has exactly one `List-Unsubscribe` field, one `https:`
    // URI in it and exactly one `List-Unsubscribe-Post` field: nothing is granted on ambiguity.
    assert!(one_click <= 1, "{one_click} one-click targets");
    if one_click == 1 {
        assert_eq!(
            *unsubscribe_fields, 1,
            "one-click with {unsubscribe_fields} List-Unsubscribe fields"
        );
        assert_eq!(
            *post_fields, 1,
            "one-click with {post_fields} List-Unsubscribe-Post fields"
        );
        assert_eq!(https_pages, 0, "one-click beside another https link");
    }
    // `preferred` is one of the methods, and one-click wins when it is there.
    match list.preferred() {
        Some(preferred) => {
            assert!(list.unsubscribe.contains(preferred));
            if one_click == 1 {
                assert!(matches!(preferred, Unsubscribe::OneClick { .. }));
            }
        }
        None => assert!(list.unsubscribe.is_empty()),
    }
    // `List-Post` is the one addr-spec of a link that names exactly one address.
    if let Some(address) = &list.post_to {
        check_address(address);
    }
}

/// A list mailto names one plausible address; its subject is one line and its body has `\n`
/// line breaks.
fn check_list_mailto(mailto: &ListMailto, limits: &Limits) {
    check_address(&mailto.address);
    assert!(mailto.address.len() <= limits.max_uri(), "{mailto:?}");
    assert!(
        !mailto.subject.contains(['\r', '\n']),
        "{:?}",
        mailto.subject
    );
    assert!(!mailto.body.contains('\r'), "{:?}", mailto.body);
    // As the general mailto it converts to: one recipient, nothing else.
    let general: MailtoUri = mailto.clone().into();
    assert_eq!(general.to, std::slice::from_ref(&mailto.address));
    assert!(general.cc.is_empty() && general.bcc.is_empty());
}

fn check_receipt(ask: &ReceiptRequest, limits: &Limits) {
    assert!(
        !ask.notify_to.is_empty() && ask.notify_to.len() <= limits.max_notify_to(),
        "{} receipt addresses, max_notify_to {}",
        ask.notify_to.len(),
        limits.max_notify_to()
    );
    for (at, mailbox) in ask.notify_to.iter().enumerate() {
        // "The addr-spec: `local@domain`, with no control character in it", and distinct.
        assert!(mailbox.address.contains('@'), "{mailbox:?}");
        assert!(
            !mailbox.address.chars().any(char::is_control),
            "{mailbox:?}"
        );
        assert!(
            ask.notify_to
                .iter()
                .skip(at + 1)
                .all(|other| !other.address.eq_ignore_ascii_case(&mailbox.address)),
            "{:?} twice",
            mailbox.address
        );
    }
}

/// "`mailto:` addresses are checked for injection": no whitespace, control character or one of
/// `< > , ;` in a kept address.
fn check_address(address: &str) {
    assert!(address.contains('@'), "not an addr-spec: {address:?}");
    assert!(
        !address
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>,;".contains(c)),
        "an address that could write a second header: {address:?}"
    );
}

fn check_mailto(mailto: &MailtoUri, limits: &Limits) {
    let recipients = mailto.to.len() + mailto.cc.len() + mailto.bcc.len();
    assert!(recipients <= limits.max_recipients(), "{mailto:?}");
    mailto
        .to
        .iter()
        .chain(&mailto.cc)
        .chain(&mailto.bcc)
        .for_each(|address| check_address(address));
    // "One line": a subject is one header. "Line breaks as `\n`".
    assert!(
        !mailto.subject.contains(['\r', '\n']),
        "{:?}",
        mailto.subject
    );
    assert!(!mailto.body.contains('\r'), "{:?}", mailto.body);
}

fn check_https_url(url: &HttpsUrl, limits: &Limits) {
    assert!(url.as_str().len() <= limits.max_uri(), "{url}");
    let uri = url.as_uri();
    assert!(
        uri.scheme_str()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https")),
        "{url}"
    );
    assert!(uri.host().is_some_and(|host| !host.is_empty()), "{url}");
    assert!(
        uri.authority()
            .is_some_and(|authority| !authority.as_str().contains('@')),
        "credentials in {url}"
    );
}

/// The instant the `Date` tests stamp: the crate's own doc example, 1 790 000 000 seconds.
const STAMPED: &str = "Mon, 21 Sep 2026 14:13:20 +0000";

/// Bytes and text through `decode_headers`, `MailtoUri::parse`, `HttpsUrl::parse` and
/// `date::replace`.
///
/// Asserts the documented bound on the repaired copy (three bytes of UTF-8 for one of input),
/// that text which is already UTF-8 is left alone, that a refused link names the limit it went
/// past, and that a replaced `Date` is there and keeps the message a redirect or not.
pub fn headers_bytes(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for limits in limits() {
        check_decode_headers(data, &limits);
        // The whole text as one link, and each line of it as one: a corpus file can hold many.
        std::iter::once(&*text)
            .chain(text.lines())
            .for_each(|link| check_links(link, &limits));
    }
    check_date(data);
}

fn check_decode_headers(data: &[u8], limits: &Limits) {
    let repaired = decode_headers(data, limits);
    if std::str::from_utf8(data).is_ok() {
        assert!(repaired.is_none(), "UTF-8 input was rewritten");
    }
    let Some(repaired) = repaired else {
        return;
    };
    // "a legacy charset can take up to three bytes of UTF-8 for one byte of input".
    assert!(
        repaired.len() <= data.len().saturating_mul(3),
        "{} bytes from {}",
        repaired.len(),
        data.len()
    );
    // A header block read in full has no field left that is not UTF-8, so a second repair has
    // nothing to do. (A block longer than `max_headers` is carried over unrepaired past it.)
    if data.len() <= limits.max_headers() {
        assert!(
            decode_headers(&repaired, limits).is_none(),
            "a repaired message is repaired again"
        );
    }
}

fn check_links(link: &str, limits: &Limits) {
    match MailtoUri::parse(link, limits) {
        Ok(mailto) => {
            assert!(link.len() <= limits.max_uri());
            check_mailto(&mailto, limits);
        }
        Err(error) => {
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::NotMailto | ErrorKind::LimitExceeded(Limit::Uri | Limit::Recipients)
                ),
                "{error}"
            );
            if link.len() > limits.max_uri() {
                assert_eq!(error.kind(), ErrorKind::LimitExceeded(Limit::Uri));
            }
        }
    }
    match HttpsUrl::parse(link, limits) {
        Ok(url) => {
            assert_eq!(url.as_str(), link);
            check_https_url(&url, limits);
        }
        Err(error) => {
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::NotHttpsUrl | ErrorKind::LimitExceeded(Limit::Uri)
                ),
                "{error}"
            );
            if link.len() > limits.max_uri() {
                assert_eq!(error.kind(), ErrorKind::LimitExceeded(Limit::Uri));
            }
        }
    }
}

fn check_date(message: &[u8]) {
    let stamp = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let out = date::replace(message, stamp);
    assert_eq!(
        date::is_resent(&out),
        date::is_resent(message),
        "replacing the date changed whether the message is a redirect"
    );
    assert!(
        out.windows(STAMPED.len()).any(|w| w == STAMPED.as_bytes()),
        "the new date is not in the message"
    );
    // Clamped, never wrong: instants before 1970 and past year 9999 are only checked for not
    // panicking (not every platform holds them).
    [
        UNIX_EPOCH.checked_sub(Duration::from_secs(1)),
        UNIX_EPOCH.checked_add(Duration::from_secs(1 << 50)),
        UNIX_EPOCH.checked_add(Duration::from_secs(253_402_300_800)),
    ]
    .into_iter()
    .flatten()
    .for_each(|at: SystemTime| {
        std::hint::black_box(date::replace(message, at));
    });
}

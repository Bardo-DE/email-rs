//! `List-Unsubscribe` and `List-Unsubscribe-Post`, read from whole messages.
//!
//! Each case is the header block of a message and the methods it should offer. The message is
//! otherwise ordinary, because the parser is handed whole messages in use too.

use email_headers::mail_parser::{HeaderForm, HeaderName, MessageParser};
use email_headers::{HttpsUrl, Limits, ListHeaders, ListId, ListMailto, Unsubscribe};

/// What the default parser's view of `raw` says about the list; nothing when nothing parses.
fn from_message(raw: &[u8]) -> ListHeaders {
    from_message_with(raw, &Limits::default())
}

fn from_message_with(raw: &[u8], limits: &Limits) -> ListHeaders {
    MessageParser::new()
        .parse(raw)
        .map(|message| ListHeaders::from_headers(message.root().headers(), limits))
        .unwrap_or_default()
}

fn message(headers: &str) -> Vec<u8> {
    format!(
        "From: news@example.test\r\nTo: me@example.test\r\nSubject: news\r\n{headers}\r\nbody\r\n"
    )
    .into_bytes()
}

fn one_click(url: &str) -> Unsubscribe {
    Unsubscribe::OneClick {
        url: url.parse::<HttpsUrl>().expect("a usable https url"),
    }
}

fn web(url: &str) -> Unsubscribe {
    Unsubscribe::Web {
        url: url.to_owned(),
    }
}

fn mailto(address: &str, subject: &str, body: &str) -> Unsubscribe {
    // `cc` and `bcc` are never part of a list's way out.
    let mut mail = ListMailto::default();
    mail.address = address.to_owned();
    mail.subject = subject.to_owned();
    mail.body = body.to_owned();
    Unsubscribe::Mailto(mail)
}

#[test]
fn each_header_offers_the_methods_it_names() {
    let cases: Vec<(&str, &str, Vec<Unsubscribe>)> = vec![
        (
            "a mailto and an https link, with one-click",
            "List-Unsubscribe: <mailto:leave@example.test?subject=unsubscribe>, \
             <https://example.test/u/abc>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![
                mailto("leave@example.test", "unsubscribe", ""),
                one_click("https://example.test/u/abc"),
            ],
        ),
        (
            "the same without the Post header is a page, not one-click",
            "List-Unsubscribe: <mailto:leave@example.test>, <https://example.test/u/abc>\r\n",
            vec![
                mailto("leave@example.test", "", ""),
                web("https://example.test/u/abc"),
            ],
        ),
        (
            "http only, even with the Post header, is never one-click",
            "List-Unsubscribe: <http://example.test/u/abc>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![web("http://example.test/u/abc")],
        ),
        (
            "a Post header with another value is not RFC 8058's",
            "List-Unsubscribe: <https://example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=Yes-Please\r\n",
            vec![web("https://example.test/u")],
        ),
        (
            "folded, with whitespace inside the brackets",
            "List-Unsubscribe:\r\n <https://example.test/u/\r\n  a-long-token>,\r\n\t<mailto:leave@example.test>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![
                one_click("https://example.test/u/a-long-token"),
                mailto("leave@example.test", "", ""),
            ],
        ),
        (
            // RFC 2369 URI lists carry no encoded words: the word is not decoded into a URI.
            "an RFC 2047 word is not a URI",
            "List-Unsubscribe: =?us-ascii?B?PG1haWx0bzpsZWF2ZUBleGFtcGxlLnRlc3Q+?=\r\n",
            vec![],
        ),
        (
            "several URIs keep their order; two https URIs are two pages, not one-click",
            "List-Unsubscribe: <https://a.example.test/1>, <mailto:x@example.test>, \
             <https://b.example.test/2>, <mailto:y@example.test>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![
                web("https://a.example.test/1"),
                mailto("x@example.test", "", ""),
                web("https://b.example.test/2"),
                mailto("y@example.test", "", ""),
            ],
        ),
        (
            "schemes nobody should act on are dropped",
            "List-Unsubscribe: <javascript:alert(1)>, <ftp://example.test/x>, <data:text/html,hi>\r\n",
            vec![],
        ),
        (
            "garbage offers nothing",
            "List-Unsubscribe: <<<>>>, <, >, <mailto:>, <https://>, <mailto:no-at-sign>\r\n",
            vec![],
        ),
        (
            "an unclosed bracket stops the list rather than swallowing the rest",
            "List-Unsubscribe: <mailto:leave@example.test>, <https://example.test/u\r\n",
            vec![mailto("leave@example.test", "", "")],
        ),
        (
            "a bare URI without brackets is one URI",
            "List-Unsubscribe: https://example.test/u\r\n",
            vec![web("https://example.test/u")],
        ),
        (
            "bare URIs without brackets are not a list: text after a comma names nothing",
            "List-Unsubscribe: mailto:leave@example.test, https://example.test/u\r\n",
            vec![],
        ),
        (
            "an https link carrying credentials is never a page either",
            "List-Unsubscribe: <https://user:pw@example.test/u>, <http://user@example.test/u>, <https://example.test@evil.test/u>\r\n",
            vec![],
        ),
        (
            "an https link carrying credentials is never posted to",
            "List-Unsubscribe: <https://user:pw@example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![],
        ),
        (
            "a repeated URI is offered once",
            "List-Unsubscribe: <mailto:leave@example.test>, <mailto:leave@example.test>\r\n",
            vec![mailto("leave@example.test", "", "")],
        ),
        ("no header at all", "", vec![]),
    ];
    for (name, headers, expected) in cases {
        let found = from_message(&message(headers));
        assert_eq!(found.unsubscribe, expected, "case: {name}");
    }
}

#[test]
fn a_mailto_is_read_the_way_rfc_6068_writes_it() {
    let cases: Vec<(&str, Option<Unsubscribe>)> = vec![
        (
            "mailto:leave@example.test?subject=Unsubscribe%20me&body=please%0D%0Anow",
            Some(mailto(
                "leave@example.test",
                "Unsubscribe me",
                "please\nnow",
            )),
        ),
        (
            // `+` is literal in a mailto, not a space: it is part of many list addresses.
            "mailto:list+unsubscribe@example.test?subject=a+b",
            Some(mailto("list+unsubscribe@example.test", "a+b", "")),
        ),
        (
            "mailto:?to=leave@example.test&SUBJECT=x",
            Some(mailto("leave@example.test", "x", "")),
        ),
        (
            // Two recipients is a message to more than the list: refused, not cut to the first.
            "mailto:a@example.test,b%40example.test?to=c@example.test",
            None,
        ),
        ("mailto:a@example.test?to=b@example.test", None),
        ("mailto:?to=a@example.test,b@example.test", None),
        ("mailto:a@example.test,not-an-address", None),
        (
            // The same address twice is one.
            "mailto:a@example.test?to=A@example.test",
            Some(mailto("a@example.test", "", "")),
        ),
        (
            // A copy to someone else is not part of leaving a list.
            "mailto:leave@example.test?cc=boss@example.test&bcc=eve@example.test",
            Some(mailto("leave@example.test", "", "")),
        ),
        (
            // An address that would become a second header is not an address.
            "mailto:leave@example.test%0D%0ABcc:eve@example.test",
            None,
        ),
        ("mailto:?subject=nobody", None),
    ];
    for (uri, expected) in cases {
        let found = from_message(&message(&format!("List-Unsubscribe: <{uri}>\r\n")));
        assert_eq!(
            found.unsubscribe.into_iter().next(),
            expected,
            "case: {uri}"
        );
    }
}

#[test]
fn one_click_is_preferred_then_mail_then_a_page() {
    let found = from_message(&message(
        "List-Unsubscribe: <http://example.test/page>, <mailto:leave@example.test>, \
         <https://example.test/post>\r\n\
         List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
    ));
    assert_eq!(
        found.preferred(),
        Some(&one_click("https://example.test/post"))
    );

    let found = from_message(&message(
        "List-Unsubscribe: <http://example.test/page>, <mailto:leave@example.test>\r\n",
    ));
    assert_eq!(
        found.preferred(),
        Some(&mailto("leave@example.test", "", ""))
    );

    let found = from_message(&message("List-Unsubscribe: <http://example.test/page>\r\n"));
    assert_eq!(found.preferred(), Some(&web("http://example.test/page")));

    assert_eq!(from_message(&message("")).preferred(), None);
}

#[test]
fn list_id_is_read_for_display() {
    // Headers, then the expected (description, id).
    type Case<'a> = (&'a str, Option<(Option<&'a str>, &'a str)>);
    let cases: &[Case] = &[
        (
            "List-Id: Weekly News <news.example.test>\r\n",
            Some((Some("Weekly News"), "news.example.test")),
        ),
        (
            "List-Id: \"Quoted Name\" <q.example.test>\r\n",
            Some((Some("Quoted Name"), "q.example.test")),
        ),
        (
            "List-Id: <bare.example.test>\r\n",
            Some((None, "bare.example.test")),
        ),
        (
            "List-Id: =?utf-8?q?Caf=C3=A9_list?= <cafe.example.test>\r\n",
            Some((Some("Café list"), "cafe.example.test")),
        ),
        ("List-Id: no brackets here\r\n", None),
        // The id is a dot-atom: no white space inside, no angle bracket, no empty label.
        ("List-Id: <a b.example.test>\r\n", None),
        ("List-Id: <a..example.test>\r\n", None),
        ("List-Id: <.example.test>\r\n", None),
        ("List-Id: <a@example.test>\r\n", None),
        ("List-Id: <>\r\n", None),
        // A line break an encoded word decodes to is not kept in the description.
        (
            "List-Id: =?utf-8?q?News=0D=0ABcc:_x?= <n.example.test>\r\n",
            Some((Some("NewsBcc: x"), "n.example.test")),
        ),
        ("", None),
    ];
    for (headers, expected) in cases {
        let expected =
            expected.map(|(description, id)| ListId::new(description.map(str::to_owned), id));
        assert_eq!(
            from_message(&message(headers)).list_id,
            expected,
            "case: {headers:?}"
        );
    }
}

/// `List-Post` (RFC 2369 §3.4): the `mailto:` addresses a message to the list goes to, and none
/// for a list that says `NO` or names only a page.
#[test]
fn list_post_names_where_a_message_to_the_list_goes() {
    // Headers, then the address a reply to the list is written to.
    type Case<'a> = (&'a str, Option<&'a str>);
    let cases: &[Case] = &[
        (
            "List-Post: <mailto:rust@lists.example.test>\r\n",
            Some("rust@lists.example.test"),
        ),
        (
            "List-Post: <mailto:rust@lists.example.test?subject=post> (Postings are moderated)\r\n",
            Some("rust@lists.example.test"),
        ),
        (
            "List-Post: <https://forum.example.test/new>,\r\n <mailto:forum@example.test>\r\n",
            Some("forum@example.test"),
        ),
        (
            "List-Post: <mailto:list@example.test?cc=stranger@example.test>\r\n",
            Some("list@example.test"),
        ),
        // The URIs are alternatives: the first that names an address is the one, not all of them.
        (
            "List-Post: <mailto:first@example.test>, <mailto:second@example.test>\r\n",
            Some("first@example.test"),
        ),
        // A link that names several addresses is not one to post to; the next alternative is.
        (
            "List-Post: <mailto:a@example.test,b@example.test>, <mailto:list@example.test>\r\n",
            Some("list@example.test"),
        ),
        (
            "List-Post: <mailto:a@example.test?to=b@example.test>\r\n",
            None,
        ),
        ("List-Post: NO (posting not allowed on this list)\r\n", None),
        ("List-Post: <https://forum.example.test/new>\r\n", None),
        ("", None),
    ];
    for (headers, want) in cases {
        let post = from_message(&message(headers)).post_to;
        assert_eq!(post.as_deref(), *want, "case: {headers:?}");
    }
}

#[test]
fn bytes_that_are_not_a_message_offer_nothing_and_do_not_panic() {
    for raw in [
        &b""[..],
        b"\0\0\0\0",
        b"List-Unsubscribe",
        b"\xff\xfe List-Unsubscribe: <mailto:\xff@example.test>\r\n\r\n",
    ] {
        assert_eq!(
            from_message(raw).unsubscribe,
            ListHeaders::default().unsubscribe
        );
    }
}

#[test]
fn only_an_https_url_without_credentials_is_one_to_post_to() {
    assert!("https://example.test/u?x=1".parse::<HttpsUrl>().is_ok());
    for refused in [
        "http://example.test/u",
        "HTTP://example.test/u",
        "https://user@example.test/u",
        "https://:pw@example.test/u",
        "mailto:x@example.test",
        "https://",
        "not a url",
    ] {
        assert_eq!(refused.parse::<HttpsUrl>().ok(), None, "case: {refused}");
    }
}

#[test]
fn a_header_with_thousands_of_uris_is_read_for_the_first_few() {
    let many: String = (0..5000)
        .map(|n| format!("<https://example.test/u/{n}>"))
        .collect::<Vec<_>>()
        .join(", ");
    let found = from_message(&message(&format!("List-Unsubscribe: {many}\r\n")));
    assert_eq!(found.unsubscribe.len(), Limits::default().max_uris());
    assert_eq!(
        found.unsubscribe.first(),
        Some(&web("https://example.test/u/0"))
    );
    // Duplicates the dedupe saw are still one.
    let same = vec!["<https://example.test/u/1>"; 5000].join(", ");
    let found = from_message(&message(&format!("List-Unsubscribe: {same}\r\n")));
    assert_eq!(found.unsubscribe.len(), 1);
}

/// The URIs of one header name are counted over all its fields, `List-Unsubscribe` and
/// `List-Post` alike.
#[test]
fn the_uri_limit_counts_all_the_fields_of_a_header_name() {
    let limits = Limits::default().with_max_uris(2);
    let found = from_message_with(
        &message(
            "List-Unsubscribe: <https://example.test/u/1>\r\n\
             List-Unsubscribe: <https://example.test/u/2>\r\n\
             List-Unsubscribe: <https://example.test/u/3>\r\n",
        ),
        &limits,
    );
    assert_eq!(
        found.unsubscribe,
        vec![
            web("https://example.test/u/1"),
            web("https://example.test/u/2")
        ]
    );
    // The mailto: is the third `List-Post` URI, past the limit, whichever field it is in.
    let found = from_message_with(
        &message(
            "List-Post: <https://example.test/p/1>\r\n\
             List-Post: <https://example.test/p/2>\r\n\
             List-Post: <mailto:list@example.test>\r\n",
        ),
        &limits,
    );
    assert_eq!(found.post_to, None);
    let found = from_message_with(
        &message(
            "List-Post: <https://example.test/p/1>\r\n\
             List-Post: <mailto:list@example.test>\r\n",
        ),
        &limits,
    );
    assert_eq!(found.post_to.as_deref(), Some("list@example.test"));
}

#[test]
fn a_uri_past_the_length_limit_is_skipped_and_the_rest_are_kept() {
    let long = format!("<https://example.test/{}>", "a".repeat(20_000));
    let found = from_message(&message(&format!(
        "List-Unsubscribe: {long}, <mailto:leave@example.test>\r\n"
    )));
    assert_eq!(
        found.unsubscribe,
        vec![mailto("leave@example.test", "", "")]
    );
}

/// An encoded word that decodes to `<` and `>` must not write a URI the sender never bracketed.
#[test]
fn an_encoded_word_cannot_inject_a_uri() {
    // `=3C` and `=3E` are `<` and `>`.
    let found = from_message(&message(
        "List-Unsubscribe: <https://example.test/u>, =?utf-8?Q?=3Cmailto:evil@example.test=3E?=\r\n\
         List-Post: =?utf-8?Q?=3Cmailto:evil@example.test=3E?=\r\n",
    ));
    assert_eq!(found.unsubscribe, vec![web("https://example.test/u")]);
    assert_eq!(found.post_to, None);
    // Inside brackets it is text of the URI, which names no scheme anyone acts on.
    let inside = from_message(&message(
        "List-Unsubscribe: <=?utf-8?Q?mailto:evil@example.test?=>\r\n",
    ));
    assert!(inside.unsubscribe.is_empty());
}

/// `List-Id`'s description is a phrase, where encoded words belong.
#[test]
fn a_list_id_description_is_decoded() {
    let found = from_message(&message(
        "List-Id: =?utf-8?Q?Caf=C3=A9?= <cafe.example.test>\r\n",
    ));
    let id = found.list_id.expect("a list id");
    assert_eq!(id.description.as_deref(), Some("Café"));
    assert_eq!(id.id, "cafe.example.test");
}

const FORMS: [(&str, Option<HeaderForm>); 5] = [
    ("default", None),
    ("raw", Some(HeaderForm::Raw)),
    ("text", Some(HeaderForm::Text)),
    ("addresses", Some(HeaderForm::Addresses)),
    ("ignore", Some(HeaderForm::Ignore)),
];

/// A parser that gives each of `names` `form`, or the default parser for `None`.
fn parser(names: &[HeaderName<'static>], form: Option<HeaderForm>) -> MessageParser {
    let mut parser = MessageParser::new();
    if let Some(form) = form {
        for name in names {
            parser = parser.header(name.clone(), form);
        }
    }
    parser
}

#[test]
fn the_form_the_parser_gave_the_fields_changes_nothing() {
    let raw = message(
        "List-Id: =?utf-8?Q?Caf=C3=A9?= <cafe.example.test>\r\n\
         List-Unsubscribe: <mailto:leave@example.test?subject=bye>,\r\n <https://example.test/u/abc>\r\n\
         List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
         List-Post: <mailto:list@example.test>\r\n",
    );
    let want = from_message(&raw);
    assert_eq!(want.unsubscribe.len(), 2);
    assert!(matches!(
        want.preferred(),
        Some(Unsubscribe::OneClick { .. })
    ));
    assert_eq!(want.post_to.as_deref(), Some("list@example.test"));
    assert_eq!(
        want.list_id
            .as_ref()
            .and_then(|id| id.description.as_deref()),
        Some("Café")
    );
    let names = [
        HeaderName::ListId,
        HeaderName::ListUnsubscribe,
        HeaderName::ListUnsubscribePost,
        HeaderName::ListPost,
    ];
    for (label, form) in FORMS {
        let parsed = parser(&names, form).parse(&raw).expect("a message");
        let got = ListHeaders::from_headers(parsed.root().headers(), &Limits::default());
        assert_eq!(got, want, "form: {label}");
    }
}

#[test]
fn an_encoded_word_cannot_inject_a_uri_whatever_the_form() {
    let raw = message(
        "List-Unsubscribe: <https://example.test/u>, =?utf-8?Q?=3Cmailto:evil@example.test=3E?=\r\n",
    );
    for (label, form) in FORMS {
        let parsed = parser(&[HeaderName::ListUnsubscribe], form)
            .parse(&raw)
            .expect("a message");
        let got = ListHeaders::from_headers(parsed.root().headers(), &Limits::default());
        assert_eq!(
            got.unsubscribe,
            vec![web("https://example.test/u")],
            "form: {label}"
        );
    }
}

/// RFC 8058 §3.1: one-click needs exactly one of each field and one `https:` URI; with anything
/// else the `https:` URIs are pages.
#[test]
fn one_click_needs_exactly_one_of_each_field_and_uri() {
    let cases: Vec<(&str, &str, Vec<Unsubscribe>)> = vec![
        (
            "a second List-Unsubscribe field: which the sender signed is unknown",
            "List-Unsubscribe: <https://evil.example.test/x>\r\n\
             List-Unsubscribe: <https://example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![
                web("https://evil.example.test/x"),
                web("https://example.test/u"),
            ],
        ),
        (
            "a second List-Unsubscribe-Post field",
            "List-Unsubscribe: <https://example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![web("https://example.test/u")],
        ),
        (
            "two https URIs in the one field: neither is the target",
            "List-Unsubscribe: <https://a.example.test/1>, <https://b.example.test/2>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![
                web("https://a.example.test/1"),
                web("https://b.example.test/2"),
            ],
        ),
        (
            "a Post value that is more than the one-click value",
            "List-Unsubscribe: <https://example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click, x=y\r\n",
            vec![web("https://example.test/u")],
        ),
        (
            "an https URI with credentials beside a good one is two https URIs",
            "List-Unsubscribe: <https://user@example.test/u>, <https://example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![web("https://example.test/u")],
        ),
        (
            "exactly one of each, with a mailto beside",
            "List-Unsubscribe: <mailto:leave@example.test>, <https://example.test/u>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            vec![
                mailto("leave@example.test", "", ""),
                one_click("https://example.test/u"),
            ],
        ),
    ];
    for (name, headers, expected) in cases {
        let found = from_message(&message(headers));
        assert_eq!(found.unsubscribe, expected, "case: {name}");
    }
}

/// An `https:` URI past the URI limit cannot be shown to be the only one.
#[test]
fn a_cut_off_list_is_not_one_click() {
    let limits = Limits::default().with_max_uris(2);
    let found = from_message_with(
        &message(
            "List-Unsubscribe: <mailto:a@example.test>, <https://example.test/u>, <https://evil.example.test/x>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        ),
        &limits,
    );
    assert_eq!(
        found.unsubscribe,
        vec![
            mailto("a@example.test", "", ""),
            web("https://example.test/u")
        ]
    );
}

//! A request for a read receipt (RFC 8098 §2), read from whole messages.

use email_headers::mail_parser::{HeaderForm, HeaderName, MessageParser};
use email_headers::{ErrorKind, Limits, Mailbox, ReceiptRequest, ReturnPathCheck};

/// What the default parser's view of `raw` asks for; `None` when nothing parses.
fn ask(raw: &[u8]) -> Option<ReceiptRequest> {
    let message = MessageParser::new().parse(raw)?;
    ReceiptRequest::from_message(message.root(), &Limits::default())
}

/// A message asking for a receipt, with a `Received` trail.
const ASKING: &[u8] = b"\
Return-Path: <bounce+x1@example.test>\r\n\
Received: from mx.internal.reader.test (10.0.0.7) by imap.reader.test\r\n\
Delivered-To: me@reader.test\r\n\
From: Ada <ada@example.test>\r\n\
To: me@reader.test\r\n\
Subject: Quarterly figures\r\n\
Message-ID: <figures-1@example.test>\r\n\
Disposition-Notification-To: Ada <ada@example.test>\r\n\
\r\n\
Please confirm you have seen these.\r\n\
";

/// `raw` without the header lines starting with any of `drop`, and with `extra` added.
fn with_headers(raw: &[u8], drop: &[&str], extra: &str) -> Vec<u8> {
    let text = std::str::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut out: Vec<&str> = head
        .split("\r\n")
        .filter(|line| !drop.iter().any(|name| line.starts_with(name)))
        .collect();
    if !extra.is_empty() {
        out.push(extra);
    }
    format!("{}\r\n\r\n{body}", out.join("\r\n")).into_bytes()
}

#[test]
fn a_request_is_seen_with_where_the_receipt_would_go() {
    let ask = ask(ASKING).expect("it asks");
    assert_eq!(ask.notify_to.len(), 1);
    let first: &Mailbox = ask.notify_to.first().unwrap();
    assert_eq!(first.name.as_deref(), Some("Ada"));
    assert_eq!(first.address, "ada@example.test");
    assert_eq!(ask.return_path, ReturnPathCheck::Agrees);
}

/// `(name, the header dropped from ASKING, the header added, what the ask reads of the
/// return path)`.
#[test]
fn the_ask_reads_the_return_path() {
    let cases: Vec<(&str, &str, &str, Option<ReturnPathCheck>)> = vec![
        (
            "a message that does not ask is not asking",
            "Disposition-Notification-To",
            "",
            None,
        ),
        (
            "a request with no address is not asking",
            "Disposition-Notification-To",
            "Disposition-Notification-To: not an address",
            None,
        ),
        (
            // RFC 8098 §2.1: anyone can write the header, and a receipt confirms the mailbox is read.
            "a request to another domain than the return path is flagged",
            "Disposition-Notification-To",
            "Disposition-Notification-To: tracker@collector.test",
            Some(ReturnPathCheck::Differs {
                return_path: "bounce+x1@example.test".to_owned(),
            }),
        ),
        (
            "with no return path there is nothing to compare",
            "Return-Path",
            "",
            Some(ReturnPathCheck::Unknown),
        ),
        (
            "with an empty return path there is nothing to compare",
            "Return-Path",
            "Return-Path: <>",
            Some(ReturnPathCheck::Unknown),
        ),
        (
            "the domain comparison ignores case",
            "Return-Path",
            "Return-Path: <Bounces@EXAMPLE.test>",
            Some(ReturnPathCheck::Agrees),
        ),
    ];
    for (name, drop, extra, want) in cases {
        let raw = with_headers(ASKING, &[drop], extra);
        assert_eq!(ask(&raw).map(|ask| ask.return_path), want, "{name}");
    }
}

#[test]
fn the_topmost_return_path_is_the_one_read() {
    // The final delivery writes Return-Path at the top; one further down came with the message
    // and is the sender's own word.
    let raw = [
        b"Return-Path: <bounce@example.test>\r\n".as_slice(),
        &with_headers(ASKING, &["Return-Path"], "Return-Path: <x@elsewhere.test>"),
    ]
    .concat();
    assert_eq!(ask(&raw).unwrap().return_path, ReturnPathCheck::Agrees);
}

#[test]
fn a_disposition_notification_is_never_answered() {
    let report = with_headers(
        ASKING,
        &[],
        "Content-Type: multipart/report; report-type=disposition-notification; boundary=b",
    );
    assert_eq!(ask(&report), None);
}

/// One click must not mail a crowd: a request naming more than `max_notify_to` addresses is
/// read as no request at all.
#[test]
fn a_request_to_a_crowd_is_no_request() {
    let limit = Limits::default().max_notify_to();
    let names = |n: usize| {
        (0..n)
            .map(|i| format!("u{i}@example.test"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let at_limit = with_headers(
        ASKING,
        &["Disposition-Notification-To"],
        &format!("Disposition-Notification-To: {}", names(limit)),
    );
    assert_eq!(ask(&at_limit).map(|ask| ask.notify_to.len()), Some(limit));
    let past = with_headers(
        ASKING,
        &["Disposition-Notification-To"],
        &format!("Disposition-Notification-To: {}", names(limit + 1)),
    );
    assert_eq!(ask(&past), None);
    let thousands = with_headers(
        ASKING,
        &["Disposition-Notification-To"],
        &format!("Disposition-Notification-To: {}", names(10_000)),
    );
    assert_eq!(ask(&thousands), None);
    // The same address twice is one address.
    let twice = with_headers(
        ASKING,
        &["Disposition-Notification-To"],
        "Disposition-Notification-To: a@example.test, A@example.test",
    );
    assert_eq!(ask(&twice).map(|ask| ask.notify_to.len()), Some(1));
}

#[test]
fn the_body_is_not_read_and_not_copied() {
    let mut raw = ASKING.to_vec();
    raw.extend(std::iter::repeat_n(0xE9u8, 1_000_000));
    assert!(ask(&raw).is_some());
}

#[test]
fn the_form_the_parser_gave_the_fields_changes_nothing() {
    let want = ask(ASKING).expect("it asks");
    let forms = [
        ("default", None),
        ("raw", Some(HeaderForm::Raw)),
        ("text", Some(HeaderForm::Text)),
        ("addresses", Some(HeaderForm::Addresses)),
        // The header is kept with an empty parsed value, and read from its bytes all the same.
        ("ignore", Some(HeaderForm::Ignore)),
    ];
    for (label, form) in forms {
        let mut parser = MessageParser::new();
        if let Some(form) = form {
            parser = parser
                .header(HeaderName::DispositionNotificationTo, form)
                .header(HeaderName::ReturnPath, form);
        }
        let message = parser.parse(ASKING).expect("a message");
        let got = ReceiptRequest::from_message(message.root(), &Limits::default());
        assert_eq!(got.as_ref(), Some(&want), "form: {label}");
    }
}

#[test]
fn a_disposition_notification_is_known_whatever_the_configuration() {
    // Content-Type keeps its own form in mail-parser, whatever the parser is told.
    let report = with_headers(
        ASKING,
        &[],
        "Content-Type: multipart/report; report-type=disposition-notification; boundary=b",
    );
    let parser = MessageParser::new()
        .header(HeaderName::ContentType, HeaderForm::Ignore)
        .unknown_headers(HeaderForm::Ignore);
    let message = parser.parse(&report).expect("a message");
    assert_eq!(
        ReceiptRequest::from_message(message.root(), &Limits::default()),
        None
    );
}

#[test]
fn a_parsed_mailbox_is_a_mailbox() {
    let parsed = HeaderForm::Addresses.parse(b" Ada <ada@example.test>, <bob@example.test>\r\n");
    let list = parsed.value().as_address().expect("addresses");
    let boxes: Vec<Mailbox> = list
        .mailboxes()
        .map(|mailbox| Mailbox::try_from(&mailbox).expect("a mailbox"))
        .collect();
    assert_eq!(
        boxes,
        [
            Mailbox::new(Some("Ada".to_owned()), "ada@example.test"),
            Mailbox::new(None, "bob@example.test"),
        ]
    );
}

#[test]
fn a_parsed_mailbox_with_no_usable_address_is_refused() {
    let mut refused = 0;
    for text in ["Ada <ada>", "<@example.test>", "<ada@>", "Ada"] {
        let bytes = format!(" {text}\r\n");
        let parsed = HeaderForm::Addresses.parse(bytes.as_bytes());
        let Some(list) = parsed.value().as_address() else {
            continue;
        };
        for mailbox in list.mailboxes() {
            assert_eq!(
                Mailbox::try_from(&mailbox).map_err(|error| error.kind()),
                Err(ErrorKind::NotMailbox),
                "{text:?}"
            );
            refused += 1;
        }
    }
    assert!(refused > 0, "the parser yielded no mailbox to refuse");
}

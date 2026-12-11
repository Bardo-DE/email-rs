//! A message's request for a read receipt (RFC 8098 §2): whether it asks, and to where.
//!
//! Only the asking is read here. Answering is the caller's, and nothing here decides to answer.
//!
//! The request is read from a message the caller has parsed with [`mail_parser::MessageParser`].
//! The addresses are read from [`Header::raw_value`] and parsed here as an address list, so the
//! [`HeaderForm`] the caller's parser gave `Disposition-Notification-To` and `Return-Path`
//! changes nothing, and one set to [`HeaderForm::Ignore`] keeps the header and is read all the
//! same. `Content-Type` is always parsed as a content type by mail-parser, whatever the
//! configuration, which is what tells a disposition notification from a message.

use crate::{Error, ErrorKind, Limits};
use mail_parser::{Header, HeaderForm, HeaderName, MessageRef, ParsedValue};

/// A mailbox: an address, and the display name that came with it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Mailbox {
    /// The display name, trimmed; `None` when there is none.
    pub name: Option<String>,
    /// The addr-spec: `local@domain`, with no control character in it.
    pub address: String,
}

/// A message's request for a read receipt.
///
/// ```
/// use email_headers::mail_parser::MessageParser;
/// use email_headers::{Limits, ReceiptRequest, ReturnPathCheck};
///
/// let raw = b"Return-Path: <bounce@example.test>\r\n\
///             Disposition-Notification-To: Ada <ada@example.test>\r\n\r\nbody";
/// let message = MessageParser::new().parse(raw).unwrap();
/// let ask = ReceiptRequest::from_message(message.root(), &Limits::default()).unwrap();
/// assert_eq!(ask.notify_to[0].address, "ada@example.test");
/// assert_eq!(ask.return_path, ReturnPathCheck::Agrees);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ReceiptRequest {
    /// Where the receipt would go: the `Disposition-Notification-To` mailboxes. Never empty.
    pub notify_to: Vec<Mailbox>,
    /// How that address compares with the message's return path.
    pub return_path: ReturnPathCheck,
}

/// Whether the receipt would go where the message came from.
///
/// RFC 8098 §2.1: a request whose address differs from the `Return-Path` is one to be wary of,
/// since anyone can write the header and a receipt confirms to its reader that this mailbox
/// exists and is read. Compared by domain: a list or a newsletter routinely has a `bounce+…`
/// return path on its own domain, and that is not what the warning is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReturnPathCheck {
    /// Every receipt address is on the return path's domain.
    Agrees,
    /// At least one is not.
    Differs {
        /// The `Return-Path` mailbox it differs from.
        return_path: String,
    },
    /// No usable `Return-Path` (absent, or the null `<>`): nothing to compare with.
    Unknown,
}

impl Mailbox {
    /// A mailbox with the display name that came with it, if any.
    #[must_use]
    pub fn new(name: Option<String>, address: impl Into<String>) -> Mailbox {
        Mailbox {
            name,
            address: address.into(),
        }
    }
}

impl TryFrom<&mail_parser::Mailbox<'_>> for Mailbox {
    type Error = Error;

    /// The address of a parsed mailbox, trimmed, and its display name, trimmed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotMailbox`] when the mailbox has no address, or the address has no local
    /// part, no `@` or no domain, or a control character in it.
    fn try_from(mailbox: &mail_parser::Mailbox<'_>) -> Result<Mailbox, Error> {
        let address = mailbox
            .address()
            .map(str::trim)
            .filter(|address| is_mailbox(address))
            .ok_or(Error::new(ErrorKind::NotMailbox))?;
        Ok(Mailbox {
            name: mailbox
                .name()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
            address: address.to_owned(),
        })
    }
}

impl ReceiptRequest {
    /// A request to `notify_to`, with the answer of the return-path comparison.
    #[must_use]
    pub fn new(notify_to: Vec<Mailbox>, return_path: ReturnPathCheck) -> ReceiptRequest {
        ReceiptRequest {
            notify_to,
            return_path,
        }
    }

    /// Whether `message` asks for a read receipt ([RFC 8098 §2](https://www.rfc-editor.org/rfc/rfc8098#section-2)),
    /// and to where.
    ///
    /// `None` when it does not ask, when every address it names is unusable, when it names
    /// more than [`Limits::max_notify_to`] (a request to a crowd is read as no request at
    /// all; that bound is this crate's hardening, not RFC 8098's), or when the message is itself
    /// a disposition notification: RFC 8098 §3 forbids answering one, which is what stops two
    /// clients receipting each other's receipts for ever.
    ///
    /// Reads only the message's own header fields. A message with raw 8-bit headers in a legacy
    /// charset should be repaired with [`decode_headers`](crate::decode_headers) before it is
    /// parsed; that is the caller's, and nothing here re-reads the bytes.
    ///
    /// ```
    /// use email_headers::mail_parser::MessageParser;
    /// use email_headers::{Limits, ReceiptRequest};
    ///
    /// let raw = b"Disposition-Notification-To: a@example.test\r\n\r\nbody";
    /// let message = MessageParser::new().parse(raw).unwrap();
    /// assert!(ReceiptRequest::from_message(message.root(), &Limits::default()).is_some());
    ///
    /// let raw = b"Subject: no request\r\n\r\nbody";
    /// let message = MessageParser::new().parse(raw).unwrap();
    /// assert!(ReceiptRequest::from_message(message.root(), &Limits::default()).is_none());
    /// ```
    #[must_use]
    pub fn from_message(message: MessageRef<'_>, limits: &Limits) -> Option<ReceiptRequest> {
        if is_disposition_report(message) {
            return None;
        }
        let notify_to = mailboxes(message, limits.max_notify_to())?;
        let return_path = compare(&notify_to, return_path(message));
        Some(ReceiptRequest {
            notify_to,
            return_path,
        })
    }
}

/// The content type of a disposition notification (RFC 8098 §3.1, RFC 6522): `multipart/report`
/// whose `report-type` is `disposition-notification`. The type and subtype:
const REPORT: (&str, &str) = ("multipart", "report");

/// The `Content-Type` parameter of [`REPORT`] that says what it reports (RFC 6522 §3).
const REPORT_TYPE: &str = "report-type";

/// The [`REPORT_TYPE`] of a disposition notification (RFC 8098 §3.1).
const DISPOSITION_NOTIFICATION: &str = "disposition-notification";

fn is_disposition_report(message: MessageRef<'_>) -> bool {
    let (ctype, subtype) = REPORT;
    message.root_part().content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case(ctype)
            && ct
                .subtype()
                .is_some_and(|sub| sub.eq_ignore_ascii_case(subtype))
            && ct
                .attribute(REPORT_TYPE)
                .is_some_and(|kind| kind.eq_ignore_ascii_case(DISPOSITION_NOTIFICATION))
    })
}

/// The distinct usable mailboxes of `Disposition-Notification-To`; `None` when there are none,
/// or more than `max`. Reading stops one past `max`, so a header naming thousands costs no more
/// than one naming a handful.
fn mailboxes(message: MessageRef<'_>, max: usize) -> Option<Vec<Mailbox>> {
    message
        .headers()
        .all(HeaderName::DispositionNotificationTo)
        .flat_map(|header| {
            let parsed = addresses(header);
            parsed
                .value()
                .as_address()
                .map(|list| {
                    list.mailboxes()
                        .filter_map(|addr| Mailbox::try_from(&addr).ok())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .try_fold(Vec::new(), |mut kept: Vec<Mailbox>, mailbox| {
            if kept
                .iter()
                .any(|had| had.address.eq_ignore_ascii_case(&mailbox.address))
            {
                return Some(kept);
            }
            (kept.len() < max).then(|| {
                kept.push(mailbox);
                kept
            })
        })
        .filter(|kept| !kept.is_empty())
}

/// A field's raw value as an address list, whatever form the caller's parser gave it.
fn addresses(header: Header<'_>) -> ParsedValue<'_> {
    HeaderForm::Addresses.parse(header.raw_value())
}

/// The topmost `Return-Path`, the one the final delivery wrote, when it names a mailbox.
fn return_path(message: MessageRef<'_>) -> Option<String> {
    // `Headers::get` gives the last field of a name; the final delivery's is the first.
    let parsed = addresses(message.headers().all(HeaderName::ReturnPath).next()?);
    let addr = parsed.value().as_address()?.first()?.address()?.trim();
    is_mailbox(addr).then(|| addr.to_owned())
}

fn compare(to: &[Mailbox], return_path: Option<String>) -> ReturnPathCheck {
    let Some(path) = return_path else {
        return ReturnPathCheck::Unknown;
    };
    let path_domain = domain_of(&path);
    if to
        .iter()
        .all(|addr| domain_of(&addr.address).eq_ignore_ascii_case(path_domain))
    {
        ReturnPathCheck::Agrees
    } else {
        ReturnPathCheck::Differs { return_path: path }
    }
}

fn domain_of(email: &str) -> &str {
    email
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim_end_matches('.'))
        .unwrap_or("")
}

/// Something with a local part, an `@` and a domain, and no control characters.
fn is_mailbox(email: &str) -> bool {
    email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && !domain.is_empty() && !email.chars().any(char::is_control)
    })
}

//! A message read back as a mail program would: what the tests need of one, over `mail-parser`.

use email_crypto::openpgp::autocrypt::Header;
use email_crypto::openpgp::{self, KeyId};
use email_crypto::smime::{self, RecipientId};
use email_crypto::{Limits, Result};
use mail_parser::MessageParser;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a test reads of a message.
pub struct Read {
    pub subject: String,
    pub text: Option<String>,
    pub to: Vec<String>,
    pub attachments: usize,
    pub date: Option<SystemTime>,
}

/// `raw` read; `None` for bytes that are not a message.
pub fn parse(raw: &[u8]) -> Option<Read> {
    let message = MessageParser::default().parse(raw)?;
    Some(Read {
        subject: message.subject().unwrap_or_default().to_owned(),
        text: message.text_bodies().next().map(|text| text.into_owned()),
        to: message
            .to()
            .map(|list| {
                list.mailboxes()
                    .filter_map(|mailbox| mailbox.address().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        attachments: message.attachments().count(),
        date: message.date().and_then(|date| {
            let secs = u64::try_from(date.to_timestamp()).ok()?;
            Some(UNIX_EPOCH + Duration::from_secs(secs))
        }),
    })
}

// A program parses a message once, with its own parser, and hands the readers of this crate the
// view; these do the same for the tests, each with the parser's defaults.

/// `raw` opened as OpenPGP within `limits`. `Ok(None)` for bytes that are not a message too.
pub fn open_pgp_with(
    raw: &[u8],
    keys: &openpgp::Keys,
    limits: &Limits,
) -> Result<Option<openpgp::Opened>> {
    match MessageParser::new().parse(raw) {
        Some(message) => openpgp::open(message.root(), keys, limits),
        None => Ok(None),
    }
}

/// `raw` opened as OpenPGP within the default limits.
pub fn open_pgp(raw: &[u8], keys: &openpgp::Keys) -> Option<openpgp::Opened> {
    open_pgp_with(raw, keys, &Limits::default()).ok().flatten()
}

/// The keys `raw` is OpenPGP encrypted to, within `limits`.
pub fn pgp_recipients_with(raw: &[u8], limits: &Limits) -> Result<Option<Vec<KeyId>>> {
    match MessageParser::new().parse(raw) {
        Some(message) => openpgp::recipients(message.root(), limits),
        None => Ok(None),
    }
}

/// The keys `raw` is OpenPGP encrypted to, within the default limits.
pub fn pgp_recipients(raw: &[u8]) -> Option<Vec<KeyId>> {
    pgp_recipients_with(raw, &Limits::default()).ok().flatten()
}

/// `raw` opened as S/MIME within `limits`. `Ok(None)` for bytes that are not a message too.
pub fn open_smime_with(
    raw: &[u8],
    keys: &smime::Keys<'_>,
    limits: &Limits,
) -> Result<Option<smime::Opened>> {
    match MessageParser::new().parse(raw) {
        Some(message) => smime::open(message.root(), keys, limits),
        None => Ok(None),
    }
}

/// `raw` opened as S/MIME within the default limits.
pub fn open_smime(raw: &[u8], keys: &smime::Keys<'_>) -> Option<smime::Opened> {
    open_smime_with(raw, keys, &Limits::default())
        .ok()
        .flatten()
}

/// The certificates `raw` is S/MIME encrypted to, within `limits`.
pub fn smime_recipients_with(raw: &[u8], limits: &Limits) -> Result<Option<Vec<RecipientId>>> {
    match MessageParser::new().parse(raw) {
        Some(message) => smime::recipients(message.root(), limits),
        None => Ok(None),
    }
}

/// The certificates `raw` is S/MIME encrypted to, within the default limits.
pub fn smime_recipients(raw: &[u8]) -> Option<Vec<RecipientId>> {
    smime_recipients_with(raw, &Limits::default())
        .ok()
        .flatten()
}

/// The one usable Autocrypt header of `raw`, a message from `from`.
pub fn autocrypt(raw: &[u8], from: &str) -> Option<Header> {
    let message = MessageParser::new().parse(raw)?;
    Header::from_message(message.headers(), from, &Limits::default())
}

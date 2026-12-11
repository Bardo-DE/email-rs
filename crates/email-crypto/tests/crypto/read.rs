//! A message read back as a mail program would: what the tests need of one, over `mail-parser`.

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

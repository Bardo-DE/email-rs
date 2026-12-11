#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

mod error;
mod record;

pub use error::{Error, ErrorKind, Result};
pub use record::{
    AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, MAX_RECORD_LEN, MAX_RECORDS, MAX_URL_LEN,
    enforced,
};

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
mod limits;
mod record;

pub use error::{Error, ErrorKind, Result};
/// The URL type of [`BimiRecord`]'s `location` and `evidence`.
pub use http;
pub use limits::Limits;
pub use record::{AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, enforced};

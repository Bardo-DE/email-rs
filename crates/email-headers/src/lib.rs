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

mod authres;
mod charset;
pub mod date;
mod error;
mod header;
mod https_url;
mod limits;
mod list;
mod mailto;
mod receipt;
mod wire;

pub use authres::{AuthResult, AuthenticationResults, Resinfo, Trusted};
pub use charset::decode_headers;
pub use error::{Error, ErrorKind, Limit, Result};
/// The URL type of [`HttpsUrl`]: [`HttpsUrl::as_uri`] gives an [`http::Uri`], and `HttpsUrl`
/// converts to and from one.
pub use http;
pub use https_url::HttpsUrl;
pub use limits::Limits;
pub use list::{ListHeaders, ListId, ONE_CLICK, Unsubscribe};
/// The parser whose views the readers of this crate take: parse a message once with this
/// version's [`MessageParser`](mail_parser::MessageParser), then hand its
/// [`Headers`](mail_parser::Headers) or [`MessageRef`](mail_parser::MessageRef) to a reader.
pub use mail_parser;
pub use mailto::MailtoUri;
pub use receipt::{Mailbox, ReceiptRequest, ReturnPathCheck};

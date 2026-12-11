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

#[cfg(any(feature = "openpgp", feature = "smime"))]
mod common;
mod coverage;
#[cfg(any(feature = "openpgp", feature = "smime"))]
mod entity;
// What the formats raise and bound is unused until one of them is on.
#[cfg_attr(
    not(any(feature = "openpgp", feature = "smime")),
    allow(dead_code, reason = "used by the formats, which are features")
)]
mod error;
#[cfg_attr(
    not(any(feature = "openpgp", feature = "smime")),
    allow(dead_code, reason = "used by the formats, which are features")
)]
mod limits;
// The plain types are there with no format on; what needs one is gated inside.
pub mod openpgp;
mod passphrase;
pub mod smime;
#[cfg(feature = "testing")]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
#[doc(hidden)]
pub mod testing;
#[cfg(feature = "serde")]
mod text;
#[cfg(any(feature = "openpgp", feature = "smime"))]
mod time;
#[cfg(feature = "vmc")]
#[cfg_attr(docsrs, doc(cfg(feature = "vmc")))]
pub mod vmc;
#[cfg(any(feature = "openpgp", feature = "smime"))]
mod wire;

#[cfg(any(feature = "openpgp", feature = "smime"))]
pub use common::Rng;
// `Rng` is rand 0.8's `CryptoRng + RngCore`, because rPGP takes that generation; a caller names
// that version of `rand` through this re-export.
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub use rand;
// The messages [`openpgp::open`], [`smime::open`] and the Autocrypt reader take are `mail-parser`
// views, so a program names the version this crate was built against through here.
pub use coverage::Coverage;
pub use error::{Error, ErrorKind, Format, Limit, Recipient, Result};
pub use limits::Limits;
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub use mail_parser;
pub use passphrase::Passphrase;

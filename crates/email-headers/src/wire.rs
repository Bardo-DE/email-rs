//! The wire text this crate reads and writes more than once, named once.
//!
//! Private. A header block is bytes (RFC 5322 §2.1), and several modules take it apart or write
//! a field into it; the line ends and the URI schemes they compare are here so that no module
//! spells its own.

/// The line end RFC 5322 §2.1 writes: CR LF.
pub(crate) const CRLF: &str = "\r\n";

/// A bare line feed: the line end of a message that was stored with Unix line ends, which a
/// reader of a header block must accept as a line end too (RFC 5322 §4.5.3 calls it obsolete
/// to write, not impossible to meet).
pub(crate) const LF: &str = "\n";

/// CR as a byte: the first half of [`CRLF`].
pub(crate) const CR_BYTE: u8 = b'\r';

/// LF as a byte: [`LF`], and the second half of [`CRLF`].
pub(crate) const LF_BYTE: u8 = b'\n';

/// The bytes that open a continuation line of a folded field (RFC 5322 §2.2.3): space and
/// horizontal tab.
pub(crate) const FOLDING_WHITE_SPACE: [u8; 2] = *b" \t";

/// The `mailto:` scheme (RFC 6068), without its colon.
pub(crate) const MAILTO: &str = "mailto";

/// The `https:` scheme (RFC 9110 §4.2.2), without its colon.
pub(crate) const HTTPS: &str = "https";

/// The `http:` scheme (RFC 9110 §4.2.1), without its colon.
pub(crate) const HTTP: &str = "http";

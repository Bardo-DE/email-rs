//! The HTML and URL names more than one module of this crate gives a meaning to, named once.
//!
//! Private. The allowlists themselves (what the sanitizer keeps) are tables beside the code that
//! applies them; the names here are the ones two of those modules must agree on.

/// `style`: the element a sender's sheet is in, and the attribute a sender's declarations are in.
pub(crate) const STYLE: &str = "style";

/// The `class` attribute.
pub(crate) const CLASS: &str = "class";

/// The `id` attribute.
pub(crate) const ID: &str = "id";

/// The `body` element, whose own styling the sanitizer's fragment parse would drop.
pub(crate) const BODY: &str = "body";

/// The `bgcolor` attribute: the legacy ground colour of a body, a table or a cell.
pub(crate) const BGCOLOR: &str = "bgcolor";

/// The `http` URL scheme, which a reader may choose to fetch from.
pub(crate) const HTTP: &str = "http";

/// The `https` URL scheme, which a reader may choose to fetch from.
pub(crate) const HTTPS: &str = "https";

/// The `cid` URL scheme (RFC 2392): a part of the same message, never a fetch.
pub(crate) const CID: &str = "cid";

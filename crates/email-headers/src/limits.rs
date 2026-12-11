/// How much of an untrusted header this crate reads before it stops or refuses.
///
/// The defaults are generous for real mail and cheap to hold against a hostile sender. Start from
/// [`Limits::default`] and change a bound with its `with_` method:
///
/// ```
/// use email_headers::Limits;
///
/// let limits = Limits::default().with_max_uris(8);
/// assert_eq!(limits.max_uris(), 8);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    max_headers: usize,
    max_uris: usize,
    max_uri: usize,
    max_recipients: usize,
    max_auth_fields: usize,
    max_notify_to: usize,
    max_charset_probe: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_headers: 1024 * 1024,
            max_uris: 32,
            max_uri: 16 * 1024,
            max_recipients: 100,
            max_auth_fields: 8,
            max_notify_to: 4,
            max_charset_probe: 64 * 1024,
        }
    }
}

impl Limits {
    /// The most bytes of a message's header block [`decode_headers`](crate::decode_headers)
    /// repairs; the rest of the block is carried over as it was. The readers of
    /// [`ListHeaders`](crate::ListHeaders), [`AuthenticationResults`](crate::AuthenticationResults)
    /// and [`ReceiptRequest`](crate::ReceiptRequest) take a parsed view, so the caller's parser
    /// bounds what they see. Default 1 MiB.
    #[must_use]
    pub fn max_headers(&self) -> usize {
        self.max_headers
    }

    /// Set [`Limits::max_headers`].
    #[must_use]
    pub fn with_max_headers(mut self, max_headers: usize) -> Limits {
        self.max_headers = max_headers;
        self
    }

    /// The most URIs read from one header name, counted over all its fields together: the
    /// `List-Unsubscribe` URIs of a message, and the `List-Post` URIs of a message. The rest are
    /// ignored; nothing fails. Default 32.
    #[must_use]
    pub fn max_uris(&self) -> usize {
        self.max_uris
    }

    /// Set [`Limits::max_uris`].
    #[must_use]
    pub fn with_max_uris(mut self, max_uris: usize) -> Limits {
        self.max_uris = max_uris;
        self
    }

    /// The longest URI read, in bytes, as written, for a `mailto:` link, an
    /// [`HttpsUrl`](crate::HttpsUrl) or a list URI. A longer one is refused (a link) or skipped (a list header). Default 16 KiB.
    #[must_use]
    pub fn max_uri(&self) -> usize {
        self.max_uri
    }

    /// Set [`Limits::max_uri`].
    #[must_use]
    pub fn with_max_uri(mut self, max_uri: usize) -> Limits {
        self.max_uri = max_uri;
        self
    }

    /// The most recipients, in `to`, `cc` and `bcc` together, one `mailto:` link may name. Past it
    /// the link is refused. Default 100.
    #[must_use]
    pub fn max_recipients(&self) -> usize {
        self.max_recipients
    }

    /// Set [`Limits::max_recipients`].
    #[must_use]
    pub fn with_max_recipients(mut self, max_recipients: usize) -> Limits {
        self.max_recipients = max_recipients;
        self
    }

    /// The most `Authentication-Results` fields looked at, topmost first. Default 8.
    #[must_use]
    pub fn max_auth_fields(&self) -> usize {
        self.max_auth_fields
    }

    /// Set [`Limits::max_auth_fields`].
    #[must_use]
    pub fn with_max_auth_fields(mut self, max_auth_fields: usize) -> Limits {
        self.max_auth_fields = max_auth_fields;
        self
    }

    /// The most addresses a `Disposition-Notification-To` may name before the message is treated as
    /// asking for no receipt at all. This is hardening, not RFC 8098: the RFC sets no bound, but a
    /// request that names a crowd is a way to make one message mail many strangers. Default 4.
    #[must_use]
    pub fn max_notify_to(&self) -> usize {
        self.max_notify_to
    }

    /// Set [`Limits::max_notify_to`].
    #[must_use]
    pub fn with_max_notify_to(mut self, max_notify_to: usize) -> Limits {
        self.max_notify_to = max_notify_to;
        self
    }

    /// The most bytes of header fields the charset detector is shown, and of a message the charset
    /// hints are read from. Default 64 KiB.
    #[must_use]
    pub fn max_charset_probe(&self) -> usize {
        self.max_charset_probe
    }

    /// Set [`Limits::max_charset_probe`].
    #[must_use]
    pub fn with_max_charset_probe(mut self, max_charset_probe: usize) -> Limits {
        self.max_charset_probe = max_charset_probe;
        self
    }
}

use crate::wire::HTTPS;
use crate::{Error, ErrorKind, Limit, Limits};
use http::Uri;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/// An absolute `https:` URL with a host and no credentials in it.
///
/// The only thing a one-click unsubscribe `POST` should accept, so a plain `http:` target is a
/// type error rather than a check someone can forget. Credentials are
/// refused because RFC 8058 forbids the request from carrying any, and a URL with `user:pass@`
/// would make an HTTP client send them.
///
/// The sender wrote the URL: before a request, refuse hosts that resolve to private, loopback or
/// link-local addresses, send no cookies or credentials and follow no redirects.
///
/// Parsed as an [`http::Uri`], which is what an HTTP client takes: [`HttpsUrl::as_uri`] and
/// `From<HttpsUrl> for Uri` give it. Two URLs are equal when their URIs are, which ignores the
/// case of the scheme and the host.
///
/// ```
/// use email_headers::HttpsUrl;
///
/// let url: HttpsUrl = "https://example.test/u/abc".parse().unwrap();
/// assert_eq!(url.as_str(), "https://example.test/u/abc");
/// assert_eq!(url.as_uri().host(), Some("example.test"));
/// assert!("http://example.test/".parse::<HttpsUrl>().is_err());
/// assert!("https://user:pw@example.test/".parse::<HttpsUrl>().is_err());
/// ```
#[derive(Debug, Clone)]
pub struct HttpsUrl {
    text: String,
    uri: Uri,
}

impl HttpsUrl {
    /// The URL as it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The URL as an [`http::Uri`].
    #[must_use]
    pub fn as_uri(&self) -> &Uri {
        &self.uri
    }

    /// `raw`, if it is an `https:` URL with a host and no credentials, no longer than
    /// [`Limits::max_uri`].
    ///
    /// ```
    /// use email_headers::{ErrorKind, HttpsUrl, Limit, Limits};
    ///
    /// let limits = Limits::default().with_max_uri(24);
    /// assert!(HttpsUrl::parse("https://example.test/a", &limits).is_ok());
    /// let err = HttpsUrl::parse("https://example.test/a/very/long/path", &limits).unwrap_err();
    /// assert_eq!(err.kind(), ErrorKind::LimitExceeded(Limit::Uri));
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotHttpsUrl`] when `raw` is not such a URL;
    /// [`ErrorKind::LimitExceeded`] with [`Limit::Uri`] when it is longer than
    /// [`Limits::max_uri`].
    pub fn parse(raw: &str, limits: &Limits) -> Result<HttpsUrl, Error> {
        if raw.len() > limits.max_uri() {
            return Err(Error::limit(Limit::Uri));
        }
        let uri = Uri::from_str(raw).map_err(|_| Error::new(ErrorKind::NotHttpsUrl))?;
        HttpsUrl::checked(uri, raw.to_owned())
    }

    /// `uri` with the `text` it is written as, if it is `https:` with a host and no credentials.
    fn checked(uri: Uri, text: String) -> Result<HttpsUrl, Error> {
        let usable = uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(HTTPS))
            && uri.host().is_some_and(|host| !host.is_empty())
            && uri
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@'));
        if usable {
            Ok(HttpsUrl { text, uri })
        } else {
            Err(Error::new(ErrorKind::NotHttpsUrl))
        }
    }
}

impl FromStr for HttpsUrl {
    type Err = Error;

    /// [`HttpsUrl::parse`] with [`Limits::default`].
    ///
    /// # Errors
    ///
    /// As [`HttpsUrl::parse`].
    fn from_str(raw: &str) -> Result<HttpsUrl, Error> {
        HttpsUrl::parse(raw, &Limits::default())
    }
}

impl TryFrom<&str> for HttpsUrl {
    type Error = Error;

    /// [`HttpsUrl::parse`] with [`Limits::default`].
    ///
    /// # Errors
    ///
    /// As [`HttpsUrl::parse`].
    fn try_from(raw: &str) -> Result<HttpsUrl, Error> {
        raw.parse()
    }
}

impl TryFrom<Uri> for HttpsUrl {
    type Error = Error;

    /// A parsed [`http::Uri`] as an [`HttpsUrl`], checked as [`HttpsUrl::parse`] checks text with
    /// [`Limits::default`]: the URL is its [`Display`](fmt::Display) form.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotHttpsUrl`] when `uri` is not `https:` with a host and no credentials;
    /// [`ErrorKind::LimitExceeded`] with [`Limit::Uri`] when it is longer than
    /// [`Limits::max_uri`].
    fn try_from(uri: Uri) -> Result<HttpsUrl, Error> {
        let text = uri.to_string();
        if text.len() > Limits::default().max_uri() {
            return Err(Error::limit(Limit::Uri));
        }
        HttpsUrl::checked(uri, text)
    }
}

impl From<HttpsUrl> for Uri {
    fn from(url: HttpsUrl) -> Uri {
        url.uri
    }
}

impl PartialEq for HttpsUrl {
    fn eq(&self, other: &HttpsUrl) -> bool {
        self.uri == other.uri
    }
}

impl Eq for HttpsUrl {}

impl Hash for HttpsUrl {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.uri.hash(state);
    }
}

impl AsRef<str> for HttpsUrl {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for HttpsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

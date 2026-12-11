use crate::{Error, ErrorKind, Limits, Result};
use http::Uri;
use http::uri::Scheme;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/// The URL of a record's `l=` (logo) or `a=` (evidence) tag: `https:`, with a host, with no
/// credentials in it, no white space or comma, and at most [`Limits::max_url_len`] bytes.
///
/// These are held by the type, so a [`BimiRecord`](crate::BimiRecord) cannot carry anything
/// else. This crate depends on nothing but [`http`], so the type is its own, not another crate's:
/// [`BimiUrl::as_uri`] and `From<BimiUrl> for Uri` give the [`http::Uri`] an HTTP client takes.
///
/// **Fetching it is the caller's, and the domain owner chose the URL.** Anyone who can publish a
/// TXT record can name `https://169.254.169.254/latest/meta-data/`, `https://localhost/` or a
/// host that resolves to a private address. Before the request, resolve the host and refuse
/// private, loopback, link-local and other non-public addresses (and check again at connect
/// time, and on every redirect: a name can resolve differently the second time), bound the size
/// and time of the response, and send no cookies or credentials.
///
/// ```
/// use bimi::BimiUrl;
///
/// let url: BimiUrl = "https://brand.example/logo.svg".parse().unwrap();
/// assert_eq!(url.as_str(), "https://brand.example/logo.svg");
/// assert_eq!(url.as_uri().host(), Some("brand.example"));
/// assert!("http://brand.example/logo.svg".parse::<BimiUrl>().is_err());
/// assert!("https://user@brand.example/logo.svg".parse::<BimiUrl>().is_err());
/// ```
#[derive(Debug, Clone)]
pub struct BimiUrl {
    text: String,
    uri: Uri,
}

impl BimiUrl {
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

    /// `raw`, when it is `https:` with a host, no credentials, no white space or comma (a
    /// comma-separated list, which an older draft allowed, is refused, not guessed at), and no
    /// longer than [`Limits::max_url_len`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::TooLong`] past [`Limits::max_url_len`]; [`ErrorKind::NotHttps`] for anything
    /// else that is not such a URL.
    pub fn parse(raw: &str, limits: &Limits) -> Result<BimiUrl> {
        if raw.len() > limits.max_url_len() {
            return Err(Error::new(ErrorKind::TooLong));
        }
        let bad = || Error::new(ErrorKind::NotHttps);
        if raw.contains(',') || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(bad());
        }
        let uri = raw.parse::<Uri>().map_err(|_| bad())?;
        let https = uri.scheme() == Some(&Scheme::HTTPS);
        let has_host = uri.host().is_some_and(|host| !host.is_empty());
        let credentials = uri
            .authority()
            .is_some_and(|authority| authority.as_str().contains('@'));
        if https && has_host && !credentials {
            Ok(BimiUrl {
                text: raw.to_owned(),
                uri,
            })
        } else {
            Err(bad())
        }
    }
}

impl FromStr for BimiUrl {
    type Err = Error;

    /// [`BimiUrl::parse`] with [`Limits::default`].
    ///
    /// # Errors
    ///
    /// As [`BimiUrl::parse`].
    fn from_str(raw: &str) -> Result<BimiUrl> {
        BimiUrl::parse(raw, &Limits::default())
    }
}

impl From<BimiUrl> for Uri {
    fn from(url: BimiUrl) -> Uri {
        url.uri
    }
}

impl PartialEq for BimiUrl {
    fn eq(&self, other: &BimiUrl) -> bool {
        self.uri == other.uri
    }
}

impl Eq for BimiUrl {}

impl Hash for BimiUrl {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.uri.hash(state);
    }
}

impl AsRef<str> for BimiUrl {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for BimiUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_https_url_with_a_host_and_no_credentials_is_held() {
        let limits = Limits::default();
        assert!(BimiUrl::parse("https://brand.example/logo.svg", &limits).is_ok());
        for refused in [
            "http://brand.example/logo.svg",
            "https://user@brand.example/",
            "https://user:pw@brand.example/",
            "https://brand.example@evil.example/",
            "https:///logo.svg",
            "data:image/svg+xml,<svg/>",
            "/logo.svg",
            "https://a.example/1,https://b.example/2",
            "https://brand.example/a b",
            "https://brand.example/\r\nx",
        ] {
            assert_eq!(
                BimiUrl::parse(refused, &limits).unwrap_err().kind(),
                ErrorKind::NotHttps,
                "case {refused:?}"
            );
        }
        let long = format!("https://brand.example/{}", "a".repeat(limits.max_url_len()));
        assert_eq!(
            BimiUrl::parse(&long, &limits).unwrap_err().kind(),
            ErrorKind::TooLong
        );
    }

    #[test]
    fn two_urls_are_equal_when_their_uris_are() {
        let a: BimiUrl = "HTTPS://Brand.Example/x".parse().unwrap();
        let b: BimiUrl = "https://brand.example/x".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(Uri::from(b).host(), Some("brand.example"));
    }
}

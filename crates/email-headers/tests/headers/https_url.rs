//! `HttpsUrl`.

use email_headers::{ErrorKind, HttpsUrl, Limit, Limits};

#[test]
fn only_an_https_url_with_a_host_and_no_credentials_is_one() {
    for ok in [
        "https://example.test/u/abc",
        "https://Example.test/u?x=1",
        "https://[::1]:8443/",
    ] {
        let url: HttpsUrl = ok.parse().expect(ok);
        assert_eq!(url.as_str(), ok);
        assert!(url.as_uri().host().is_some());
    }
    for bad in [
        "http://example.test/",
        "https://user:pw@example.test/",
        "https://user@example.test/",
        "https://",
        "https:///x",
        "/u/abc",
        "example.test/u",
        "mailto:a@example.test",
        "https://exa mple.test/",
        "",
    ] {
        assert_eq!(
            bad.parse::<HttpsUrl>().unwrap_err().kind(),
            ErrorKind::NotHttpsUrl,
            "{bad:?}"
        );
    }
}

#[test]
fn a_url_past_the_length_limit_is_refused() {
    let url = format!("https://example.test/{}", "a".repeat(20_000));
    assert_eq!(
        url.parse::<HttpsUrl>().unwrap_err().kind(),
        ErrorKind::LimitExceeded(Limit::Uri)
    );
    let limits = Limits::default().with_max_uri(64);
    assert!(HttpsUrl::parse("https://example.test/short", &limits).is_ok());
    assert_eq!(
        HttpsUrl::parse(&format!("https://example.test/{}", "a".repeat(64)), &limits)
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded(Limit::Uri)
    );
}

#[test]
fn urls_equal_as_uris_are_equal() {
    let a: HttpsUrl = "https://Example.test/u".parse().unwrap();
    let b: HttpsUrl = "https://example.test/u".parse().unwrap();
    assert_eq!(a, b);
    let uri: http::Uri = a.into();
    assert_eq!(uri.path(), "/u");
}

#[test]
fn a_url_and_an_http_uri_convert_both_ways() {
    let uri: http::Uri = "https://example.test/u?x=1".parse().unwrap();
    let url = HttpsUrl::try_from(uri.clone()).expect("an https uri");
    assert_eq!(url.as_str(), "https://example.test/u?x=1");
    assert_eq!(url.as_ref(), "https://example.test/u?x=1");
    assert_eq!(http::Uri::from(url), uri);
}

#[test]
fn an_http_uri_that_is_not_an_https_url_is_refused() {
    for bad in [
        "http://example.test/",
        "https://user:pw@example.test/",
        "/u/abc",
    ] {
        let uri: http::Uri = bad.parse().expect(bad);
        assert_eq!(
            HttpsUrl::try_from(uri).unwrap_err().kind(),
            ErrorKind::NotHttpsUrl,
            "{bad:?}"
        );
    }
}

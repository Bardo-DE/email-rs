//! `Authentication-Results` (RFC 8601), read from whole messages: which field is believed, and
//! what it says.
//!
//! The receiving provider here is `provider.example`, whose servers write `mx.provider.example`
//! as their authserv-id. Every field a sender could have written sits below the provider's, the
//! way a receiving server's prepended fields sit above the ones that arrived.

use email_headers::mail_parser::{HeaderForm, HeaderName, MessageParser};
use email_headers::{AuthResult, AuthenticationResults, Limits, Resinfo, TrustBasis, Trusted};

/// What the default parser's view of `raw` says; `None` when nothing parses or no field is
/// believed.
fn read(raw: &[u8], trusted: &Trusted) -> Option<AuthenticationResults> {
    let message = MessageParser::new().parse(raw)?;
    AuthenticationResults::from_headers(message.root().headers(), trusted, &Limits::default())
}

fn message(headers: &str) -> Vec<u8> {
    format!(
        "Received: from out.sender.example by mx.provider.example; Fri, 25 Sep 2026 10:00:00 +0000\r\n\
         {headers}\
         From: Ada <ada@sender.example>\r\nTo: me@provider.example\r\nSubject: hello\r\n\r\n\
         Authentication-Results: mx.provider.example; dkim=pass header.d=body.example\r\n"
    )
    .into_bytes()
}

fn provider() -> Trusted {
    Trusted::authserv_ids(["provider.example"])
}

/// (spf, dkim, dmarc) verdicts, `None` for a method the field does not mention.
type Said = (Option<AuthResult>, Option<AuthResult>, Option<AuthResult>);

fn said(results: &AuthenticationResults) -> Said {
    let verdict = |check: &Option<Resinfo>| check.as_ref().map(|c| c.result);
    (
        verdict(&results.spf),
        verdict(&results.dkim),
        verdict(&results.dmarc),
    )
}

use AuthResult::*;

/// `(name, headers, receiver, expected)`. `None` expected: no field is believed.
fn cases() -> Vec<(&'static str, &'static str, Trusted, Option<Said>)> {
    vec![
        (
            "all three pass",
            "Authentication-Results: mx.provider.example;\r\n \
             spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=ada@sender.example;\r\n \
             dkim=pass header.i=@sender.example header.s=s1;\r\n \
             dmarc=pass (p=REJECT) header.from=sender.example\r\n",
            provider(),
            Some((Some(Pass), Some(Pass), Some(Pass))),
        ),
        (
            "all three fail",
            "Authentication-Results: mx.provider.example; spf=fail smtp.mailfrom=sender.example;\r\n \
             dkim=fail reason=\"signature did not verify\" header.d=sender.example;\r\n \
             dmarc=fail header.from=sender.example\r\n",
            provider(),
            Some((Some(Fail), Some(Fail), Some(Fail))),
        ),
        (
            "results of none",
            "Authentication-Results: mx.provider.example; spf=none smtp.mailfrom=sender.example;\r\n \
             dkim=none; dmarc=none header.from=sender.example\r\n",
            provider(),
            Some((Some(None), Some(None), Some(None))),
        ),
        (
            "a field that checked nothing",
            "Authentication-Results: mx.provider.example 1; none\r\n",
            provider(),
            Some((Option::None, Option::None, Option::None)),
        ),
        (
            "softfail, temperror, neutral, and mixed case",
            "Authentication-Results: MX.Provider.Example; SPF=SoftFail smtp.mailfrom=sender.example;\r\n \
             dkim = temperror header.d = sender.example; dmarc=Neutral\r\n",
            provider(),
            Some((Some(SoftFail), Some(TempError), Some(Neutral))),
        ),
        (
            "several fields: an internal hop above the provider's is not the provider",
            "Authentication-Results: relay.elsewhere.example; dmarc=fail\r\n\
             Authentication-Results: mx.provider.example; spf=pass smtp.mailfrom=sender.example;\r\n \
             dkim=pass header.d=sender.example; dmarc=pass header.from=sender.example\r\n",
            provider(),
            Some((Some(Pass), Some(Pass), Some(Pass))),
        ),
        (
            "a forged pass below the trusted fail is ignored",
            "Authentication-Results: mx.provider.example; spf=fail smtp.mailfrom=sender.example;\r\n \
             dkim=none; dmarc=fail header.from=sender.example\r\n\
             DKIM-Signature: v=1; d=sender.example; s=s1; b=AAAA\r\n\
             Authentication-Results: mx.provider.example; spf=pass; dkim=pass; dmarc=pass\r\n",
            provider(),
            Some((Some(Fail), Some(None), Some(Fail))),
        ),
        (
            "a sender's own field, when the provider wrote none, is never believed",
            "Authentication-Results: mx.sender.example; spf=pass; dkim=pass; dmarc=pass\r\n",
            provider(),
            Option::None,
        ),
        (
            "a look-alike authserv-id is somebody else",
            "Authentication-Results: mx.evil-provider.example; spf=pass; dkim=pass; dmarc=pass\r\n\
             Authentication-Results: provider.example.evil.example; dmarc=pass\r\n",
            provider(),
            Option::None,
        ),
        (
            "a pass hidden in a comment or a quoted string is not a result",
            "Authentication-Results: mx.provider.example; spf=fail (dmarc=pass; dkim=pass)\r\n \
             smtp.mailfrom=\"x; dmarc=pass\"; dmarc=fail header.from=sender.example\r\n",
            provider(),
            Some((Some(Fail), Option::None, Some(Fail))),
        ),
        (
            "an encoded word is not decoded into a result",
            "Authentication-Results: mx.provider.example; dmarc=fail\r\n \
             header.from==?utf-8?q?x=3B_dkim=3Dpass?=\r\n",
            provider(),
            Some((Option::None, Option::None, Some(Fail))),
        ),
        (
            "several DKIM signatures: one passing is a pass",
            "Authentication-Results: mx.provider.example; dkim=fail header.d=other.example;\r\n \
             dkim=pass header.d=sender.example; dkim=neutral header.d=third.example\r\n",
            provider(),
            Some((Option::None, Some(Pass), Option::None)),
        ),
        (
            "a version this reader does not know is not read",
            "Authentication-Results: mx.provider.example 2; dmarc=pass\r\n",
            provider(),
            Option::None,
        ),
        (
            "with the receiver unknown, only the topmost field is read",
            "Authentication-Results: mx.somewhere.example; dmarc=fail header.from=sender.example\r\n\
             Authentication-Results: mx.somewhere.example; dmarc=pass header.from=sender.example\r\n",
            Trusted::Unverified,
            Some((Option::None, Option::None, Some(Fail))),
        ),
        (
            "with the receiver unknown, a field with no authserv-id is read",
            "Authentication-Results: spf=pass (sender IP is 192.0.2.1)\r\n \
             smtp.mailfrom=sender.example; dkim=pass (signature was verified)\r\n \
             header.d=sender.example;dmarc=pass action=none header.from=sender.example\r\n",
            Trusted::Unverified,
            Some((Some(Pass), Some(Pass), Some(Pass))),
        ),
        (
            "a field with no authserv-id never matches a known receiver",
            "Authentication-Results: spf=pass smtp.mailfrom=sender.example; dmarc=pass\r\n",
            provider(),
            Option::None,
        ),
        ("no field at all", "", provider(), Option::None),
        (
            "no field at all, receiver unknown",
            "",
            Trusted::Unverified,
            Option::None,
        ),
    ]
}

#[test]
fn the_believed_field_says_what_it_says() {
    for (name, headers, receiver, want) in cases() {
        let got = read(&message(headers), &receiver);
        assert_eq!(got.as_ref().map(said), want, "case: {name}\n{got:#?}");
    }
}

#[test]
fn the_domains_each_check_was_about_are_kept() {
    let raw = message(
        "Authentication-Results: mx.provider.example;\r\n \
         spf=pass smtp.mailfrom=bounce@Mail.Sender.Example;\r\n \
         dkim=pass header.i=@signer.example; dmarc=pass header.from=sender.example\r\n",
    );
    let got = read(&raw, &provider()).expect("the provider's field is read");
    assert_eq!(got.authserv_id.as_deref(), Some("mx.provider.example"));
    let domain = |check: &Option<Resinfo>| check.as_ref().and_then(|c| c.domain.clone());
    assert_eq!(domain(&got.spf).as_deref(), Some("mail.sender.example"));
    assert_eq!(domain(&got.dkim).as_deref(), Some("signer.example"));
    assert_eq!(domain(&got.dmarc).as_deref(), Some("sender.example"));
}

#[test]
fn hostile_bytes_are_never_a_panic() {
    let inputs: &[&[u8]] = &[
        b"",
        b"\0\0\0",
        b"Authentication-Results:\r\n\r\n",
        b"Authentication-Results: ;;;;=\r\n\r\n",
        b"Authentication-Results: (((((\r\n\r\n",
        b"Authentication-Results: \"unterminated; dkim=pass\r\n\r\n",
        b"Authentication-Results: a; =pass; dkim=; spf\r\n\r\n",
        b"Authentication-Results: \xff\xfe; dkim=\xffpass\r\n\r\n",
    ];
    for raw in inputs {
        let _ = read(raw, &Trusted::Unverified);
        let _ = read(raw, &provider());
    }
}

#[test]
fn only_the_topmost_fields_are_looked_at() {
    // The provider's own field sits under nine others from elsewhere: past the limit, so none is
    // believed.
    let mut headers = String::new();
    for _ in 0..9 {
        headers.push_str("Authentication-Results: mx.elsewhere.example; dmarc=pass header.from=sender.example\r\n");
    }
    headers.push_str(
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n",
    );
    let raw = message(&headers);
    assert_eq!(read(&raw, &provider()), Option::None);
}

#[test]
fn the_trusted_domains_are_compared_without_case() {
    let raw = message(
        "Authentication-Results: MX.Provider.Example; dmarc=pass header.from=sender.example\r\n",
    );
    assert!(read(&raw, &Trusted::authserv_ids(["PROVIDER.example."])).is_some());
    // A variant built by hand, not through the constructor, is compared the same way.
    assert!(
        read(
            &raw,
            &Trusted::AuthservIds(vec!["Provider.Example".to_owned()])
        )
        .is_some()
    );
}

#[test]
fn dmarc_speaks_only_for_the_domain_it_passed() {
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n",
    );
    let got = read(&raw, &provider()).unwrap();
    assert!(got.dmarc_passed_for("sender.example"));
    assert!(got.dmarc_passed_for("SENDER.example."));
    assert!(!got.dmarc_passed_for("other.example"));
    // Whole labels, and only the domain it passed for.
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=evil-brand.example\r\n",
    );
    let got = read(&raw, &provider()).unwrap();
    assert!(!got.dmarc_passed_for("brand.example"));
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=fail header.from=brand.example\r\n",
    );
    let got = read(&raw, &provider()).unwrap();
    assert!(!got.dmarc_passed_for("brand.example"));
    assert!(!AuthenticationResults::default().dmarc_passed_for("brand.example"));
}

/// The default parser, and one that gives `name` each form a caller might set.
fn parsers_for(name: &HeaderName<'static>) -> Vec<(&'static str, MessageParser)> {
    let mut parsers = vec![("default", MessageParser::new())];
    for (label, form) in [
        ("raw", HeaderForm::Raw),
        ("text", HeaderForm::Text),
        ("addresses", HeaderForm::Addresses),
        ("ignore", HeaderForm::Ignore),
    ] {
        parsers.push((label, MessageParser::new().header(name.clone(), form)));
    }
    parsers
}

#[test]
fn the_form_the_parser_gave_the_field_changes_nothing() {
    let raw = message(
        "Authentication-Results: mx.provider.example;\r\n \
         spf=pass smtp.mailfrom=sender.example;\r\n \
         dkim=pass header.d=sender.example; dmarc=fail header.from=sender.example\r\n",
    );
    let want = read(&raw, &provider());
    assert_eq!(
        want.as_ref().map(said),
        Some((Some(Pass), Some(Pass), Some(Fail)))
    );
    for (label, parser) in parsers_for(&HeaderName::AuthenticationResults) {
        let parsed = parser.parse(&raw).expect("a message");
        let got = AuthenticationResults::from_headers(
            parsed.root().headers(),
            &provider(),
            &Limits::default(),
        );
        assert_eq!(got, want, "form: {label}");
    }
}

#[test]
fn an_ignored_field_is_kept_and_read_all_the_same() {
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n",
    );
    let parser = MessageParser::new().header(HeaderName::AuthenticationResults, HeaderForm::Ignore);
    let parsed = parser.parse(&raw).expect("a message");
    let header = parsed
        .root()
        .headers()
        .get(HeaderName::AuthenticationResults)
        .expect("the header is kept");
    assert!(
        header.value().is_empty(),
        "Ignore leaves the parsed value empty"
    );
    let got = AuthenticationResults::from_headers(
        parsed.root().headers(),
        &provider(),
        &Limits::default(),
    )
    .expect("the raw bytes are read");
    assert!(got.dmarc_passed_for("sender.example"));
}

#[test]
fn the_from_domain_is_read_whatever_form_the_parser_gave_from() {
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n",
    );
    for (label, parser) in parsers_for(&HeaderName::From) {
        let parsed = parser.parse(&raw).expect("a message");
        let got = AuthenticationResults::from_headers(
            parsed.root().headers(),
            &provider(),
            &Limits::default(),
        )
        .expect("a field");
        assert_eq!(
            got.from_domain.as_deref(),
            Some("sender.example"),
            "form: {label}"
        );
    }
}

#[test]
fn an_encoded_word_in_a_comment_is_not_decoded_into_a_pass() {
    // `=29=3B_dkim=3Dpass_=28` is `); dkim=pass (`: read as text, it closes the comment and
    // writes a result of its own.
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=fail ( =?utf-8?q?=29=3B_dkim=3Dpass_=28?= )\r\n \
         header.from=sender.example\r\n",
    );
    let text = MessageParser::new().header(HeaderName::AuthenticationResults, HeaderForm::Text);
    let parsed = text.parse(&raw).expect("a message");
    let decoded = parsed
        .root()
        .headers()
        .value(HeaderName::AuthenticationResults)
        .and_then(|value| value.as_text().map(str::to_owned))
        .expect("text form");
    assert!(
        decoded.contains("dkim=pass"),
        "the text form decodes it: {decoded}"
    );
    for (label, parser) in parsers_for(&HeaderName::AuthenticationResults) {
        let parsed = parser.parse(&raw).expect("a message");
        let got = AuthenticationResults::from_headers(
            parsed.root().headers(),
            &provider(),
            &Limits::default(),
        )
        .expect("a field");
        assert_eq!(got.dkim, Option::None, "form: {label}");
        assert_eq!(
            got.dmarc.map(|check| check.result),
            Some(Fail),
            "form: {label}"
        );
    }
}

#[test]
fn a_result_word_is_parsed_without_regard_to_case() {
    for (word, want) in [
        ("pass", Pass),
        ("PASS", Pass),
        ("fail", Fail),
        ("hardfail", Fail),
        ("softfail", SoftFail),
        ("neutral", Neutral),
        ("none", AuthResult::None),
        ("temperror", TempError),
        ("permerror", PermError),
        ("policy", Policy),
    ] {
        assert_eq!(word.parse::<AuthResult>(), Ok(want), "{word}");
    }
    for word in ["", "passed", "unknown", "pass "] {
        assert_eq!(
            word.parse::<AuthResult>().map_err(|error| error.kind()),
            Err(email_headers::ErrorKind::NotAuthResult),
            "{word:?}"
        );
    }
}

#[test]
fn the_result_says_which_basis_it_was_read_under() {
    let raw = message(
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n",
    );
    assert_eq!(
        read(&raw, &provider()).unwrap().basis,
        TrustBasis::AuthservId
    );
    assert_eq!(
        read(&raw, &Trusted::exact_authserv_ids(["mx.provider.example"]))
            .unwrap()
            .basis,
        TrustBasis::AuthservId
    );
    assert_eq!(
        read(&raw, &Trusted::Unverified).unwrap().basis,
        TrustBasis::Unverified
    );
}

#[test]
fn an_exact_authserv_id_does_not_trust_the_names_under_it() {
    let raw = message(
        "Authentication-Results: other.provider.example; dmarc=pass header.from=sender.example\r\n",
    );
    assert!(read(&raw, &provider()).is_some());
    assert_eq!(
        read(&raw, &Trusted::exact_authserv_ids(["provider.example"])),
        Option::None
    );
    assert!(
        read(
            &raw,
            &Trusted::exact_authserv_ids(["Other.Provider.Example."])
        )
        .is_some()
    );
}

#[test]
fn an_authserv_id_that_is_no_host_name_is_not_read() {
    for id in [
        "\"mx.provider.example evil\"",
        "\"mx.provider.example;x\"",
        "mx_provider.example",
        "-mx.provider.example",
        "mx..provider.example",
        "mx.provider.example-",
        "\"\"",
    ] {
        let raw = message(&format!(
            "Authentication-Results: {id}; dmarc=pass header.from=sender.example\r\n"
        ));
        assert_eq!(read(&raw, &Trusted::Unverified), Option::None, "id {id}");
        assert_eq!(read(&raw, &provider()), Option::None, "id {id}");
    }
}

#[test]
fn two_results_of_one_method_that_differ_are_none_not_a_pass() {
    // DMARC: a fail and a pass, in either order; the same result about two domains.
    for headers in [
        "Authentication-Results: mx.provider.example; dmarc=fail header.from=sender.example;\r\n \
         dmarc=pass header.from=sender.example\r\n",
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example;\r\n \
         dmarc=fail header.from=sender.example\r\n",
        "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example;\r\n \
         dmarc=pass header.from=evil.example\r\n",
    ] {
        let got = read(&message(headers), &provider()).unwrap();
        assert_eq!(got.dmarc, Option::None, "{headers}");
        assert!(!got.dmarc_passed_for("sender.example"), "{headers}");
        assert!(!got.dmarc_passes(), "{headers}");
    }
    let got = read(
        &message(
            "Authentication-Results: mx.provider.example; spf=fail smtp.mailfrom=sender.example;\r\n \
             spf=pass smtp.mailfrom=sender.example\r\n",
        ),
        &provider(),
    )
    .unwrap();
    assert_eq!(got.spf, Option::None);
    // The same result twice is just that result.
    let got = read(
        &message(
            "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example;\r\n \
             dmarc=pass header.from=sender.example\r\n",
        ),
        &provider(),
    )
    .unwrap();
    assert!(got.dmarc_passes());
}

#[test]
fn two_from_fields_have_no_from_domain() {
    let one =
        b"Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n\
                From: a@sender.example\r\n\r\nbody";
    let got = read(one, &provider()).unwrap();
    assert_eq!(got.from_domain.as_deref(), Some("sender.example"));
    assert!(got.dmarc_passes());
    let two =
        b"Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n\
                From: a@sender.example\r\nFrom: b@evil.example\r\n\r\nbody";
    let got = read(two, &provider()).unwrap();
    assert_eq!(got.from_domain, Option::None);
    assert!(!got.dmarc_passes());
    let several =
        b"Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n\
                    From: a@sender.example, b@evil.example\r\n\r\nbody";
    assert!(!read(several, &provider()).unwrap().dmarc_passes());
    let none = b"Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example\r\n\r\nbody";
    assert!(!read(none, &provider()).unwrap().dmarc_passes());
}

#[test]
fn white_space_around_an_equals_is_accepted_only_after_the_method() {
    let got = read(
        &message(
            "Authentication-Results: mx.provider.example; dmarc = pass header.from = sender.example\r\n",
        ),
        &provider(),
    )
    .unwrap();
    assert_eq!(got.dmarc.as_ref().map(|d| d.result), Some(Pass));
    // The property is not `ptype.property=value`, so no domain is tied to the pass.
    assert_eq!(
        got.dmarc.as_ref().and_then(|d| d.domain.as_deref()),
        Option::None
    );
    assert!(!got.dmarc_passed_for("sender.example"));
    // A bare `x=` before a method word cannot join into one.
    let got = read(
        &message(
            "Authentication-Results: mx.provider.example; dmarc=fail header.from=sender.example header.b= dkim=pass\r\n",
        ),
        &provider(),
    )
    .unwrap();
    assert_eq!(got.dkim, Option::None);
}

#[test]
fn a_result_is_written_as_rfc_8601_writes_it() {
    for (result, word) in [
        (Pass, "pass"),
        (Fail, "fail"),
        (SoftFail, "softfail"),
        (Neutral, "neutral"),
        (AuthResult::None, "none"),
        (TempError, "temperror"),
        (PermError, "permerror"),
        (Policy, "policy"),
        (Unknown, "unknown"),
    ] {
        assert_eq!(result.to_string(), word);
        assert_eq!(result.as_str(), word);
    }
}

/// RFC 8601: an SPF check of the envelope sender and one of the HELO name are two results about
/// two things, and may differ; only two about the same property that differ contradict. The one
/// reported is `smtp.mailfrom`'s.
#[test]
fn spf_results_about_different_properties_do_not_contradict() {
    let spf = |fields: &str| {
        let headers = format!("Authentication-Results: mx.provider.example; {fields}\r\n");
        read(&message(&headers), &provider()).unwrap().spf
    };
    let verdict = |check: Option<Resinfo>| check.map(|c| (c.result, c.domain));
    let pass = |domain: &str| Some((AuthResult::Pass, Some(domain.to_owned())));
    // Either order: the envelope sender is reported.
    assert_eq!(
        verdict(spf(
            "spf=fail smtp.helo=mta.sender.example; spf=pass smtp.mailfrom=sender.example"
        )),
        pass("sender.example")
    );
    assert_eq!(
        verdict(spf(
            "spf=pass smtp.mailfrom=sender.example; spf=fail smtp.helo=mta.sender.example"
        )),
        pass("sender.example")
    );
    // Only the HELO result: it is the one.
    assert_eq!(
        verdict(spf("spf=pass smtp.helo=mta.sender.example")),
        pass("mta.sender.example")
    );
    // Two about the same property that differ: none.
    assert_eq!(
        spf("spf=pass smtp.mailfrom=sender.example; spf=fail smtp.mailfrom=sender.example"),
        Option::None
    );
    assert_eq!(
        spf("spf=pass smtp.mailfrom=sender.example; spf=pass smtp.mailfrom=evil.example"),
        Option::None
    );
    assert_eq!(
        spf(
            "spf=pass smtp.helo=a.example; spf=fail smtp.helo=a.example; spf=pass smtp.mailfrom=sender.example"
        ),
        Option::None
    );
    // One that names no property may be about either: it must agree with the other.
    assert_eq!(
        spf("spf=pass; spf=fail smtp.mailfrom=sender.example"),
        Option::None
    );
}

/// DMARC is about `header.from` alone: two results differ, or they do not.
#[test]
fn two_dmarc_results_about_header_from_that_differ_are_none() {
    let headers = "Authentication-Results: mx.provider.example; dmarc=pass header.from=sender.example;\r\n \
                   dmarc=fail header.from=sender.example\r\n";
    assert_eq!(
        read(&message(headers), &provider()).unwrap().dmarc,
        Option::None
    );
}

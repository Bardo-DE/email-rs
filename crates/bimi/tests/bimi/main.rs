//! The README's flow with the TXT strings a real name publishes.

use bimi::{
    AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, ErrorKind, Limits, Selection, enforced,
};

const BIMI: &str = "v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem";

#[test]
fn a_brand_with_a_logo_and_a_reject_policy_shows_it() {
    let bimi_txts = ["google-site-verification=abc123", BIMI];
    let record = BimiRecord::select(bimi_txts, &Limits::default())
        .into_record()
        .unwrap();
    assert_eq!(
        record.location.as_ref().map(bimi::BimiUrl::as_str),
        Some("https://brand.example/logo.svg")
    );
    assert_eq!(
        record.evidence.as_ref().and_then(|u| u.as_uri().host()),
        Some("brand.example")
    );
    assert!(!record.declined);

    let dmarc_txts = ["v=DMARC1; p=reject; rua=mailto:dmarc@brand.example; pct=100"];
    let dmarc = DmarcRecord::select(dmarc_txts, &Limits::default())
        .into_record()
        .unwrap();
    assert_eq!(dmarc.policy, DmarcPolicy::Reject);
    assert!(enforced(AuthorDomain::Organizational(Some(&dmarc))));
    assert!(enforced(AuthorDomain::Subdomain {
        own: &Selection::Absent,
        organizational: Some(&dmarc),
    }));
}

#[test]
fn a_monitoring_policy_shows_no_logo() {
    let dmarc = DmarcRecord::select(
        ["v=DMARC1; p=none; rua=mailto:d@brand.example"],
        &Limits::default(),
    )
    .into_record()
    .unwrap();
    assert!(!enforced(AuthorDomain::Organizational(Some(&dmarc))));
}

#[test]
fn two_dmarc_records_are_no_policy_even_when_one_is_broken() {
    assert_eq!(
        DmarcRecord::select(
            ["v=DMARC1; rua=x", "v=DMARC1; p=reject"],
            &Limits::default()
        ),
        Selection::Ambiguous
    );
}

/// A subdomain that published several `_dmarc` records, or a broken one, published something:
/// it does not inherit the organizational policy.
#[test]
fn a_subdomain_with_an_ambiguous_or_broken_record_does_not_inherit() {
    let limits = Limits::default();
    let org = DmarcRecord::select(["v=DMARC1; p=reject"], &limits)
        .into_record()
        .unwrap();
    for own_txts in [
        vec!["v=DMARC1; p=reject", "v=DMARC1; p=reject"],
        vec!["v=DMARC1; rua=mailto:d@brand.example"],
    ] {
        let own = DmarcRecord::select(own_txts, &limits);
        assert!(!enforced(AuthorDomain::Subdomain {
            own: &own,
            organizational: Some(&org),
        }));
    }
    let none = DmarcRecord::select([] as [&str; 0], &limits);
    assert!(enforced(AuthorDomain::Subdomain {
        own: &none,
        organizational: Some(&org),
    }));
}

#[test]
fn a_broken_pct_keeps_the_record_but_earns_no_logo() {
    let dmarc = DmarcRecord::select(["v=DMARC1; p=reject; pct=abc; sp=x"], &Limits::default())
        .into_record()
        .unwrap();
    assert_eq!(dmarc.percent, 100);
    assert!(dmarc.malformed);
    assert!(!enforced(AuthorDomain::Organizational(Some(&dmarc))));
}

#[test]
fn a_declination_is_a_record_that_says_no_logo() {
    let limits = Limits::default();
    let declined = BimiRecord::select(["v=BIMI1; l=;"], &limits)
        .into_record()
        .unwrap();
    assert!(declined.declined && declined.location.is_none());
    assert_eq!(
        BimiRecord::select([] as [&str; 0], &limits),
        Selection::Absent
    );
}

#[test]
fn an_unrelated_long_string_is_skipped_and_a_broken_record_is_reported() {
    let limits = Limits::default();
    let long = format!(
        "v=spf1 {}",
        "ip4:192.0.2.1 ".repeat(limits.max_record_len())
    );
    assert!(
        BimiRecord::select([long.as_str(), BIMI], &limits)
            .record()
            .is_some()
    );
    let Selection::Invalid(broken) =
        BimiRecord::select(["v=BIMI1; l=http://brand.example/logo.svg"], &limits)
    else {
        panic!("a broken record is invalid");
    };
    assert_eq!(broken.kind(), ErrorKind::NotHttps);
}

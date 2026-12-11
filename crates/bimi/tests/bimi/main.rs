//! The README's flow with the TXT strings a real name publishes.

use bimi::{AuthorDomain, BimiRecord, DmarcPolicy, DmarcRecord, ErrorKind, Limits, enforced};

const BIMI: &str = "v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem";

#[test]
fn a_brand_with_a_logo_and_a_reject_policy_shows_it() {
    let bimi_txts = ["google-site-verification=abc123", BIMI];
    let record = BimiRecord::select(bimi_txts, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        record.location.as_ref().map(ToString::to_string).as_deref(),
        Some("https://brand.example/logo.svg")
    );
    assert_eq!(
        record.evidence.as_ref().and_then(|u| u.host()),
        Some("brand.example")
    );

    let dmarc_txts = ["v=DMARC1; p=reject; rua=mailto:dmarc@brand.example; pct=100"];
    let dmarc = DmarcRecord::select(dmarc_txts, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(dmarc.policy, DmarcPolicy::Reject);
    assert!(enforced(AuthorDomain::Organizational(Some(&dmarc))));
    assert!(enforced(AuthorDomain::Subdomain {
        own: None,
        organizational: Some(&dmarc),
    }));
}

#[test]
fn a_monitoring_policy_shows_no_logo() {
    let dmarc = DmarcRecord::select(
        ["v=DMARC1; p=none; rua=mailto:d@brand.example"],
        &Limits::default(),
    )
    .unwrap()
    .unwrap();
    assert!(!enforced(AuthorDomain::Organizational(Some(&dmarc))));
}

#[test]
fn two_dmarc_records_are_no_policy_even_when_one_is_broken() {
    assert!(
        DmarcRecord::select(
            ["v=DMARC1; rua=x", "v=DMARC1; p=reject"],
            &Limits::default()
        )
        .is_none()
    );
}

#[test]
fn a_broken_pct_does_not_void_the_policy() {
    let dmarc = DmarcRecord::select(["v=DMARC1; p=reject; pct=abc; sp=x"], &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(dmarc.percent, 100);
    assert!(enforced(AuthorDomain::Organizational(Some(&dmarc))));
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
            .unwrap()
            .is_ok()
    );
    let broken = BimiRecord::select(["v=BIMI1; l=http://brand.example/logo.svg"], &limits)
        .unwrap()
        .unwrap_err();
    assert!(matches!(broken.kind(), ErrorKind::NotHttps(_)));
}

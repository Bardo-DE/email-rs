//! `bimi`: the BIMI and DMARC TXT records, and the rule that says a policy is enforced.

use bimi::{
    AuthorDomain, BimiRecord, BimiUrl, DmarcPolicy, DmarcRecord, ErrorKind, Limits, Result,
    Selection, enforced,
};

fn limits() -> [Limits; 2] {
    [
        Limits::default(),
        Limits::default()
            .with_max_record_len(96)
            .with_max_records(3)
            .with_max_url_len(40),
    ]
}

/// Text through `BimiRecord::parse`, `DmarcRecord::parse`, both `select`s over its lines, and
/// `enforced` over the policies that come out.
///
/// Asserts that a record read is within `Limits` (its length, its URLs' length, `https:` with a
/// host and no credentials), that `select` is exactly "one candidate among at most
/// `max_records` strings", and that `enforced` is the rule the crate documents.
pub fn bimi_records(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut policies = Vec::new();
    for limits in limits() {
        // The whole text as one record, and each line as one: a corpus file can hold many.
        for txt in std::iter::once(&*text).chain(lines.iter().copied()) {
            check_bimi(txt, BimiRecord::parse(txt, &limits), &limits);
            let dmarc = DmarcRecord::parse(txt, &limits);
            check_dmarc(txt, &dmarc, &limits);
            policies.extend(dmarc.ok());
        }
        check_select_bimi(&lines, &limits);
        check_select_dmarc(&lines, &limits);
    }
    // Every pair is checked: a few distinct policies cover it.
    policies.truncate(24);
    check_enforced(&policies);
}

fn check_url(url: &BimiUrl, limits: &Limits) {
    let text = url.as_str();
    assert!(
        text.len() <= limits.max_url_len(),
        "{text} is past max_url_len"
    );
    assert!(
        !text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ','),
        "{text:?} holds white space, a control character or a comma"
    );
    let uri = url.as_uri();
    assert!(
        uri.scheme_str()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https")),
        "{text}"
    );
    assert!(uri.host().is_some_and(|host| !host.is_empty()), "{text}");
    assert!(
        uri.authority()
            .is_some_and(|authority| !authority.as_str().contains('@')),
        "credentials in {text}"
    );
}

fn check_bimi(txt: &str, record: Result<BimiRecord>, limits: &Limits) {
    match record {
        Ok(record) => {
            assert!(
                txt.len() <= limits.max_record_len(),
                "a record past max_record_len"
            );
            for url in record.location.iter().chain(&record.evidence) {
                check_url(url, limits);
            }
            // A declination is `l=` empty: there is no location to fetch.
            if record.declined {
                assert!(record.location.is_none(), "a declination with a location");
            }
        }
        Err(error) => {
            // `parse` says which of its refusals this is; a record that is not BIMI is refused
            // before anything else is looked at.
            if matches!(error.kind(), ErrorKind::TooLong) {
                assert!(
                    txt.len() > limits.max_record_len() || txt.len() > limits.max_url_len(),
                    "TooLong for {} bytes",
                    txt.len()
                );
            }
        }
    }
}

fn check_dmarc(txt: &str, record: &Result<DmarcRecord>, limits: &Limits) {
    match record {
        Ok(record) => {
            assert!(
                txt.len() <= limits.max_record_len(),
                "a record past max_record_len"
            );
            assert!(record.percent <= 100, "pct={}", record.percent);
        }
        Err(error) => {
            if matches!(error.kind(), ErrorKind::TooLong) {
                assert!(txt.len() > limits.max_record_len());
            }
        }
    }
}

/// What `select` says of `lines`, worked out from `parse`, whose `NotBimi` / `NotDmarc` says
/// "not a candidate": none is `Absent`, more than one candidate (or more strings than
/// `max_records`) is `Ambiguous`, one is `Record` or `Invalid` as it parses. Compared as `Debug`
/// text, so the comparison does not depend on how a `BimiUrl` compares.
fn expected<T>(
    lines: &[&str],
    limits: &Limits,
    parse: impl Fn(&str, &Limits) -> Result<T>,
    not_candidate: ErrorKind,
) -> Selection<T> {
    if lines.len() > limits.max_records() {
        return Selection::Ambiguous;
    }
    let mut candidates = lines
        .iter()
        .map(|txt| parse(txt, limits))
        .filter(|parsed| !matches!(parsed.as_ref().map_err(|e| e.kind()), Err(kind) if kind == not_candidate));
    match (candidates.next(), candidates.next()) {
        (None, _) => Selection::Absent,
        (Some(_), Some(_)) => Selection::Ambiguous,
        (Some(Ok(record)), None) => Selection::Record(record),
        (Some(Err(error)), None) => Selection::Invalid(error),
    }
}

fn check_select_bimi(lines: &[&str], limits: &Limits) {
    let want = expected(lines, limits, BimiRecord::parse, ErrorKind::NotBimi);
    let got = BimiRecord::select(lines.iter().copied(), limits);
    assert_eq!(format!("{got:?}"), format!("{want:?}"));
}

fn check_select_dmarc(lines: &[&str], limits: &Limits) {
    let want = expected(lines, limits, DmarcRecord::parse, ErrorKind::NotDmarc);
    let got = DmarcRecord::select(lines.iter().copied(), limits);
    assert_eq!(format!("{got:?}"), format!("{want:?}"));
}

/// "Enforcement means `p=reject`, or `p=quarantine` with `pct=100`", at both levels for a
/// subdomain, no record anywhere in the chain means no logo, and doubt is no enforcement: a
/// malformed record, and a subdomain whose own record is several or broken, are never enforced.
fn check_enforced(records: &[DmarcRecord]) {
    let strict = |policy: DmarcPolicy, percent: u8| match policy {
        DmarcPolicy::Reject => true,
        DmarcPolicy::Quarantine => percent == 100,
        _ => false,
    };
    let own_policy =
        |record: &DmarcRecord| !record.malformed && strict(record.policy, record.percent);
    let subdomain_policy = |record: &DmarcRecord| {
        !record.malformed
            && strict(
                record.subdomain_policy.unwrap_or(record.policy),
                record.percent,
            )
    };
    let no_record: Selection<DmarcRecord> = Selection::Absent;
    let several: Selection<DmarcRecord> = Selection::Ambiguous;
    // A record that does not read: whatever `select` makes of it, only a `Record` counts.
    let broken = DmarcRecord::select(["v=DMARC1; p=bogus"], &Limits::default());
    assert!(!enforced(AuthorDomain::Organizational(None)));
    assert!(!enforced(AuthorDomain::Subdomain {
        own: &no_record,
        organizational: None,
    }));
    for org in records {
        assert_eq!(
            enforced(AuthorDomain::Organizational(Some(org))),
            own_policy(org)
        );
        if org.malformed {
            assert!(!enforced(AuthorDomain::Organizational(Some(org))));
        }
        let org_ok = own_policy(org) && subdomain_policy(org);
        assert_eq!(
            enforced(AuthorDomain::Subdomain {
                own: &no_record,
                organizational: Some(org),
            }),
            org_ok
        );
        assert!(!enforced(AuthorDomain::Subdomain {
            own: &several,
            organizational: Some(org),
        }));
        assert_eq!(
            enforced(AuthorDomain::Subdomain {
                own: &broken,
                organizational: Some(org),
            }),
            org_ok && broken.record().is_some_and(own_policy)
        );
        for own in records {
            let own = Selection::Record(own.clone());
            let governing = own.record().is_some_and(own_policy);
            assert_eq!(
                enforced(AuthorDomain::Subdomain {
                    own: &own,
                    organizational: Some(org),
                }),
                org_ok && governing
            );
        }
    }
}

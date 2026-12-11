//! Instants as `std::time::SystemTime`, converted without ever panicking.
//!
//! Every comparison in this crate is made in whole seconds since the Unix epoch, in `u64`: what
//! OpenPGP (RFC 9580 section 3.5) and X.509 (RFC 5280 section 4.1.2.5) both count in. A time
//! before the epoch is 0, and one past the last instant X.509 can write (the end of year 9999) is
//! that instant, so arithmetic on them saturates instead of overflowing.

use std::time::{SystemTime, UNIX_EPOCH};

/// 9999-12-31T23:59:59Z, the last instant a `GeneralizedTime` can hold.
const LAST: u64 = 253_402_300_799;

/// Whole seconds since the epoch; 0 for an instant before it.
pub(crate) fn unix_secs(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
        .min(LAST)
}

/// The instant `secs` seconds after the epoch, saturating at the end of year 9999.
#[cfg(any(feature = "openpgp", feature = "testing", test))]
pub(crate) fn from_unix_secs(secs: u64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(secs.min(LAST))
}

/// `at` as RFC 3339 in UTC, `2026-09-24T12:00:00Z`: how a message that names an instant says it.
#[cfg(any(feature = "smime", test))]
pub(crate) fn rfc3339(at: SystemTime) -> String {
    let secs = unix_secs(at);
    let (year, month, day) = civil_from_days(i64::try_from(secs / 86_400).unwrap_or(0));
    let rest = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The proleptic Gregorian date of `days` since 1970-01-01 (Howard Hinnant's `civil_from_days`).
#[cfg(any(feature = "smime", test))]
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `year`-`month`-`day` at `hour` o'clock UTC, for the tests' fixed dates (Howard Hinnant's
/// `days_from_civil`).
#[cfg(any(feature = "testing", test))]
pub(crate) fn from_civil(year: i64, month: i64, day: i64, hour: u64) -> SystemTime {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    from_unix_secs(u64::try_from(days).unwrap_or(0) * 86_400 + hour * 3600)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_extremes_saturate_instead_of_panicking() {
        assert_eq!(unix_secs(UNIX_EPOCH), 0);
        assert_eq!(from_unix_secs(u64::MAX), from_unix_secs(LAST));
        assert_eq!(unix_secs(from_unix_secs(u64::MAX)), LAST);
        let before = UNIX_EPOCH - Duration::from_secs(5);
        assert_eq!(unix_secs(before), 0);
    }

    #[test]
    fn dates_are_written_and_read_back() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339(from_unix_secs(1_609_459_200)),
            "2021-01-01T00:00:00Z"
        );
        assert_eq!(rfc3339(from_unix_secs(u64::MAX)), "9999-12-31T23:59:59Z");
        assert_eq!(from_civil(2021, 1, 1, 0), from_unix_secs(1_609_459_200));
        assert_eq!(rfc3339(from_civil(2026, 9, 24, 17)), "2026-09-24T17:00:00Z");
        assert_eq!(rfc3339(from_civil(2024, 2, 29, 12)), "2024-02-29T12:00:00Z");
    }
}

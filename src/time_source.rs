//! Clock and RFC 3339 rendering (jiff only).
//!
//! CHRONO-JIFF-DUALRUN.md deletion step (RUSTSEC-2026-0543): jiff is the
//! only engine. The renderer reproduces chrono's `DateTime::to_rfc3339`
//! bytes (`SecondsFormat::AutoSi` fraction, `+00:00` offset) so hashes of
//! entries written before the switch verify unchanged. The differential
//! evidence (0 byte mismatches over the 537-instant corpus inside jiff's
//! range) stays in `CHRONO-JIFF-DUALRUN.md`.

use jiff::Timestamp;

/// Current UTC time.
#[must_use]
pub fn now() -> Timestamp {
    Timestamp::now()
}

/// RFC 3339 bytes exactly as chrono's `DateTime::to_rfc3339` rendered them
/// (`SecondsFormat::AutoSi`: no fraction for zero, else 3/6/9 digits, and a
/// `+00:00` offset). Hash stability depends on these bytes; jiff's own
/// `Display` writes `Z` and a variable fraction, so it must not be used
/// here.
#[must_use]
pub fn rfc3339(t: Timestamp) -> String {
    let dt = t.to_zoned_datetime(jiff::tz::TimeZone::UTC).datetime();
    let year = dt.year();
    let mut out = if year < 0 {
        format!("-{:04}", year.unsigned_abs())
    } else {
        format!("{year:04}")
    };
    out.push_str(&format!(
        "-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ));
    // chrono `AutoSi`: no fraction for zero, else 3/6/9 digits, the
    // shortest exact width.
    let subsec = t.subsec_nanosecond().unsigned_abs();
    if subsec == 0 {
        // no fraction
    } else if subsec % 1_000_000 == 0 {
        out.push_str(&format!(".{:03}", subsec / 1_000_000));
    } else if subsec % 1_000 == 0 {
        out.push_str(&format!(".{:06}", subsec / 1_000));
    } else {
        out.push_str(&format!(".{subsec:09}"));
    }
    out.push_str("+00:00");
    out
}

#[cfg(test)]
mod tests {
    use super::{now, rfc3339};
    use jiff::Timestamp;

    #[test]
    fn renders_the_chrono_bytes() {
        // 1795232400 = 2026-11-21T03:40:00Z; fraction groups 3/6/9.
        let t = Timestamp::from_second(1_795_232_400).unwrap();
        assert_eq!(rfc3339(t), "2026-11-21T03:40:00+00:00");
        let milli = Timestamp::new(1_795_232_400, 123_000_000).unwrap();
        assert_eq!(rfc3339(milli), "2026-11-21T03:40:00.123+00:00");
        let micro = Timestamp::new(1_795_232_400, 123_456_000).unwrap();
        assert_eq!(rfc3339(micro), "2026-11-21T03:40:00.123456+00:00");
        let nano = Timestamp::new(1_795_232_400, 123_456_789).unwrap();
        assert_eq!(rfc3339(nano), "2026-11-21T03:40:00.123456789+00:00");
        // The epoch.
        assert_eq!(rfc3339(Timestamp::UNIX_EPOCH), "1970-01-01T00:00:00+00:00");
        // Astronomical year 0 (1 BC): chrono's %Y prints a plain 0000.
        let y0 = Timestamp::new(-62_167_219_200, 0).unwrap();
        assert_eq!(rfc3339(y0), "0000-01-01T00:00:00+00:00");
        // One day earlier is year -1 (2 BC): chrono's signed form.
        let bc = Timestamp::new(-62_167_305_600, 0).unwrap();
        assert_eq!(rfc3339(bc), "-0001-12-31T00:00:00+00:00");
    }

    #[test]
    fn now_agrees_within_one_second() {
        let wall = now().as_second();
        let std_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((wall - std_epoch).abs() <= 1);
    }
}

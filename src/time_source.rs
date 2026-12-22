//! Clock and RFC 3339 rendering, dual-run chrono/jiff.
//!
//! The public API stays chrono-typed for one release (serde and sqlx
//! compatibility), so the dual run switches the engine instead of the
//! type: under the `jiff` feature the instant is read and rendered by
//! jiff, then handed back as `DateTime<Utc>` at the boundary. The chrono
//! path stays compiled for the default feature, for the differential and
//! for instants outside jiff's representable range.
//! See `CHRONO-JIFF-DUALRUN.md`.

use chrono::{DateTime, Utc};

/// Current UTC time via chrono (default engine).
#[cfg(not(feature = "jiff"))]
pub fn now() -> DateTime<Utc> {
    Utc::now()
}

/// Current UTC time, read by jiff under the `jiff` feature.
#[cfg(feature = "jiff")]
pub fn now() -> DateTime<Utc> {
    let nanos = jiff::Timestamp::now().as_nanosecond();
    i64::try_from(nanos.div_euclid(1_000_000_000))
        .ok()
        .zip(u32::try_from(nanos.rem_euclid(1_000_000_000)).ok())
        .and_then(|(secs, subsec)| DateTime::from_timestamp(secs, subsec))
        // Unreachable in practice: jiff's range is inside chrono's.
        .unwrap_or_else(Utc::now)
}

/// RFC 3339 bytes exactly as chrono's `DateTime::to_rfc3339` renders them.
///
/// Under `jiff` the bytes come from jiff's civil fields. Outside jiff's
/// year +-9999 range (only reachable for deserialized entries) the chrono
/// renderer is kept, so the hash of an existing entry never changes.
pub fn rfc3339(t: DateTime<Utc>) -> String {
    #[cfg(feature = "jiff")]
    if let Some(rendered) = jiff_rfc3339(t) {
        return rendered;
    }
    t.to_rfc3339()
}

/// Jiff rendering of a chrono instant, byte-compatible with chrono's
/// `to_rfc3339` (`SecondsFormat::AutoSi`, `+00:00` offset). `None` when the
/// instant is outside jiff's range.
#[cfg(feature = "jiff")]
fn jiff_rfc3339(t: DateTime<Utc>) -> Option<String> {
    let nanos = i32::try_from(t.timestamp_subsec_nanos()).ok()?;
    let ts = jiff::Timestamp::new(t.timestamp(), nanos).ok()?;
    let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC).datetime();

    let year = dt.year();
    let year = if year < 0 {
        format!("-{:04}", year.unsigned_abs())
    } else {
        format!("{year:04}")
    };
    // chrono `AutoSi`: no fraction for zero, else 3/6/9 digits, the
    // shortest exact width.
    let subsec = dt.subsec_nanosecond().unsigned_abs();
    let frac = if subsec == 0 {
        String::new()
    } else if subsec % 1_000_000 == 0 {
        format!(".{:03}", subsec / 1_000_000)
    } else if subsec % 1_000 == 0 {
        format!(".{:06}", subsec / 1_000)
    } else {
        format!(".{subsec:09}")
    };
    Some(format!(
        "{year}-{:02}-{:02}T{:02}:{:02}:{:02}{frac}+00:00",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

#[cfg(all(test, feature = "jiff"))]
mod differential {
    use super::{jiff_rfc3339, now, rfc3339};
    use chrono::{DateTime, Utc};

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    fn corpus() -> Vec<(i64, u32)> {
        let mut out = vec![
            (0, 0),
            (0, 1),
            (0, 999_999),
            (0, 1_000_000),
            (0, 999_999_999),
            (-1, 0),
            (-1, 1),
            (-1, 999_999_999),
            // Leap days and neighbours.
            (951_782_400, 0),
            (951_868_800, 0),
            (1_709_164_800, 0),
            (1_709_251_200, 0),
            // Month ends and year boundaries.
            (1_704_067_199, 999_999_999),
            (1_706_745_600, 0),
            (1_735_689_599, 0),
            (1_735_689_600, 0),
            (1_735_689_601, 0),
            // Civil year boundaries around the epoch.
            (-62_135_596_800, 0),
            (-62_167_219_200, 0),
            (-63_643_449_600, 0),
            // Jiff extremes, just past them, and the true i64 edges.
            (253_402_300_799, 999_999_999),
            (-253_402_300_800, 0),
            (1_000_000_000_000, 0),
            (i64::MAX, 0),
            (i64::MIN, 0),
        ];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..512 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let secs = (x % 500_000_000_000) as i64 - 250_000_000_000;
            let nanos = (x >> 40) as u32 % 1_000_000_000;
            out.push((secs, nanos));
        }
        out
    }

    #[test]
    fn rfc3339_bytes_have_zero_value_mismatches() {
        let mut compared = 0_u32;
        let mut mismatches = 0_u32;
        let mut classified_out_of_range = 0_u32;
        for (secs, nanos) in corpus() {
            let Some(t) = DateTime::<Utc>::from_timestamp(secs, nanos) else {
                continue;
            };
            let chrono_rendered = t.to_rfc3339();
            match jiff_rfc3339(t) {
                Some(jiff_rendered) => {
                    compared += 1;
                    if chrono_rendered != jiff_rendered {
                        mismatches += 1;
                        eprintln!(
                            "mismatch at {secs}s {nanos}ns: chrono {chrono_rendered} jiff {jiff_rendered}"
                        );
                    }
                }
                None => {
                    classified_out_of_range += 1;
                    // The public read keeps chrono bytes outside jiff's range.
                    assert_eq!(rfc3339(t), chrono_rendered);
                }
            }
        }
        assert_eq!(mismatches, 0, "jiff must match chrono inside its range");
        assert!(compared > 500, "corpus must exercise the sweep");
        assert!(
            classified_out_of_range > 0,
            "range classification must be exercised"
        );
    }

    #[test]
    fn now_agrees_within_one_second() {
        let c = Utc::now().timestamp();
        let j = now().timestamp();
        assert!((c - j).abs() <= 1, "chrono {c} vs jiff {j}");
    }
}

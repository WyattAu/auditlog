# CHRONO-JIFF-DUALRUN: XX2 tier-1 batch 1 on auditlog

Date: 2026-12-22. Lane XX2. Source inventory:
`engineering-standards/docs/CHRONO-INVENTORY.md` (auditlog is tier 1,
effort S). Precedents: clock-kit `CHRONO-JIFF-PILOT.md` (83b1d7d), time-kit
`CHRONO-JIFF-DUALRUN.md` (30ceda1).

## Verdict

auditlog has a real but narrow chrono surface: one clock read, one RFC 3339
render inside the hash preimage, and five `DateTime<Utc>` type positions in
the public API. No timezone-aware code, no parsing. The jiff render is
byte-identical to chrono's inside jiff's representable range: **0 value
mismatches** across the generated corpus. The `jiff` feature build now reads
the clock and renders the hash preimage through jiff; chrono stays the
default (and stays the public type) for one release.

## Inventory (before this change)

| file:line | item | kind |
|---|---|---|
| Cargo.toml:19 | `chrono = { version = "0.4", features = ["serde"] }` | dependency edge |
| Cargo.toml:23 | sqlx feature list includes `"chrono"` | dependency edge |
| src/entry.rs:1 | `use chrono::{DateTime, Utc}` | import |
| src/entry.rs:13 | `pub timestamp: DateTime<Utc>` | type |
| src/entry.rs:41 | `timestamp: Utc::now()` | timestamp |
| src/entry.rs:70 | `self.timestamp.to_rfc3339()` (hash preimage) | formatting |
| src/query.rs:1 | `use chrono::{DateTime, Utc}` | import |
| src/query.rs:16 | `pub time_start: Option<DateTime<Utc>>` | type |
| src/query.rs:18 | `pub time_end: Option<DateTime<Utc>>` | type |
| src/query.rs:48 | `by_time_range(start, end)` arguments | type |

Classification: 0 date-only; 1 timestamp; 0 timezone-aware; 1 render;
5 type positions; 2 imports; 2 dependency edges. serde derives on
`DateTime<Utc>` and sqlx `FromRow` (persistence feature) also pin the public
type to chrono.

## What was built (strangler phase 0 to 2)

- `jiff = "1.1"` as an optional dependency (resolved 1.1.1) under a new
  `jiff` feature. chrono stays unconditional: it is the public field type,
  the serde shape and the sqlx mapping.
- New private module `src/time_source.rs`:
  - `now()`: default `Utc::now()`; jiff arm converts
    `Timestamp::now().as_nanosecond()` with `div_euclid`/`rem_euclid` into
    `DateTime<Utc>` so the existing public type and stores keep working.
  - `rfc3339(t)`: default `t.to_rfc3339()`; jiff arm renders the instant from
    jiff civil fields, reproducing chrono `SecondsFormat::AutoSi` (no
    fraction, else 3/6/9 digits) and the `+00:00` offset. Outside jiff's
    year +-9999 range the chrono renderer is kept, so a deserialized
    out-of-range entry hashes exactly as before.
- `src/entry.rs` reads `time_source::now()` and hashes
  `time_source::rfc3339(self.timestamp)`. Query types and range comparisons
  are unchanged.

## Differential corpus

Unit tests in `src/time_source.rs` under `cfg(all(test, feature = "jiff"))`,
so both engines are compiled and compared in one binary. 25 named edges
(epoch, sub-second and negative instants, leap days 2000 and 2024, month
ends, year boundaries, civil year boundaries around the epoch, the jiff
extremes, one past them, `i64::MIN`, `i64::MAX`) plus a 512-instant seeded
xorshift sweep. Each instant compares the full RFC 3339 byte string.

## Differential result

- 0 value mismatches where both libraries return a value (over 500 of the
  537 corpus instants compared; the rest are skipped or classified).
- Classified deltas: instants outside jiff's year +-9999 window (jiff
  rejects, chrono still returns a value up to about year +-262143). The
  test asserts the chrono fallback keeps the old bytes for those.
- `i64::MIN`/`i64::MAX`: chrono rejects them too, nothing to compare.
- `now()` agreement: within one second.

## Switch and deletion step

- Read and render switched behind the feature in this commit. chrono
  remains the default feature for one release.
- Deletion step (next release, after the chrono to jiff ADR): change the
  public types to jiff, drop the sqlx `chrono` feature in favour of its jiff
  mapping (or a boundary conversion), delete the chrono arm and dependency.
  If the ADR is no-go, delete the `jiff` feature and dependency instead. The
  chrono path is not deleted in this lane.

## Gate note

`cargo fmt --check` is red on two files this change does not touch
(`src/file.rs`, `tests/file_store.rs`); the files changed here are
rustfmt-clean. The pre-existing drift was left alone rather than mixed into
the migration commit.

## Deletion executed (lane J1, RUSTSEC-2026-0543)

The documented deletion step is applied: chrono left the dependency graph,
jiff is the only engine, the dual-run differential harness is retired.
Classified-delta notes above are retained as the migration evidence. The
advisory deny (cargo deny advisories, RUSTSEC-2026-0543) is clear.

# AGENTS.md; auditlog

<!-- gen-agents-md v1 managed: begin (regenerate with scripts/gen-agents-md.py) -->
Generated 2026-12-09 from engineering-standards/estate.yml.

**What this is**: Publishes tamper-audit; composed and exact-pinned (=0.2.3) by dissect-evidence (2026-10-31, first consumer).

| Registry | |
|---|---|
| area | auth |
| status | core |
| crates.io | `tamper-audit` |
| site | https://auditlog.wyattau.com/ |
| docs tier | k |

**Canon**: validation ladder and invariants live in engineering-standards/
AGENTS.md; fleet rules in ~/.config/opencode/instructions/; key pattern
in the estate-keys skill. Dogfood before writing: `gh search code --owner WyattAu`.
<!-- gen-agents-md v1 managed: end -->

<!-- hand-authored: preserved on regeneration -->
## Hard rules

- (repo-specific rules; what would break if an agent ignored them?)

## Known traps

- (lessons that cost real debugging time)
<!-- end hand-authored -->
## Where the truth lives

| Concern | File |
|---|---|
| Behavior requirements | `REQUIREMENTS.md` |
| Threat model | `THREAT-MODEL.md` |
| Chrono/Jiff dual-run policy | `CHRONO-JIFF-DUALRUN.md` |
| Pattern adoption record | `PATTERN_ADOPTION.md` |
| Workspace manifest | `Cargo.toml` |
| Supply-chain policy | `deny.toml` |
| Supply-chain audits | `supply-chain/` |
| Implementation | `src/` |

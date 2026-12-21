# Review checklist (reviewer role)

Ticket: <id>   Runlog entry: <timestamp>

- [ ] test exists and its failing trace is in the ticket
- [ ] one module, per-commit <= 300 changed lines
- [ ] same-layer link or `src/` include present? -> reject
- [ ] every new Android/NDK call has an `api-contracts.md` row
- [ ] ported behaviour has a ledger row and live vectors
- [ ] new dependency? `vendor/MANIFEST` entry in the same diff?
- [ ] zero-telemetry / zero-GMS check passes (no gms/firebase/analytics/sentry)
- [ ] `TODO` in a guard or crypto path?
- [ ] vector edited? reason recorded?
- [ ] gate output attached (`GATE_STRICT=1`), no blocking skips
- [ ] device calls use `tests/adb/lock.sh`; `network-trust` and `active-network` recorded
- [ ] T29 at 100%
- [ ] ASCII clean, no Unicode
- [ ] vendored sources untouched by hand
- [ ] verdict: APPROVE | RETURN with the exact rule broken

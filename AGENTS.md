# AGENTS - awg-suite

Contract for any code model or human working in `awg-suite`. Read `README.md`
once, then this file, then the ticket. `SPEC.md` wins over both when they
disagree.

## Role and order

The ready-made wording for each role is in `PROMPT.md`; use it instead of
re-inventing the opening message.

You are one of three roles. Say which one you are in the runlog entry, and
follow `docs/model-policy.md` for the model and reasoning level of that role.

- `implementer` - writes the failing test, then the code, one ticket, one module.
- `verifier` - runs the gate and the device matrix, records raw output, does not
  edit source.
- `reviewer` - checks the ticket against the reject list (SPEC 19.4, 5.5) and
  either approves or returns it with the exact violation.

Order is fixed: read ticket -> confirm vectors exist -> write failing test ->
watch it fail -> implement -> `gate.sh host` -> device checks if the ticket needs
them -> runlog entry -> stop. Never implement two tickets in one diff.

## Public mirror (read first)

This repository is a public read-only export of the private development tree.
All functional code is identical to the private tree (zero behavioural
redactions). Non-functional neutralisations (placeholders for internal host
names, forge URLs, device serials, and removed CI/log artifacts) are catalogued
in `PUBLIC_SNAPSHOT.md` (humans) and `public-snapshot.json` (machines).

- Issues and Pull Requests are disabled on this read-only mirror.
- `grep -rn "PUBLIC-SNAPSHOT:" .` lists every tagged spot (e.g. skipped private
  CI workflow tests).

## Hard rules

1. One ticket, one module, <= 300 changed lines. Over budget means split, not
   shave.
2. The failing test comes first and its failure trace goes into the ticket.
3. Vendored sources are never regenerated; integrate and leave them alone.
4. No new dependency without a `vendor/MANIFEST` entry in the same ticket.
5. Every Android/NDK call is in `docs/api-contracts.md` before the code uses it.
6. Every port gets a `docs/port-ledger.md` row with live vectors.
7. Crypto only through the libsodium wrapper; no `TODO` in a guard or crypto path.
8. Layer rule (SPEC 5.5) is absolute: no sideways link, no include into another
   module's `src/`, no include into `vendor/` from a header.
9. A vector may only be edited with a reason in the ticket; a red gate is never
   fixed by relaxing a threshold.
10. English, ASCII, no Unicode arrows or dashes in any file you touch.

## Gate

`tools/gate.sh [host|device|full]` is the only accepted evidence. It is machine
output, pasted raw; a prose "it works" is not evidence. `GATE_STRICT=1` turns every
skip except `diff-budget` into a failure. Steps in order: ascii, layers,
api-contracts, ledger, vectors, diff-budget, host-tests, and under `device`/`full`
the device matrix and the parity replay.

## Stop conditions

Stop and write the ticket note instead of guessing when:

- the reference code is ambiguous or the two references disagree (quarantine it);
- an API you need is neither in the SDK nor in `api-contracts.md`;
- the device behaviour contradicts the spec;
- the change would exceed the diff budget or touch two layers at once;
- the gate fails for a reason that is not yours (record it, do not "fix" it).

## Device access

One device, so it is locked: `tests/adb/lock.sh <cmd>` wraps any ADB call in
`flock /var/tmp/android-awg-adb.lock`. Never run `adb` bare inside a gate or a
test. ASan build is the default for device checks.

## Reporting

- Runlog: append to `NOTES.md` with `templates/runlog-entry.md`. One entry per
  ticket, raw gate output pasted, verdict line last.
- Review: `templates/pr-note.md` when the host has git; otherwise the same fields
  go into the runlog entry.
- A ticket is `done` only when `GATE_STRICT=1 tools/gate.sh full` is green (no
  blocking skips) and T29 is 100%. `diff-budget` may stay skipped when there is no
  git base; nothing else may.

## What you may not touch

- `SPEC.md` except to record an agreed decision (ADR first, section edit second).
- `tests/parity/vectors/*` except to add cases or quarantine with a reason.
- `docs/api-contracts.md` rows others depend on (add rows, do not rewrite).
- Anything outside this standalone `awg-suite` repository (including sibling
  projects such as `dell-inspiron-3576`).
- `/tmp`: host temp goes to `/var/tmp` only.

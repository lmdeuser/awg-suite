# 0005 - Standalone AWG Suite repository (decoupled from dell-inspiron-3576)

Status: accepted
Date: 2026-12-21

## Context

AWG Suite originally started under `android/` inside the `dell-inspiron-3576`
repository and was split out with `git subtree split --prefix=android` into
its own Home Forge repository (`owner/awg-suite`). During the transition,
`tools/sync_check.py`, `tools/test_sync_check.py`, `tools/test_gate_ci.py`,
`sync.lock.json`, and `tools/gate.sh` continued reading `.forgejo/workflows/`
and `overlay-portage/net-vpn/networkmanager-amneziawg/` from a sibling
`dell-inspiron-3576` checkout via `AWG_DELL_ROOT`. Several host/device test
scripts also reused `/var/tmp/legacy-host-*` scratch prefixes, creating
unnecessary coupling and temp-directory overlap with `dell-inspiron-3576`.

## Decision

1. `awg-suite` is a fully independent repository on Home Forge
   (`ssh://git@forge.example/owner/awg-suite.git`) with
   zero filesystem, git, Portage overlay, or CI dependency on
   `dell-inspiron-3576`.
2. Remove `references.dell_platform` from `sync.lock.json` and remove
   `DELL_ROOT` / `AWG_DELL_ROOT` / `overlay-portage` lookup from
   `tools/sync_check.py`. Policy parity references (`networkmanager_amneziawg`
   and `homegw`) remain pinned in `sync.lock.json` for offline `T29` vector
   verification.
3. Host standalone Home Forge workflows inside this repository at
   `.forgejo/workflows/ci.yml` and `.forgejo/workflows/sync.yml`, targeting a
   dedicated `ci-runner` runner label on `ci-host` (strictly
   Home Forge only; GitHub Actions remain prohibited).
4. Simplify `tools/gate.sh` diff-budget pathspecs to the standalone repository
   root (`.`) and isolate all host/ADB/vendor scratch prefixes under
   `/var/tmp/awg-suite-*`.

## Consequences

- `tools/gate.sh host`, `tools/gate.sh ci`, and `GATE_STRICT=1 tools/gate.sh full`
  pass without `AWG_DELL_ROOT` or any sibling `dell-inspiron-3576` worktree.
- Cleanup of `dell-inspiron-3576` (removing legacy `android/` and obsolete
  worktrees/branches) can proceed independently without breaking `awg-suite`.

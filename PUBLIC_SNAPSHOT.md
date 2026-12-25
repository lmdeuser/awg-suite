# Public snapshot notes

This repository is a public read-only export of AWG Suite from private
development revision `13b10e11ec9b`. All functional code, tests, policy vectors,
and build inputs are identical to the private tree (zero behavioural
redactions).

The same metadata is available in `public-snapshot.json` for scripts and code
agents.

## Removed (no behaviour change)

| Id | What | Why |
|---|---|---|
| N1 | `reports/`, `engagements/`, `NOTES.md` | device gate logs, internal pentest report and runlogs contain the test device serial, live probe IPs and internal host names; `test_notes_entries_parse_cleanly` skips cleanly when `NOTES.md` is absent |
| N2 | `.forgejo/`, `tools/install-forgejo-runner-n100.sh`, `tools/public/` | private forge CI wiring and export helper; the two workflow unit tests skip cleanly when absent |
| N3 | private git history | each public export is published cleanly without private commit history |

## Renamed or neutralised (no behaviour change)

| Id | What |
|---|---|
| N4 | internal host names, forge domains, device serial, home paths, sibling project name, and author e-mail replaced with neutral placeholders (`forge.example`, `ci-host`, `build-host`, `legacy-app`, `<DEVICE_SERIAL>`, `<home>`) |
| N5 | default host scratch directory set to `/var/tmp` (configurable via `AWG_SCRATCH`) |
| N6 | private sibling gateway parity-reference name normalised to `HomeGW` in `sync.lock.json`, `tools/sync_check.py`, tests, vector ids, and docs; pinned file hashes unchanged |
| N7 | test-only fake credentials and two local variable names adjusted so they do not resemble live secrets; test assertions unchanged |

## Added on export

| Id | What |
|---|---|
| A1 | `LICENSE` (official GNU GPL-3.0 text, SHA-256 verified during export) |
| A2 | human-readable `README.md` and Russian `README.ru.md` with linked terms, plain-English glossary, quick start, screenshots, and collapsible developer build guide; `SECURITY.ru.md` translation |

## Verified on every export

The export tool runs `tools/check_ascii.sh`, `tools/sync_check.py`,
`tools/vendor_manifest.py check`, `tools/vectors.py check` (540 vectors),
`tools/test_sync_check.py`, `tools/test_gate_ci.py`, and a privacy-gate dry run
before publishing. Release APKs are built directly from the exported tree and
scanned for private paths before publication.

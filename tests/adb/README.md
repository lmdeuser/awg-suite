# Device acceptance harness

One script per criterion, `t{N}.sh`, N matching SPEC 16. Contract:

- exit 0 = pass, 1 = fail, 2 = not applicable (device class lacks the feature;
  the reason is printed).
- every script prints one line `T{N} PASS|FAIL|NA <detail>` and the matching
  `AWGCTRL` JSON from the app when relevant.
- `provision.sh` runs first and is idempotent; it installs, grants, sets Private
  DNS off, whitelists doze, pins always-on plus lockdown.
- `run.sh` executes the whole matrix, writes `reports/adb-<utc>.log`, diffs
  against the previous green run and fails on any PASS -> FAIL transition.

No script may depend on shell tools on the device (`curl`, `dig`): checks that
need them run inside the app via the ctrl receiver.

The ASan build is the default for this harness (SPEC 10.3, T23).

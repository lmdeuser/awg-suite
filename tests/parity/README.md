# Parity vectors (gate T29)

One JSON object per case in `vectors/`. Vectors are generated from **both**
references over the same config tree and merged; the app must reproduce every
non-quarantined verdict.

Schema:

```json
{"id": "p3-014-1", "uid": 10123, "qname": "google.com",
 "addrs": ["142.250.1.1"],
 "state": {"split_mode": "ru-bypass", "tunnel_active": true,
           "trusted_horizon": false, "profile_dns": ["1.1.1.1"]},
 "expect": {"direction": "vpn", "rule": "vpn_domains"}}
```

- `id`: `<ticket>-<n>`, stable.
- `uid`: 0 for system, otherwise the app under test.
- `expect.rule`: the matched rule name from SPEC 7.2, not just the direction; a
  right direction by the wrong rule is a failure, because it hides precedence bugs.
- `quarantine: true` when the two references already disagree; the case is
  reported and does not fail the build until resolved.

Generators:

- laptop: `awg-ctl --json explain` with the config tree copied under
  `/var/tmp/parity-<ticket>/`.
- gateway: the `explain` equivalent on HomeGW, same tree.
- merge: `tools/vectors.py merge --laptop A.json --gateway B.json`.

Coverage floors (SPEC 11.2): every rule from 7.2 in >= 20 vectors, 200 domain,
`ru_tld` and CDN-exclusion cases, 50 horizon cases.

Replay on the device: `tools/vectors.py replay` feeds case by case through the
`explain` ctrl command and diffs. A changed vector needs a note in the ticket; a
vector edited only to go green is a reject.

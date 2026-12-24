id: M<milestone>-<nnn>
title: <one line>
role: implementer
module: <core/policy/trie>
ref: <reference file:function | SPEC section>
spec: <SPEC section that defines the behaviour>
test: <path that must fail before the change>
vectors: <vector ids, or TODO with the reason>
done: GATE_STRICT=1 gate.sh full green, zero-telemetry PASS, T29 100%, coverage delta >= 0
budget: <expected changed lines, per-commit <= 300>
adb-lock: tests/adb/lock.sh
network-trust: <trusted|untrusted|untrusted-wifi|n/a>
active-network: <net_id iface transport|n/a>

## Failing trace

<paste the red test output>

## Notes

<decisions taken, deviations, follow-up tickets>

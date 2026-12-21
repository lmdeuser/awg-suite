# <ticket id> <title>

Role: implementer
Module: <module>
Spec: <section>
Diff budget: per-commit <= 300 changed lines
Zero telemetry: zero-telemetry check PASS

## Test first
<paste failing output, then the command that now passes>

## Gate (GATE_STRICT=1)
```
<gate.sh full output, tail>
```

## Device context (via tests/adb/lock.sh)
- network-trust: <trusted|untrusted|untrusted-wifi|n/a>
- active-network: <net_id iface transport|n/a>

## Ledger / contracts
- port-ledger rows: <ids>
- api-contracts rows added: <names or none>

## Risk
<what could break, what was not covered>

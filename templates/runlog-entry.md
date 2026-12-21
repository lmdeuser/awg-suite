## <UTC timestamp> <ticket id> <role>

- tree: <short sha or "no git">
- files: <list>
- gate: <stage> -> <PASS|FAIL> (GATE_STRICT=1, per-commit <= 300 lines)
- t29: <unchanged|N of M>
- asan: <green|n/a|red: reason>
- zero-telemetry: <PASS|n/a>
- device serial: <serial or none> (all adb via tests/adb/lock.sh)
- network-trust: <trusted|untrusted|untrusted-wifi|n/a>
- active-network: <net_id iface transport|n/a>
- verdict: <DONE|BLOCKED|RETURNED: reason>

```
<raw output tail>
```

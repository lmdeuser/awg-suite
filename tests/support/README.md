# Test support

Local stub servers and fixtures for the host loop, so tests never touch the
network:

- `dot-stub/`: TLS server with a self-signed cert plus the matching pinned bundle
  and a rotated-bundle variant (SAN failure case for T27).
- `doh-stub/`: minimal HTTPS resolver endpoint for the DoH block checks.
- `feed-stub/`: serves a valid RU zone, plus truncated, oversized, non-HTTPS,
  redirect-to-http and sub-minimum variants for the gate tests.
- `clock/`: fake clock, seeded PRNG, both injected through the `Clock` and `Rng`
  interfaces.

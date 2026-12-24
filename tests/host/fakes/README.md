# Port fakes

One fake per port in `include/awgcore/ports/`: `FakeDecider`, `FakeResolver`,
`FakeClock`, `FakeRng`, `FakeFeedSource`, `FakeGeoSource`, `FakeSink`. Every
module must build and pass its unit tests against these alone (SPEC 5.5 rule 6).

Fakes are deterministic: the clock is a settable integer, the RNG is seeded, the
sink records into a bounded vector. A fake never sleeps and never touches the
network or the filesystem.

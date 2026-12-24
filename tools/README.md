# Host tools

- `vectors.py` - merge the two reference vector sets, validate the schema, count
  coverage against the floors, replay through a device.
- `lists.py` - fetch filter lists, enforce caps and sha256, emit the manifest the
  app consumes.
- `fixtures.py` - generate config tree fixtures for the host loop from a compact
  YAML source (no hand-maintained duplicate trees).
- `symbols.py` - check a release APK against `docs/api-contracts.md`, fail on an
  unlisted API use (static scan of the disassembly symbol table).
- `layers.py` - parse the CMake target graph and the include graph, fail on a
  layer violation, a sideways `L1` link, or an include reaching into another
  module's `src/`. Runs in the fast loop and in CI (T30).

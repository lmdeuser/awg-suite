# 0003 - AWG Suite AMOLED interface

Status: accepted by the owner on 2026-12-17

## Decision

Use the [approved five-screen board](../awg-suite-amoled-v1.png) as the
visual baseline for the Android client. [SPEC 5.6](../../SPEC.md#56-amoled-interface)
defines its implementation and acceptance criteria. The board fixes the
Russian copy, layout, iconography and connected state. The owner also
approved the connection state colors and animated contours.

Original PNG, 1942 x 809, SHA-256:
`22c738cb3f5b6795d4698ec528380b51a9c18d55b6833e9c2fe3ed60f0b0a9d8`

## Consequences

Keep the original with the specification so reviewers can compare each
screen without access to the design conversation. Never regenerate it or
replace it with an implementation screenshot to make a review pass.
Record any approved redesign as a superseding decision. The board is a
design reference only. Build accessible controls and draw the graphics
in the app. No UI toolkit or new dependency is mandated by this decision.

# Model policy (Antigravity)

Verified against https://antigravity.google/docs/models and `agy models` on 2026-12-20. Model
lineup and levels change; re-check before a new milestone and update this file.

## What actually exists

Thinking levels: `Low`, `Medium` (default), `High`, and `Extra` (`xhigh` in the
Antigravity CLI) on Gemini Neon, Gemini Helium (defaults to `High`), and Gemini
Hydrogen; `Low`, `Medium`, and `High` on Gemini Carbon, Claude Opus 5.5, and
Claude Sonnet 5.5.

| Model | Levels | Plans | Notes |
|-------|--------|-------|-------|
| Gemini Carbon (`gemini-4-carbon-*`) | Low/Medium/High | Pro, Ultra, Enterprise | project orchestrator planner (`Orchestrator (Carbon)`, `gemini-pro-orchestrator`) |
| Gemini Helium (`gemini-helium-*`) | Low/Medium/High/Extra | all | fast 512K executor / worker (defaults to `High`), project worker |
| Gemini Neon (`gemini-4-neon-*`) | Low/Medium/High/Extra | Pro, Ultra, Enterprise | top reasoning, 512K context, non-Claude reviewer / planner alternative |
| Gemini Hydrogen (`gemini-4-hydrogen-*`) | Low/Medium/High/Extra | all | executor alternative |
| Gemini Argon | - | Enterprise | not our path |
| Gemini 3.1 Pro, 3.6/3.7/3.8 Flash | - | Enterprise | fallback only |
| Claude Opus 5.5 (thinking) (`claude-opus-5-5-*`) | Low/Medium/High | Pro, Ultra, Enterprise | independent reviewer planner |
| Claude Sonnet 5.5 (thinking) (`claude-sonnet-5-5-*`) | Low/Medium/High | Pro, Ultra, Enterprise | reviewer / executor alternative |

`Orchestrator` is the default setup here, not an optional extra. It pairs a
planner (Gemini Carbon) with an executor/worker (Gemini Helium) inside one agent and
hands control back when verification fails twice or the executor hits something the
plan did not settle. Our gate is exactly that verification loop, so the harness is
already the trigger the planner reacts to.

Mechanics worth knowing before wiring it:

- Planner reads and plans only; the executor searches, edits, builds, runs tests,
  and reports back. Both phases are read/write split by role, not by model
  identity.
- Effort is not adjustable on the Orchestrator row itself (`/effort` reports it as
  not adjustable); levels are set on the planner and the executor in `/model`
  (CLI `v1.5.14+`, Tab) or in Settings > Models > Orchestrator Settings for the app.
- CLI form: `--model "Orchestrator (Carbon)"` (id `gemini-pro-orchestrator`),
  with planner Gemini Carbon and executor Gemini Helium configured in `/model`
  (CLI `v1.5.14+`, Tab) or Settings > Models > Orchestrator Settings (in Gemini
  Enterprise, `gemini-pro-orchestrator` fixes Carbon/Hydrogen at High).
- A replan loop is possible. Cap it at two replans per ticket; the third is a
  BLOCKED verdict, not another plan.
- The planner reviews progress on long tasks, which is why the reviewer still has
  to be a different family: the author's planner is not independent of itself.

## Assignment

| Role | Setting |
|------|---------|
| implementer, ordinary ticket | Orchestrator (Carbon): planner Gemini Carbon `High`, executor (worker) Gemini Helium `Medium` |
| implementer, risky ticket | Gemini Carbon alone `High` (single model, no hand-off), or Orchestrator (Carbon) with planner Gemini Carbon `High` and worker Gemini Helium `High` (`Extra` on Helium only after a second failed attempt) |
| verifier | Gemini Helium `Low`, plan-free: gate run, output parsing, runlog |
| reviewer, Claude available | separate conversation or Teamwork, Orchestrator with planner Claude Opus 5.5 `Medium` and executor (worker) Gemini Helium `Low` |
| reviewer, Claude rate-limited | Orchestrator (Neon) with planner Gemini Neon `High` and executor (worker) Gemini Helium `Low`, or Gemini Neon `High` standalone, always in a fresh conversation |
| parallel tickets / workers | one subagent / worker per ticket, Gemini Helium `High` each; two workers maximum at once on one device |

Risky tickets: `core/policy/decide`, `core/resolver/{forward,guards,learn}`,
`core/horizon/probe`, `core/net/{mss,ipv6}`, awgdev Noise and handshake, lwIP netif
glue, JNI lifecycle, tether rule install/remove, TLS bundle pinning.

## Reviewer without Claude

Claude availability is rate-limited by plan and can be gone for a day. Two
independent review paths stay available:

### Path A: Console `codex` CLI (`gpt-6.3-astra`, cross-vendor)

Verified with `codex-cli 0.179.0` (`/usr/local/bin/codex`) on 2026-12-21. Check
quota with `~/.local/bin/codex-quota` (`--json` / `--effort`), omit
`--ephemeral` so `token_count.rate_limits` refreshes, and resolve `/var/tmp`:

```bash
REAL_TMP="$(readlink -f /var/tmp)"
EFFORT="$(~/.local/bin/codex-quota --effort)"
codex exec --no-subagents -s read-only -m gpt-6.3-astra \
  -c "model_reasoning_effort=\"$EFFORT\"" -C <repo> \
  --json -o "$REAL_TMP/awg-codex-review.txt" \
  - < "$REAL_TMP/awg-codex-review-prompt.txt" > "$REAL_TMP/awg-codex-review-events.jsonl"
```

Quota and reasoning guardrails (`~/.local/bin/codex-quota`):

- `primary.used_percent < 70` and `secondary.used_percent < 75`: `"high"`.
- `primary.used_percent` in `70..87` or `secondary.used_percent` in `75..87`: `"medium"`.
- `primary.used_percent >= 88`, `secondary.used_percent >= 90`, or
  `rate_limit_reached_type != null`: abort and fall back to Path B.
- Never use `"ultra"`, `"max"`, or `"persistent"` for routine reviews.

### Path B: Fresh Gemini Neon conversation

1. Fresh conversation, planner model different from the one that wrote the code
   (code by Carbon/Helium means review by Neon; code by Helium standalone means
   review by Carbon or Neon).
2. The reviewer gets the diff, the ticket and the rules only - not the author's
   justification, not the chat.
3. The verdict must name at least three concrete objections or state "three
   checked, none hold" with the three areas named.
4. The machine gates stay authoritative: `api_scan`, `layers`, `ledger`, `T29`,
   `diff-budget` do not care which family reviews.
5. Self-preference is the known bias, so a third reject on the same ticket goes to
   a human read, not to a third model round.

## Plan fallback

- Free / AI Plus: Gemini Helium `High` for everything; Gemini Carbon and
  Orchestrator need a paid Pro/Ultra/Enterprise plan or a premium-device trial.
- No Orchestrator: Gemini Helium `High` alone still passes the gate; expect more
  rework on the risky list.

## Context discipline

- One conversation per ticket; three tickets in one conversation is one too many.
- Never paste all of `SPEC.md`; paste `AGENTS.md` and the ticket's sections, let
  the agent read the rest.
- Ask for the plan, approve it, then let the executor work; this keeps the
  300-line diff budget intact.
- Put raw failing test output in the prompt, not a description of it.

## Where models fail here, and the gate that catches it

| Failure | Catcher |
|---------|---------|
| invented Android/NDK API | `api_scan.py`, `docs/api-contracts.md` |
| sideways module link, `src/` include | `layers.py` |
| hand-rolled crypto | review checklist, libsodium rule |
| regenerated vendor code | review, `vendor/MANIFEST` diff |
| test written after code | review, `NOTES.md` trace |
| one big diff | `diff-budget`, 300 lines |

## Do not

- Let a model call a ticket `done`; only `GATE_STRICT=1 tools/gate.sh full` does.
- Run `Extra` everywhere: it burns quota and hides underspecified tickets.
- Let the planner hand a plan of more than two files to the executor at once; each
  plan step is a reviewable unit, like the diff budget.
- Let the orchestrator replan past two rounds on the same failure.
- Use the Orchestrator planner as the reviewer of its own plan.
- Let the reviewer read the author's chat or comments as its input; the diff and
  the rules are the input.
- Give the executor the reviewer role in the same agent; use Teamwork or a second
  conversation.
- Trust a model ID from memory; `agy models` lists what the account really has.

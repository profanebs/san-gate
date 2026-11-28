# Outbound engine (3.0) — design notes

Status: shipped 2026-11-28. Local live gate and public repo share the same
engine; this note records the decisions, not the API.

## Problem

Inbound scanning guards the read side: an artifact arrives, gets classified,
and the agent decides whether to act on it. The failure mode that remains is
the write side. Prompt injection does not need the model to believe something
false; it needs the model to call a sender with local content. Rules that say
"do not upload local files" do not survive injection, because injection is the
thing that rewrites the rules.

So the outbound direction is enforced in code at the sender, not in prose.

## Three layers

1. **L1 inbound** — unchanged artifact preflight.
2. **L2 outbound scan** — `sangate out <file>` returns GREEN / YELLOW / RED.
3. **L3 sender hook** — the sender calls L2 before its first network call and
   exits on RED. L3 is the only layer that cannot be talked out of it.

L2 without L3 is advisory. L3 without L2 is a hard block with no explanation.
Both are needed.

## Decisions (confirmed 2026-11-28)

- RED is a hard stop. The only override is a separate human command,
  `out --force --reason "..."`, which writes a 24-hour entry bound to the
  absolute path and the file SHA256. A changed byte re-blocks the file. No
  approval card: a card is itself a decision the injection can try to steer.
  The override is a conscious action, not an authentication boundary; the log
  is the control.
- Private LAN addresses are YELLOW, not RED. They appear in ordinary delivery
  documents; treating them as RED would bury the signal.
- Coverage starts with the four local senders (file, audio, image, voice) plus
  a log. Third-party plugin upload paths are a known gap, documented rather
  than silently patched inside a bundle.

## Properties worth keeping

- **Path rules before content reads.** A file under `secrets/` is rejected
  without opening it.
- **No matched text in output.** Findings carry rule id, location and reason.
  A rejection message is safe to put in front of the model.
- **Independent switch.** `off` disarms inbound only. `out-off` exists, but an
  injected instruction cannot reach L3 through the inbound toggle.
- **Fail-open with a loud log.** If Python is missing or the scanner crashes,
  the send proceeds and logs `DEGRADED`. Silence would block voice and file
  delivery on a broken environment; a loud log keeps it visible.
- **UNSCANNED is YELLOW.** Images, audio and encrypted containers are honestly
  reported as unscannable instead of being called GREEN.

## Residual risk

- A file with no forbidden pattern but private content passes. Pattern matching
  is not a classification of sensitivity.
- Senders outside the hook are not covered: built-in fetch tools, raw shell,
  plugin-internal uploads.
- A renamed secrets file can evade a path rule; content rules still run.
- Anyone who can run the CLI can call `--force`; the gate slows down accidental
  and injected sends, it does not authenticate the operator.
- `SAN_GATE_OUT=off` disables the hook for a process; the log records it.
- The log records paths and rule ids only. That is enough to investigate a
  send, not enough to reconstruct what was sent.

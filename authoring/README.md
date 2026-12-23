# hum-authoring — writing in .hum

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
Prototype, workspace-only; not published or deployed.

- `DESIGN.md` — what exists, the gap, the design, compression and
  Logos sections, roadmap, decisions Zach owns.
- `LEARN.md` — 15-minute tutorial draft (9-word memorization budget).
- `humc.py` — stdlib-only compiler/checker/simulator:
  `compile FILE.hum [--tools-only]`, `check OLD NEW
  [--fail-on-escalation]`, `call FILE TOOL [--approved] [--args JSON]
  [--error CODE]`, `verbs` (published verb->effect table).
- `VERBS.md` — the verb->effect table authors write against;
  ambiguous lead verbs (sync, refresh, ...) must declare effect.
- `examples/` — readonly, one-write, newsletter v1/v2, logos,
  guard, errors, and `demo.py` (one-line diff, refused publish,
  audit line).
- `tests/` — `python3 -m unittest discover tests`.

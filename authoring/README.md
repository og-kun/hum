# hum-authoring — writing in .hum

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
Prototype, workspace-only; not published or deployed.

- `DESIGN.md` — what exists, the gap, the design, compression and
  Logos sections, roadmap, open decisions.
- `LEARN.md` — 15-minute tutorial draft (9-word memorization budget).
- `humc.py` — stdlib-only compiler/checker/simulator:
  `compile FILE.hum [--tools-only]`, `check OLD NEW
  [--fail-on-escalation]`, `call FILE TOOL [--approved] [--args JSON]`.
- `examples/` — readonly, one-write, newsletter v1/v2, logos, and
  `demo.py` (one-line diff, refused publish, audit line).
- `tests/` — `python3 -m unittest discover tests`.

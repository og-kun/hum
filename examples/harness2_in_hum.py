"""Harness² inside .hum: recursive improvement, governed.

A Harness²-style harness (eight editable files around a frozen model)
is imported as .hum tool definitions. Its propose / probe / compose
improvement loop then runs inside the .hum approval spine: every edit
is a .san write. Without owner approval the cycle is refused and zero
bytes change. With approval, edits apply and the lesson is recorded
in the White Encyclopedia.

Run:  python3 examples/harness2_in_hum.py
No model calls; the editor is deterministic, like the Harness² demo.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from hum import ApprovalRequired, WhiteEncyclopedia  # noqa: E402
from hum_harness2 import (ImprovementLoop, import_harness,  # noqa: E402
                          write_sample_harness)

TASK = "audit the federation ledger for tampering"


def main() -> int:
    root = write_sample_harness(tempfile.mkdtemp(prefix="harness2-"))
    imp = import_harness(root)
    print("== imported as .hum manifest ==")
    print(imp.manifest, end="")
    tokens = imp.token_comparison()
    print("== token cost of the same surface, per turn (est.) ==")
    print(f"  .hum manifest : {tokens['hum_manifest_est_tokens']}")
    print(f"  OpenAI schema : {tokens['openai_schema_est_tokens']}")
    print(f"  ratio         : "
          f"{tokens['openai_schema_est_tokens'] / max(1, tokens['hum_manifest_est_tokens']):.2f}x"
          " smaller as .hum")

    encyclopedia = WhiteEncyclopedia()
    print("\n== improvement cycle WITHOUT owner approval ==")
    loop = ImprovementLoop(root, encyclopedia=encyclopedia)
    try:
        loop.run_cycle(TASK)
        print("  UNEXPECTED: edits applied without approval")
        return 1
    except ApprovalRequired as e:
        print(f"  refused at the approval gate: {e}")
        print("  zero bytes changed on disk (fail closed)")

    print("\n== improvement cycle WITH owner approval ==")
    loop = ImprovementLoop(root, approver=lambda tool, args: True,
                           encyclopedia=encyclopedia)
    result = loop.run_cycle(TASK)
    print(f"  candidates: {result['candidates']}")
    print(f"  chosen: {result['chosen_strategy']}  "
          f"probe {result['probe_before']['score']} -> "
          f"{result['probe_after']['score']}")
    for edit in result["edits"]:
        print(f"  edited {edit['component']}: {edit['rationale']}")
    print(f"  applied: {result['applied']}")
    print(f"\nWhite Encyclopedia lessons recorded: "
          f"{len(encyclopedia.entries)} "
          f"(hash-chained, tamper-evident)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

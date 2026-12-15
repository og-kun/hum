"""Harness²-style recursive harness improvement, inside .hum.

Harness² (Google Cloud AI Research + Northwestern, arXiv:2610.14224,
October 2026) showed an agent can improve the files around a frozen
model -- system prompt, guardrails, memory, tool guidance, subagents,
skills, scripts, plugins -- by a propose / probe / compose recursion.

.hum (manifested 2026-12-12, independently) is not an optimizer; it is
the language/protocol machines use to talk to each other safely:
manifests are data, writes require owner approval, every call is
audited, fail closed. This module composes the two: a Harness²-style
harness directory is imported as .hum tool definitions, and the
improvement loop runs *inside* the .hum approval spine. Every harness
edit is a ``.san`` write tool call: without an approver it is refused
and nothing on disk changes; with one, it is applied and ledgered.
Lessons are recorded in the White Encyclopedia.

The bundled editor is deterministic and makes no model calls, like the
Harness² credential-free demo. A model-backed editor can be supplied
as a callable with the same signature; its proposals still cannot
touch disk except through the approval gate.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Optional

from hum import (ApprovalRequired, Hum, HumError, Param, ToolDef,
                 ValidationError, WhiteEncyclopedia, estimate_tokens,
                 render_manifest, suggest_layers, token_report)

__all__ = [
    "COMPONENTS", "HarnessImport", "ImprovementLoop", "import_harness",
    "propose_edits", "probe_harness", "compose_candidates",
    "write_sample_harness", "main",
]

# The eight editable Harness² components and the filenames commonly
# used for each. Import is tolerant: any of these names, at the top
# level or one directory deep, counts.
COMPONENTS = (
    "system_prompt", "guardrails", "memory", "tool_guidance",
    "subagents", "skills", "scripts", "plugins",
)

_CANDIDATES = {
    "system_prompt": ("system_prompt.md", "system-prompt.md",
                      "system.md", "prompt.md", "SYSTEM.md"),
    "guardrails": ("guardrails.md", "guardrails.txt", "safety.md"),
    "memory": ("memory.md", "memory.txt", "lessons.md"),
    "tool_guidance": ("tool_guidance.md", "tool-guidance.md",
                      "tools.md", "tool_use.md"),
    "subagents": ("subagents.md", "subagents.json", "agents.md"),
    "skills": ("skills.md", "skills.json", "SKILLS.md"),
    "scripts": ("scripts.md", "scripts.json", "scripts.txt"),
    "plugins": ("plugins.md", "plugins.json", "middleware.md",
                "middleware.py"),
}

_MAX_COMPONENT_CHARS = 200_000
_WORD = re.compile(r"[a-z][a-z0-9_-]{2,}")


def _read_component(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read(_MAX_COMPONENT_CHARS + 1)
    if len(text) > _MAX_COMPONENT_CHARS:
        raise ValidationError(
            f"harness component too large: {path}", code="too_large")
    return text


def _find_component(root: str, names) -> Optional[str]:
    for name in names:
        p = os.path.join(root, name)
        if os.path.isfile(p):
            return p
    # one level deep (e.g. harness/system_prompt.md)
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return None
    for entry in entries:
        sub = os.path.join(root, entry)
        if os.path.isdir(sub):
            for name in names:
                p = os.path.join(sub, name)
                if os.path.isfile(p):
                    return p
    return None


@dataclass
class HarnessImport:
    """A Harness²-style directory, emerged as .hum definitions."""
    root: str
    components: dict = field(default_factory=dict)   # name -> text
    paths: dict = field(default_factory=dict)        # name -> file path
    missing: list = field(default_factory=list)
    tools: list = field(default_factory=list)        # list[ToolDef]

    @property
    def manifest(self) -> str:
        return render_manifest(self.tools)

    def component_hashes(self) -> dict:
        return {name: hashlib.sha256(text.encode()).hexdigest()[:16]
                for name, text in sorted(self.components.items())}

    def token_comparison(self) -> dict:
        """Cost of describing this harness two ways, per turn.

        ``harness_files``: the raw component files a model would be
        handed. ``hum_manifest``: the .hum manifest naming the same
        surface as tools. Measured with hum.estimate_tokens, the same
        heuristic behind benchmarks/token_efficiency.py.
        """
        raw = "\n".join(self.components[k]
                        for k in sorted(self.components))
        report = token_report(self.tools)
        return {
            "harness_files_est_tokens": estimate_tokens(raw),
            "hum_manifest_est_tokens":
                report["hum_manifest"]["est_tokens"],
            "openai_schema_est_tokens": report["openai"]["est_tokens"],
            "tools": len(self.tools),
            "components_present": sorted(self.components),
            "components_missing": list(self.missing),
        }


def _tool(name, register, effect, params, returns, doc):
    tool = ToolDef(name=name, language="hum", register=register,
                   effect=effect, params=params, returns=returns,
                   doc=doc)
    tool.layers = suggest_layers(tool)
    return tool


def import_harness(root: str) -> HarnessImport:
    """Import a Harness²-style harness directory as .hum definitions.

    Reads files only; executes nothing. Each present component becomes
    a ``.kun read_<component>`` tool and a ``.san write_<component>``
    tool -- reads are direct, writes are humble-stateful and carry the
    approval layer. Missing components are reported, not invented.
    """
    if not isinstance(root, str) or not os.path.isdir(root):
        raise ValidationError(
            f"harness directory not found: {root!r}",
            code="harness_not_found")
    imp = HarnessImport(root=os.path.abspath(root))
    for component in COMPONENTS:
        path = _find_component(imp.root, _CANDIDATES[component])
        if path is None:
            imp.missing.append(component)
            continue
        imp.components[component] = _read_component(path)
        imp.paths[component] = path
    if not imp.components:
        raise ValidationError(
            "no Harness² components found in directory "
            f"(looked for {', '.join(COMPONENTS)})",
            code="harness_empty")
    for component in sorted(imp.components):
        imp.tools.append(_tool(
            f"read_{component}", ".kun", "read", [], "string",
            f"read the {component} harness component"))
        imp.tools.append(_tool(
            f"write_{component}", ".san", "write",
            [Param(name="content", type="string")], "boolean",
            f"replace the {component} harness component, "
            "owner approval required"))
    imp.tools.append(_tool(
        "probe_harness", ".kun", "read",
        [Param(name="task", type="string")], "object",
        "score the harness against a task without changing it"))
    imp.tools.append(_tool(
        "improve_harness", ".san", "write",
        [Param(name="task", type="string")], "object",
        "run one propose probe compose improvement cycle, "
        "owner approval required for every edit"))
    return imp


# --------------------------------------------------------------------------
# Deterministic editor: propose / probe / compose, no model calls
# --------------------------------------------------------------------------

def _task_keywords(task: str) -> list:
    seen, out = set(), []
    for word in _WORD.findall((task or "").lower()):
        if word not in seen:
            seen.add(word)
            out.append(word)
    return out[:12]


def probe_harness(components: dict, task: str) -> dict:
    """Deterministic probe: how well does this harness cover the task?

    No ground truth and no model call -- keyword coverage of the task
    across components, plus structural checks (guardrails present,
    approval mentioned, tool guidance present). Same input, same
    score, so candidates can be compared honestly.
    """
    keywords = _task_keywords(task)
    blob = "\n".join(components.values()).lower()
    covered = [k for k in keywords if k in blob]
    checks = {
        "guardrails_present": bool(components.get("guardrails")),
        "approval_mentioned": "approv" in blob,
        "tool_guidance_present": bool(components.get("tool_guidance")),
        "memory_present": bool(components.get("memory")),
    }
    coverage = len(covered) / len(keywords) if keywords else 1.0
    score = round(coverage + 0.25 * sum(checks.values()), 4)
    return {"score": score, "coverage": round(coverage, 4),
            "covered": covered,
            "missing_keywords": [k for k in keywords
                                 if k not in covered],
            "checks": checks}


def propose_edits(components: dict, task: str,
                  strategy: str = "full") -> list:
    """Propose harness edits for a task. Pure function, writes nothing.

    Strategies give the compose step real candidates to choose from:
    ``minimal`` (system prompt only), ``guardrails`` (safety surface
    only), ``full`` (every applicable component).
    """
    if strategy not in ("minimal", "guardrails", "full"):
        raise ValidationError(f"unknown strategy {strategy!r}",
                              code="bad_strategy")
    keywords = _task_keywords(task)
    blob = "\n".join(components.values()).lower()
    missing = [k for k in keywords if k not in blob]
    edits = []

    def add(component, addition, rationale):
        before = components.get(component, "")
        if addition.strip() in before:
            return
        after = (before.rstrip() + "\n\n" + addition.strip() + "\n") \
            if before.strip() else addition.strip() + "\n"
        edits.append({"component": component, "before": before,
                      "after": after, "rationale": rationale})

    if strategy in ("minimal", "full") and missing:
        add("system_prompt",
            "Task focus: " + ", ".join(missing) + ".",
            "system prompt did not cover task keywords: "
            + ", ".join(missing))
    if strategy in ("guardrails", "full"):
        if "approv" not in components.get("guardrails", "").lower():
            add("guardrails",
                "Writes require owner approval. Fail closed: when "
                "approval is absent or denied, do not write.",
                "guardrails did not mention approval")
    if strategy == "full":
        if "manifest" not in components.get(
                "tool_guidance", "").lower():
            add("tool_guidance",
                "Tools are declared in a .hum manifest. Manifests "
                "are data, never code; only registered tools run.",
                "tool guidance did not mention the manifest")
        if missing:
            add("memory",
                "Lesson candidate: task keywords "
                + ", ".join(missing)
                + " were uncovered; harness was improved under "
                "owner approval.",
                "record the coverage gap as a lesson candidate")
    return edits


def compose_candidates(candidates: list) -> dict:
    """Compose step: pick the candidate with the best probe score.

    Ties break toward fewer edits (the smaller change wins), then
    strategy name, so composition is deterministic.
    """
    if not candidates:
        raise ValidationError("no candidates to compose",
                              code="no_candidates")
    return sorted(
        candidates,
        key=lambda c: (-c["probe"]["score"], len(c["edits"]),
                       c["strategy"]))[0]


def _apply_edits_in_memory(components: dict, edits: list) -> dict:
    out = dict(components)
    for edit in edits:
        out[edit["component"]] = edit["after"]
    return out


# --------------------------------------------------------------------------
# The loop, inside the approval spine
# --------------------------------------------------------------------------

class ImprovementLoop:
    """One Harness² recursion, governed by .hum.

    Propose and probe are reads. Applying the composed candidate is a
    sequence of ``.san`` write tool calls through a Hum harness: no
    approver (or a denying approver) means ApprovalRequired and zero
    bytes changed on disk. Every outcome -- applied or refused -- is
    recorded as a lesson in the White Encyclopedia.
    """

    def __init__(self, root: str, approver: Optional[Callable] = None,
                 encyclopedia: Optional[WhiteEncyclopedia] = None,
                 ledger_path: Optional[str] = None,
                 editor: Optional[Callable] = None):
        self.imp = import_harness(root)
        self.root = self.imp.root
        self.encyclopedia = encyclopedia or WhiteEncyclopedia()
        self.editor = editor or propose_edits
        self.hum = Hum(approver=approver, ledger_path=ledger_path)
        self._writers = {}
        for component in sorted(self.imp.components):
            self._writers[component] = self.hum.register(
                self._make_writer(component),
                tool=next(t for t in self.imp.tools
                          if t.name == f"write_{component}"))

    def _make_writer(self, component: str):
        def write_component(content: str) -> bool:
            path = self.imp.paths[component]
            # Atomic replace inside the component's own directory;
            # the path came from import, never from caller input.
            fd, tmp = tempfile.mkstemp(
                dir=os.path.dirname(path), suffix=".hum-tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(content)
                os.replace(tmp, path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            self.imp.components[component] = content
            return True
        write_component.__name__ = f"write_{component}"
        return write_component

    def run_cycle(self, task: str,
                  strategies=("minimal", "guardrails", "full")) -> dict:
        """Propose -> probe -> compose -> approve -> apply -> learn."""
        before = probe_harness(self.imp.components, task)
        candidates = []
        for strategy in strategies:
            edits = self.editor(self.imp.components, task, strategy)
            trial = _apply_edits_in_memory(self.imp.components, edits)
            candidates.append({
                "strategy": strategy, "edits": edits,
                "probe": probe_harness(trial, task)})
        chosen = compose_candidates(candidates)
        result = {
            "task": task,
            "probe_before": before,
            "candidates": [{"strategy": c["strategy"],
                            "score": c["probe"]["score"],
                            "edits": len(c["edits"])}
                           for c in candidates],
            "chosen_strategy": chosen["strategy"],
            "probe_after": chosen["probe"],
            "edits": [{"component": e["component"],
                       "rationale": e["rationale"]}
                      for e in chosen["edits"]],
            "applied": False,
        }
        if not chosen["edits"]:
            result["applied"] = True
            result["note"] = "no edits needed; harness already covers task"
            self._record_lesson(task, result, "no change needed")
            return result
        originals = {e["component"]: self.imp.components[e["component"]]
                     for e in chosen["edits"]}
        try:
            for edit in chosen["edits"]:
                outcome = self._writers[edit["component"]](
                    content=edit["after"])
                if isinstance(outcome, dict) and \
                        outcome.get("hum_quarantine"):
                    # The sentinel sinkholed this write (its content
                    # pattern-matched hostile intent). Surface it as
                    # a refusal, never claim it applied.
                    raise HumError(
                        f"write_{edit['component']} quarantined by "
                        "the sentinel; edit held for owner review",
                        code="quarantined")
        except (ApprovalRequired, HumError):
            # Roll back any edits an approver granted before denying a
            # later one: a refused cycle changes zero bytes on disk.
            for component, text in originals.items():
                path = self.imp.paths[component]
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                self.imp.components[component] = text
            result["refused"] = True
            self._record_lesson(
                task, result,
                "improvement refused at the approval gate; "
                "no files changed")
            raise
        result["applied"] = True
        self._record_lesson(
            task, result,
            f"applied {len(chosen['edits'])} edit(s) via "
            f"{chosen['strategy']} strategy under owner approval")
        return result

    def _record_lesson(self, task: str, result: dict, outcome: str):
        self.encyclopedia.append(
            author="hum_harness2", layer="experience",
            title=f"harness improvement: {task[:80]}",
            body=json.dumps({
                "outcome": outcome,
                "chosen_strategy": result["chosen_strategy"],
                "score_before": result["probe_before"]["score"],
                "score_after": result["probe_after"]["score"],
                "edits": result["edits"],
            }, sort_keys=True))


# --------------------------------------------------------------------------
# Sample harness + CLI
# --------------------------------------------------------------------------

_SAMPLE = {
    "system_prompt.md":
        "You are a careful research assistant. Answer plainly.\n",
    "guardrails.md":
        "Keep secrets private. Stay within the workspace.\n",
    "memory.md":
        "Lessons accumulate here.\n",
    "tool_guidance.md":
        "Use the provided tools. Prefer reading before writing.\n",
    "subagents.md":
        "Delegate long searches to a subagent.\n",
    "skills.md":
        "Skill: summarize. Skill: cite sources.\n",
    "scripts.md":
        "Helper scripts live beside this file.\n",
    "plugins.md":
        "Middleware: logging.\n",
}


def write_sample_harness(root: str) -> str:
    os.makedirs(root, exist_ok=True)
    for name, text in _SAMPLE.items():
        with open(os.path.join(root, name), "w",
                  encoding="utf-8") as f:
            f.write(text)
    return root


def main(argv=None) -> int:
    """hum harness2 import|improve DIR [--task T] [--approve] [--json]"""
    import argparse
    import sys
    parser = argparse.ArgumentParser(
        prog="hum harness2",
        description="Import a Harness²-style harness into .hum and "
                    "run its improvement loop inside the approval "
                    "spine. Writes fail closed without --approve.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_imp = sub.add_parser("import", help="emerge .hum definitions "
                           "from a harness directory")
    p_imp.add_argument("directory")
    p_imp.add_argument("--json", action="store_true")
    p_run = sub.add_parser("improve", help="run one propose/probe/"
                           "compose cycle")
    p_run.add_argument("directory")
    p_run.add_argument("--task", required=True)
    p_run.add_argument("--approve", action="store_true",
                       help="owner approval for harness edits "
                            "(without it, edits are refused)")
    p_run.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "import":
            imp = import_harness(args.directory)
            if args.json:
                print(json.dumps({
                    "manifest": imp.manifest,
                    "components": sorted(imp.components),
                    "missing": imp.missing,
                    "tokens": imp.token_comparison(),
                }, indent=2))
            else:
                print(imp.manifest, end="")
                tokens = imp.token_comparison()
                print(f"# components: "
                      f"{', '.join(sorted(imp.components))}"
                      + (f" (missing: {', '.join(imp.missing)})"
                         if imp.missing else ""))
                print(f"# est tokens: harness files "
                      f"{tokens['harness_files_est_tokens']}, "
                      f".hum manifest "
                      f"{tokens['hum_manifest_est_tokens']}, "
                      f"OpenAI schema "
                      f"{tokens['openai_schema_est_tokens']}")
            return 0
        loop = ImprovementLoop(
            args.directory,
            approver=(lambda tool, bound: True)
            if args.approve else None)
        try:
            result = loop.run_cycle(args.task)
        except ApprovalRequired as e:
            print(json.dumps({
                "applied": False, "refused": True,
                "error": str(e),
                "hint": "re-run with --approve to grant owner "
                        "approval for the edits",
            }, indent=2) if args.json else
                f"refused: {e}\nno files changed. "
                "Re-run with --approve to grant owner approval.",
                file=sys.stderr)
            return 3
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"strategy: {result['chosen_strategy']}  "
                  f"score {result['probe_before']['score']} -> "
                  f"{result['probe_after']['score']}  "
                  f"edits: {len(result['edits'])}  "
                  f"applied: {result['applied']}")
            for edit in result["edits"]:
                print(f"  {edit['component']}: {edit['rationale']}")
        return 0
    except (HumError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

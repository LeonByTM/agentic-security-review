"""Ticket loading, schema/lifecycle validation, dependency analysis (DEV-001, DEV-002)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = ROOT / "project"
TICKETS_DIR = PROJECT / "tickets"
SCHEMA = PROJECT / "ticket.schema.json"
CHAPTERS = PROJECT / "chapters.json"

STATUSES = ["backlog", "ready", "in_progress", "testing", "review", "completed", "accepted", "blocked"]
ACTIVE = {"in_progress", "testing", "review"}
DONE = {"completed", "accepted"}
TRANSITIONS = {
    "backlog": {"ready", "blocked"},
    "ready": {"in_progress", "backlog", "blocked"},
    "in_progress": {"testing", "blocked", "ready"},
    "testing": {"review", "in_progress", "blocked"},
    "review": {"completed", "in_progress", "blocked"},
    "completed": {"accepted", "in_progress"},
    "accepted": set(),
    "blocked": {"ready", "in_progress", "testing", "review", "backlog"},
}
PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
COMPLEXITY_WEIGHT = {"low": 1, "medium": 2, "high": 3}


def can_transition(src: str, dst: str) -> bool:
    return dst in TRANSITIONS.get(src, set())


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def load_tickets(directory: Path = TICKETS_DIR) -> list[dict]:
    tickets = []
    for p in sorted(directory.glob("*.json")):
        t = json.loads(p.read_text())
        t["_file"] = p.name
        tickets.append(t)
    return tickets


def load_chapters(path: Path = CHAPTERS) -> dict:
    return json.loads(path.read_text())


def find_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    cycles, state, stack = [], {}, []

    def visit(n: str) -> None:
        state[n] = 1
        stack.append(n)
        for d in graph.get(n, []):
            if d not in graph:
                continue
            if state.get(d) == 1:
                cycles.append(stack[stack.index(d):] + [d])
            elif state.get(d) is None:
                visit(d)
        stack.pop()
        state[n] = 2

    for node in sorted(graph):
        if state.get(node) is None:
            visit(node)
    return cycles


def validate(tickets: list[dict], chapters: dict | None = None, schema_path: Path = SCHEMA) -> ValidationReport:
    rep = ValidationReport()
    try:
        import jsonschema

        schema = json.loads(schema_path.read_text())
        validator = jsonschema.Draft202012Validator(schema)
        for t in tickets:
            clean = {k: v for k, v in t.items() if not k.startswith("_")}
            for err in validator.iter_errors(clean):
                rep.errors.append(f"{t.get('id', t.get('_file'))}: schema: {err.message}")
    except ImportError as exc:
        import importlib.util

        # Only a genuinely missing jsonschema is a warning; any other ImportError (a broken dependency or a
        # planted module raising ImportError) is re-raised instead of being reported as "not installed".
        if exc.name != "jsonschema" or importlib.util.find_spec("jsonschema") is not None:
            raise
        rep.warnings.append("jsonschema not installed; schema validation skipped")
    ids = [t.get("id") for t in tickets]
    seen = set()
    for i in ids:
        if i in seen:
            rep.errors.append(f"duplicate ticket id {i}")
        seen.add(i)
    by_id = {t["id"]: t for t in tickets if "id" in t}
    for t in tickets:
        if t.get("_file") and t.get("id") and t["_file"] != f"{t['id']}.json":
            rep.errors.append(f"{t['id']}: file name {t['_file']} does not match id")
        for d in t.get("dependencies", []):
            if d not in by_id:
                rep.errors.append(f"{t['id']}: missing dependency {d}")
            elif t.get("scope") == "required" and by_id[d].get("scope") == "optional":
                rep.errors.append(f"{t['id']}: required ticket depends on optional ticket {d}")
        status = t.get("workflow_status")
        auth = (t.get("authorization") or {}).get("state")
        ver = (t.get("verification") or {}).get("status")
        if status in DONE and ver != "passed":
            rep.errors.append(f"{t['id']}: {status} requires verification 'passed' (is {ver})")
        if status == "accepted" and auth != "authorized":
            rep.errors.append(f"{t['id']}: accepted requires owner authorization")
        if status in ACTIVE | DONE and auth != "authorized":
            rep.warnings.append(f"{t['id']}: {status} without owner authorization "
                                "(worked under the package-creation request; owner must authorize/accept)")
        if ver == "passed" and not (t.get("verification") or {}).get("evidence"):
            rep.errors.append(f"{t['id']}: verification passed without evidence")
        unmet = [d for d in t.get("dependencies", []) if d in by_id and by_id[d].get("workflow_status") not in DONE]
        if status in DONE and unmet:
            rep.errors.append(f"{t['id']}: {status} while dependencies unmet: {unmet}")
        elif status in ACTIVE and unmet:
            rep.warnings.append(f"{t['id']}: {status} before dependencies completed: {unmet}")
    graph = {t["id"]: list(t.get("dependencies", [])) for t in tickets if "id" in t}
    for cyc in find_cycles(graph):
        rep.errors.append("dependency cycle: " + " -> ".join(cyc))
    if chapters:
        listed = [i for c in chapters.get("chapters", []) for i in c.get("tickets", [])]
        for i in set(listed) - set(by_id):
            rep.errors.append(f"chapters.json lists unknown ticket {i}")
        for i in set(by_id) - set(listed):
            rep.errors.append(f"ticket {i} not listed in chapters.json")
        for c in chapters.get("chapters", []):
            for i in c.get("tickets", []):
                if i in by_id and by_id[i]["chapter"] != c["id"]:
                    rep.errors.append(f"{i}: chapter mismatch ({by_id[i]['chapter']} vs {c['id']})")
        original = [t for t in tickets if not t["id"].startswith("UI-")]
        if chapters.get("original_ticket_count") and len(original) != chapters["original_ticket_count"]:
            rep.errors.append(f"expected {chapters['original_ticket_count']} original tickets, found {len(original)}")
    return rep


def dependencies_satisfied(t: dict, by_id: dict[str, dict]) -> bool:
    return all(by_id.get(d, {}).get("workflow_status") in DONE for d in t.get("dependencies", []))


def ready_tickets(tickets: list[dict]) -> list[dict]:
    by_id = {t["id"]: t for t in tickets}
    return sort_tickets([t for t in tickets if t["workflow_status"] in ("backlog", "ready")
                         and dependencies_satisfied(t, by_id)])


def blocked_tickets(tickets: list[dict]) -> list[dict]:
    by_id = {t["id"]: t for t in tickets}
    return sort_tickets([t for t in tickets if t["workflow_status"] == "blocked" or
                         (t["workflow_status"] in ("backlog", "ready") and not dependencies_satisfied(t, by_id))])


def remaining_tickets(tickets: list[dict]) -> list[dict]:
    return sort_tickets([t for t in tickets if t["workflow_status"] not in DONE])


def sort_tickets(ts: list[dict]) -> list[dict]:
    return sorted(ts, key=lambda t: (PRIORITY_ORDER.get(t.get("priority"), 9), t["id"]))


def eligible_for_execution(tickets: list[dict]) -> tuple[list[dict], list[tuple[str, str]]]:
    """Dry-run eligibility: authorized + dependencies satisfied + retry budget left (DEV-006 preview)."""
    by_id = {t["id"]: t for t in tickets}
    eligible, reasons = [], []
    for t in sort_tickets(tickets):
        if t["workflow_status"] in DONE:
            continue
        auth = t["authorization"]["state"]
        if auth != "authorized":
            reasons.append((t["id"], f"authorization is '{auth}'"))
            continue
        if not dependencies_satisfied(t, by_id):
            reasons.append((t["id"], "dependencies not completed"))
            continue
        if t["attempt_count"] >= t["retry_limit"]:
            reasons.append((t["id"], "retry limit reached"))
            continue
        eligible.append(t)
    return eligible, reasons


def progress(tickets: list[dict]) -> dict:
    def pct(a, b):
        return round(100 * a / b, 1) if b else 0.0

    total = len(tickets)
    counts = {s: sum(1 for t in tickets if t["workflow_status"] == s) for s in STATUSES}
    done = [t for t in tickets if t["workflow_status"] in DONE]
    accepted = [t for t in tickets if t["workflow_status"] == "accepted"]
    w_total = sum(COMPLEXITY_WEIGHT[t["estimated_complexity"]] for t in tickets)
    w_done = sum(COMPLEXITY_WEIGHT[t["estimated_complexity"]] for t in done)
    req = [t for t in tickets if t["scope"] == "required"]
    return {
        "total": total, "required": len(req), "optional": sum(1 for t in tickets if t["scope"] == "optional"),
        "extension": sum(1 for t in tickets if t["scope"] == "presentation_extension"),
        "status_counts": counts,
        "verified_completed": len(done), "accepted": len(accepted),
        "ticket_progress_pct": pct(len(done), total),
        "complexity_weighted_pct": pct(w_done, w_total),
        "accepted_pct": pct(len(accepted), total),
        "required_completed": sum(1 for t in req if t["workflow_status"] in DONE),
        "verification_passed_not_yet_completed": sum(1 for t in tickets if t["verification"]["status"] == "passed"
                                                      and t["workflow_status"] not in DONE),
    }

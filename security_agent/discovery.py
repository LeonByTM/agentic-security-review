"""Scanner-independent candidate discovery (SEC-007).

These heuristics only *nominate* code for investigation. They are deliberately
broad (high recall, low precision); the investigation loop decides whether a
candidate is confirmed, dismissed or uncertain. A candidate is never a finding.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import asdict, dataclass, field

from .code_index import CodeIndex, FunctionInfo, call_name
from .findings import Category, Finding, PRIMARY_CATEGORIES

ID_PARAM = re.compile(r"(^id$|_id$|^pk$|_pk$|uuid|slug)", re.IGNORECASE)
LOOKUP_HINT = re.compile(r"(get|fetch|load|find|query|select|filter|lookup|read|retrieve|by_id|first|one)", re.IGNORECASE)
FS_SINKS = {
    "open", "io.open", "send_file", "send_from_directory", "flask.send_file", "os.remove", "os.unlink",
    "os.listdir", "os.rmdir", "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move",
    "FileResponse", "pathlib.Path.read_text", "zipfile.ZipFile", "tarfile.open",
}
FS_METHOD_SINKS = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "open"}
RANDOM_CALLS = {"random.random", "random.randint", "random.choice", "random.choices", "random.getrandbits",
                "random.sample", "random.randrange", "random.uniform", "random.shuffle", "randint", "choice",
                "choices", "getrandbits", "randrange"}
SAFE_RANDOM_PREFIXES = ("secrets.", "os.urandom", "random.SystemRandom")


@dataclass
class Candidate:
    id: str
    category: Category
    path: str
    start_line: int
    end_line: int
    function: str | None
    reason: str
    origin: str  # "discovery" or "scanner"
    scanner_finding_ids: list[str] = field(default_factory=list)
    related_files: list[str] = field(default_factory=list)
    priority: int = 0

    def to_prompt_dict(self) -> dict:
        d = asdict(self)
        d["category"] = self.category.value
        d.pop("priority", None)
        return d


def _cid(category: Category, path: str, line: int, fn: str | None) -> str:
    return "C-" + hashlib.sha256(f"{category.value}|{path}|{line}|{fn}".encode()).hexdigest()[:10]


def _func_node(index: CodeIndex, f: FunctionInfo) -> ast.AST | None:
    fi = index.files.get(f.path)
    if not fi or not fi.tree:
        return None
    for node in ast.walk(fi.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == f.name and \
                getattr(node, "lineno", 0) >= f.start_line and node.lineno <= f.end_line:
            return node
    return None


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _uses_request(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and call_name(n).startswith("request."):
            return True
    return False


def discover_idor(index: CodeIndex) -> list[Candidate]:
    out = []
    for f in index.all_functions():
        id_params = [p for p in f.params if ID_PARAM.search(p)]
        node = _func_node(index, f)
        reads_id_from_request = False
        if node is not None and f.is_route:
            src = ast.get_source_segment(index.files[f.path].source, node) or ""
            reads_id_from_request = bool(re.search(r"request\.\w+(\.get)?\(?\[?['\"]\w*id['\"]", src))
        if not (id_params or reads_id_from_request):
            continue
        lookups = [c for c in f.calls if LOOKUP_HINT.search(c.split(".")[-1])]
        if not lookups:
            continue
        if f.is_route:
            reason = (f"Route handler `{f.qualname}` ({f.route or 'route'}) takes resource identifier(s) "
                      f"{id_params or ['from request']} and calls {lookups[:4]}. Verify that object-level "
                      "authorization (ownership/permission of the current user) is enforced, here or in helpers.")
            prio = 3
        else:
            # service/repository helper that retrieves by id; only nominate if reachable from a route
            callers = [c for c in index.callers_of(f.name) if c.is_route]
            if not callers:
                continue
            reason = (f"Helper `{f.qualname}` retrieves a resource by {id_params} and is called by route(s) "
                      f"{[c.qualname for c in callers][:3]}. Check whether ownership is verified.")
            prio = 2
        related = sorted({c.path for c in index.callers_of(f.name)} - {f.path})
        out.append(Candidate(_cid(Category.IDOR, f.path, f.start_line, f.qualname), Category.IDOR, f.path,
                             f.start_line, f.end_line, f.qualname, reason, "discovery", related_files=related,
                             priority=prio))
    return out


def _tainted_names(node: ast.AST, seeds: set[str]) -> set[str]:
    """Very small intra-procedural propagation: a local name assigned from an expression that
    mentions a tainted name (or request data) becomes tainted. Iterates to a fixpoint."""
    tainted = set(seeds)
    assigns = []
    for n in ast.walk(node):
        if isinstance(n, ast.Assign):
            assigns.append((n.targets, n.value))
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
            assigns.append(([n.target], n.value))
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            assigns.append(([n.optional_vars], n.context_expr))
    changed = True
    while changed:
        changed = False
        for targets, value in assigns:
            src = _names_in(value)
            if src & tainted or _uses_request(value):
                for t in targets:
                    for name in _names_in(t):
                        if name not in tainted:
                            tainted.add(name)
                            changed = True
    return tainted


def discover_path_traversal(index: CodeIndex) -> list[Candidate]:
    out = []
    for f in index.all_functions():
        node = _func_node(index, f)
        if node is None:
            continue
        params = _tainted_names(node, set(f.params) - {"self", "cls"})
        tainted_request = _uses_request(node)
        for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
            name = call_name(call)
            short = name.split(".")[-1]
            is_sink = name in FS_SINKS or short in {"send_file", "send_from_directory", "FileResponse"} or (
                isinstance(call.func, ast.Attribute) and short in FS_METHOD_SINKS and name not in ("self.open",))
            if not is_sink:
                continue
            arg_names = set()
            for a in list(call.args) + [k.value for k in call.keywords]:
                arg_names |= _names_in(a)
            if isinstance(call.func, ast.Attribute):
                arg_names |= _names_in(call.func.value)
            if not (arg_names & params or tainted_request):
                continue
            callers = index.callers_of(f.name)
            route_callers = [c for c in callers if c.is_route]
            if not (f.is_route or tainted_request or route_callers or callers):
                continue
            reason = (f"`{name}` in `{f.qualname}` uses a value derived from "
                      f"{'request data' if tainted_request else 'parameter(s) ' + str(sorted(arg_names & params))}"
                      + (f"; reachable from route(s) {[c.qualname for c in route_callers][:3]}" if route_callers else "")
                      + ". Check canonicalization and confinement to an allowed directory across the call chain.")
            related = sorted({c.path for c in callers} - {f.path})
            line = call.lineno
            out.append(Candidate(_cid(Category.PATH_TRAVERSAL, f.path, line, f.qualname), Category.PATH_TRAVERSAL,
                                 f.path, line, getattr(call, "end_lineno", line) or line, f.qualname, reason,
                                 "discovery", related_files=related, priority=3 if route_callers or f.is_route else 2))
    return out


def discover_randomness(index: CodeIndex) -> list[Candidate]:
    out = []
    for rel, fi in index.files.items():
        if not fi.tree:
            continue
        imports_random = any(i.module == "random" or "random" in i.names for i in fi.imports)
        if not imports_random:
            continue
        for call in (n for n in ast.walk(fi.tree) if isinstance(n, ast.Call)):
            name = call_name(call)
            if name.startswith(SAFE_RANDOM_PREFIXES) or name not in RANDOM_CALLS:
                continue
            f = index.function_at(rel, call.lineno)
            reason = (f"`{name}` (non-cryptographic PRNG) used in "
                      f"{('`' + f.qualname + '`') if f else 'module scope'}. Decide whether the value is "
                      "security-sensitive (token, password, session) or harmless (simulation, sampling).")
            out.append(Candidate(_cid(Category.INSECURE_RANDOMNESS, rel, call.lineno, f.qualname if f else None),
                                 Category.INSECURE_RANDOMNESS, rel, call.lineno, call.lineno,
                                 f.qualname if f else None, reason, "discovery", priority=1))
    return out


def discover_candidates(index: CodeIndex, include_randomness: bool = True) -> list[Candidate]:
    cands = discover_idor(index) + discover_path_traversal(index)
    if include_randomness:
        cands += discover_randomness(index)
    return cands


def candidates_from_scanner(index: CodeIndex, findings: list[Finding]) -> list[Candidate]:
    out = []
    for f in findings:
        fn = index.function_at(f.path, f.start_line)
        prio = 3 if f.category in PRIMARY_CATEGORIES else (1 if f.category == Category.INSECURE_RANDOMNESS else 0)
        out.append(Candidate(
            _cid(f.category, f.path, f.start_line, fn.qualname if fn else None), f.category, f.path,
            f.start_line, f.end_line, fn.qualname if fn else None,
            f"Scanner {f.source.value} rule {f.rule_id}: {f.description[:300]}", "scanner",
            scanner_finding_ids=[f.id], priority=prio,
        ))
    return out


def merge_candidates(scanner: list[Candidate], discovered: list[Candidate]) -> list[Candidate]:
    """Merge candidates for the same (category, path, function); order by priority then stable id."""
    merged: dict[tuple, Candidate] = {}
    for c in scanner + discovered:
        key = (c.category, c.path, c.function or f"line{c.start_line}")
        if key in merged:
            m = merged[key]
            m.scanner_finding_ids = sorted(set(m.scanner_finding_ids) | set(c.scanner_finding_ids))
            m.related_files = sorted(set(m.related_files) | set(c.related_files))
            if c.origin != m.origin:
                m.origin = "scanner+discovery"
                m.reason = m.reason + " | " + c.reason
            m.priority = max(m.priority, c.priority)
        else:
            merged[key] = c
    return sorted(merged.values(), key=lambda c: (-c.priority, c.path, c.start_line, c.id))

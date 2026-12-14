"""Deterministic AST navigation over a snapshot (SEC-006).

Only parses source; never imports or executes it.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .snapshot import Snapshot

ROUTE_DECORATOR_HINTS = ("route", ".get", ".post", ".put", ".delete", ".patch", "api_view", "app.get")


@dataclass
class FunctionInfo:
    name: str
    qualname: str
    path: str
    start_line: int
    end_line: int
    params: list[str]
    decorators: list[str]
    calls: list[str]
    is_route: bool
    route: str | None = None

    def summary(self) -> dict:
        return {
            "qualname": self.qualname, "path": self.path, "lines": [self.start_line, self.end_line],
            "params": self.params, "decorators": self.decorators, "is_route": self.is_route,
            "route": self.route,
        }


@dataclass
class ImportInfo:
    module: str
    names: list[str]
    line: int
    level: int = 0
    resolved_path: str | None = None


@dataclass
class FileIndex:
    path: str
    source: str
    lines: list[str]
    tree: ast.AST | None
    functions: list[FunctionInfo] = field(default_factory=list)
    imports: list[ImportInfo] = field(default_factory=list)
    module_symbols: dict[str, int] = field(default_factory=dict)
    parse_error: str | None = None


def call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return call_name(node.func)
    return ""


class CodeIndex:
    def __init__(self, snapshot: Snapshot):
        self.snapshot = snapshot
        self.root = snapshot.path
        self.files: dict[str, FileIndex] = {}
        module_map: dict[str, str] = {}
        for rel in snapshot.python_files:
            mod = rel[:-3].replace("/", ".") if rel.endswith(".py") else rel
            if mod.endswith(".__init__"):
                mod = mod[: -len(".__init__")]
            module_map[mod] = rel
        self.module_map = module_map
        for rel in snapshot.python_files:
            self.files[rel] = self._index_file(rel)

    # ---------------------------------------------------------------- build
    def _index_file(self, rel: str) -> FileIndex:
        source = (self.root / rel).read_text(encoding="utf-8", errors="replace")
        lines = source.splitlines()
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError as exc:
            return FileIndex(rel, source, lines, None, parse_error=f"SyntaxError line {exc.lineno}: {exc.msg}")
        fi = FileIndex(rel, source, lines, tree)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                fi.module_symbols[node.name] = node.lineno
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        fi.module_symbols[t.id] = node.lineno
        self._collect_functions(tree, rel, fi, prefix="")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    fi.imports.append(ImportInfo(a.name, [a.asname or a.name], node.lineno,
                                                 resolved_path=self._resolve_module(a.name, rel, 0)))
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                fi.imports.append(ImportInfo(mod, [a.name for a in node.names], node.lineno, node.level,
                                             resolved_path=self._resolve_module(mod, rel, node.level)))
        return fi

    def _collect_functions(self, node: ast.AST, rel: str, fi: FileIndex, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decos = [ast.get_source_segment(fi.source, d) or call_name(d) for d in child.decorator_list]
                route = None
                is_route = False
                for d in child.decorator_list:
                    dn = call_name(d)
                    if any(h in f".{dn}" or h == dn for h in ROUTE_DECORATOR_HINTS):
                        is_route = True
                        if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant):
                            route = str(d.args[0].value)
                calls = sorted({call_name(n) for n in ast.walk(child) if isinstance(n, ast.Call)} - {""})
                params = [a.arg for a in child.args.args + child.args.kwonlyargs]
                fi.functions.append(FunctionInfo(
                    name=child.name, qualname=f"{prefix}{child.name}", path=rel,
                    start_line=min([child.lineno] + [d.lineno for d in child.decorator_list]),
                    end_line=getattr(child, "end_lineno", child.lineno) or child.lineno,
                    params=params, decorators=decos, calls=calls, is_route=is_route, route=route,
                ))
                self._collect_functions(child, rel, fi, prefix=f"{prefix}{child.name}.")
            elif isinstance(child, ast.ClassDef):
                self._collect_functions(child, rel, fi, prefix=f"{prefix}{child.name}.")

    def _resolve_module(self, module: str, from_rel: str, level: int) -> str | None:
        if level:
            base = Path(from_rel).parent
            for _ in range(level - 1):
                base = base.parent
            parts = [p for p in base.as_posix().split("/") if p and p != "."]
            full = ".".join(parts + ([module] if module else []))
        else:
            full = module
        if full in self.module_map:
            return self.module_map[full]
        # try suffix match (repositories scanned from a sub-folder)
        for mod, rel in self.module_map.items():
            if mod.endswith("." + full) or mod == full:
                return rel
        return None

    # ---------------------------------------------------------------- queries
    def all_functions(self) -> list[FunctionInfo]:
        return [f for fi in self.files.values() for f in fi.functions]

    def function_at(self, path: str, line: int) -> FunctionInfo | None:
        fi = self.files.get(path)
        if not fi:
            return None
        best = None
        for f in fi.functions:
            if f.start_line <= line <= f.end_line and (best is None or f.start_line >= best.start_line):
                best = f
        return best

    def find_function(self, path: str | None, name: str) -> list[FunctionInfo]:
        out = []
        for f in self.all_functions():
            if (path is None or f.path == path) and (f.name == name or f.qualname == name):
                out.append(f)
        return out

    def find_symbol(self, name: str) -> list[dict]:
        out = []
        for rel, fi in self.files.items():
            if name in fi.module_symbols:
                out.append({"path": rel, "line": fi.module_symbols[name], "kind": "module-level"})
            for f in fi.functions:
                if f.qualname == name or f.name == name:
                    out.append({"path": rel, "line": f.start_line, "kind": "function", "qualname": f.qualname})
        # dedupe
        seen, uniq = set(), []
        for o in out:
            k = (o["path"], o["line"])
            if k not in seen:
                seen.add(k)
                uniq.append(o)
        return uniq

    def callers_of(self, name: str) -> list[FunctionInfo]:
        return [f for f in self.all_functions()
                if any(c == name or c.endswith("." + name) for c in f.calls)]

    def numbered(self, path: str, start: int, end: int) -> str:
        fi = self.files.get(path)
        lines = fi.lines if fi else (self.root / path).read_text(errors="replace").splitlines()
        start = max(1, start)
        end = min(len(lines), end)
        return "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))

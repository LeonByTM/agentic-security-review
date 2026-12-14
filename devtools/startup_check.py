"""Best-effort start-up check for ``python -m devtools`` (round-3 review, B2).

The orchestrator runs OUTSIDE the sandbox with the owner's rights, from the checkout an agent edits. Two
ways agent-planted code could run in it:

* a repository-root module or package that shadows an importable name (``argparse.py``, ``attrs/``,
  ``jsonschema/``): ``python -m devtools`` puts the current directory ahead of the standard library AND
  site-packages on ``sys.path``. ``devtools/__main__.py`` therefore removes the checkout root, ``''`` and the
  current directory from ``sys.path`` right after this check (:func:`drop_checkout_from_sys_path`), and the
  check refuses entries named like any stdlib, site-packages or known optional module (:func:`shadow_names`);
* an unchecked-hash ``.pyc`` in ``devtools/__pycache__``: Python loads it without comparing it with the
  source file, so the source can look unchanged.

The real protection is the sandbox: both profiles deny writes to ``devtools/``, to repository-root
``*.py``/``*.pyc``/``*.pth``/``*.so`` and to top-level directories named like standard-library modules
(:mod:`devtools.sandbox`), and the orchestrator halts the session if such a path changes. This check is a
second, BEST-EFFORT line for plants made some other way (an unsandboxed tool, ``--unsandboxed`` runs):

* it runs from ``devtools/__main__.py`` before any other import there, but AFTER the interpreter and
  ``runpy`` have imported their own modules (``warnings``, ``contextlib``, ``types``, ``functools``,
  ``collections``, ``importlib`` ...). A shadow of one of those runs before this check; the check then
  still refuses, but the planted code has already run;
* a planted ``devtools/__init__.pyc`` runs before it, too.

Hence the recommendation ``python -B -m devtools`` (does not WRITE bytecode into the checkout, so the owner's
own runs never create ``.pyc`` files there) or, stronger, ``python -B -X pycache_prefix=<private dir> -m
devtools``: with a cache prefix Python neither reads nor writes ``__pycache__`` inside the checkout, so a
planted ``.pyc`` is ignored. Neither flag prevents root-module shadowing; only the sandbox and this check do.

Uses only ``os`` and ``sys`` (already imported by the interpreter before ``sys.path[0]`` matters) and must
not import anything else, including ``from __future__``.
"""

import os
import sys

#: PEP 552 flags field: bit 0 = hash-based, bit 1 = check_source. 0b01 = hash-based and NEVER checked.
UNCHECKED_HASH_FLAGS = 0b01
SHADOW_SUFFIXES = (".py", ".pyc", ".pyo", ".pyw", ".so", ".pyd")
#: Names not in sys.stdlib_module_names/site-packages that stdlib or dependency code still tries to import
#: on this platform (start-up hooks, Windows-only/private stdlib helpers, and jsonschema's OPTIONAL format
#: checkers, which are imported only if present). Best effort.
EXTRA_SHADOW_NAMES = ("sitecustomize", "usercustomize", "_wmi", "_winapi", "_overlapped", "nt", "winreg", "msvcrt",
                      "_scproxy", "_osx_support", "fqdn", "isoduration", "jsonpointer", "rfc3339_validator",
                      "rfc3986_validator", "rfc3987", "rfc3987_syntax", "uri_template", "webcolors", "idna")
_NAMES_CACHE = None
REMEDY = ("Remove the listed file(s) after inspecting them (e.g. `rm -r devtools/__pycache__`), check `git status` "
          "for other unexpected changes, then run `python -B -m devtools ...`.")


def _identifier(name: str) -> bool:
    return bool(name) and name.replace("_", "a").isalnum() and not name[0].isdigit()


def _site_dirs() -> list:
    return [p for p in sys.path if p and os.path.basename(os.path.normpath(p)) in ("site-packages", "dist-packages")]


def _names_in_dir(directory, out: set, follow_pth: bool = True) -> None:
    try:
        entries = os.listdir(directory)
    except OSError:
        return
    for entry in entries:
        full = os.path.join(directory, entry)
        if entry.endswith((".dist-info", ".egg-info")):
            try:
                with open(os.path.join(full, "top_level.txt")) as fh:
                    out.update(line.strip() for line in fh if _identifier(line.strip()))
            except OSError:
                pass
            continue
        if entry.endswith(".pth") and follow_pth:
            try:
                with open(full) as fh:
                    lines = [ln.strip() for ln in fh]
            except OSError:
                continue
            for ln in lines:
                if ln.startswith(("import ", "import\t")):
                    first = ln.split(None, 1)[1].split(";")[0].split(",")[0].split(".")[0].strip()
                    if _identifier(first):
                        out.add(first)
                elif ln and not ln.startswith("#"):
                    target = ln if os.path.isabs(ln) else os.path.join(directory, ln)
                    if os.path.isdir(target):
                        _names_in_dir(target, out, follow_pth=False)  # editable installs etc.
            continue
        name = entry.split(".")[0]
        if _identifier(name) and name != "__pycache__":
            out.add(name)


def site_package_names() -> set:
    """Top-level names importable from the interpreter's site-packages (dirs, modules, top_level.txt, .pth)."""
    out: set = set()
    for d in _site_dirs():
        _names_in_dir(d, out)
    return out


def shadow_names() -> set:
    """Every top-level module name the unsandboxed CLI/orchestrator might import: stdlib (incl. builtins),
    site-packages, and EXTRA_SHADOW_NAMES. Cached per process."""
    global _NAMES_CACHE
    if _NAMES_CACHE is None:
        _NAMES_CACHE = frozenset(set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names)
                                 | set(EXTRA_SHADOW_NAMES) | site_package_names())
    return set(_NAMES_CACHE)


_shadow_names = shadow_names  # backwards-compatible alias


def shadowing_modules(directory) -> list:
    """Entries in ``directory`` that would shadow a standard-library module (``argparse.py``, ``json/``)."""
    names = _shadow_names()
    out = []
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        return out
    for entry in entries:
        full = os.path.join(directory, entry)
        stem, ext = os.path.splitext(entry)
        if ext.lower() in SHADOW_SUFFIXES and os.path.isfile(full):
            if stem.split(".")[0] in names:
                out.append(entry)
        elif entry in names and os.path.isdir(full):
            out.append(entry + "/")  # package or namespace portion (e.g. for an optional, uninstalled module)
    return out


def pyc_flags(path) -> int | None:
    try:
        with open(path, "rb") as fh:
            header = fh.read(16)
    except OSError:
        return None
    if len(header) < 8:
        return None
    return int.from_bytes(header[4:8], "little")


def unchecked_pycs(pycache_dir) -> list:
    """``*.pyc`` files in ``pycache_dir`` whose header marks them hash-based and unchecked."""
    out = []
    try:
        entries = sorted(os.listdir(pycache_dir))
    except OSError:
        return out
    for entry in entries:
        if entry.endswith(".pyc") and pyc_flags(os.path.join(pycache_dir, entry)) == UNCHECKED_HASH_FLAGS:
            out.append(entry)
    return out


def problems(package_dir=None, path0=None) -> list:
    """Human-readable problems; empty if none were found (best effort, see the module docstring)."""
    package_dir = os.path.realpath(package_dir or os.path.dirname(os.path.abspath(__file__)))
    repo_root = os.path.dirname(package_dir)
    dirs = [repo_root]
    if path0 is None and sys.path:
        path0 = sys.path[0] or os.getcwd()
    if path0:
        p0 = os.path.realpath(path0)
        if p0 not in dirs:
            dirs.append(p0)
    found = []
    for d in dirs:
        for entry in shadowing_modules(d):
            found.append(f"{os.path.join(d, entry)} shadows an importable module of the same name "
                         "(standard library or site-packages)")
    for entry in unchecked_pycs(os.path.join(package_dir, "__pycache__")):
        found.append(f"{os.path.join(package_dir, '__pycache__', entry)} is an unchecked-hash .pyc "
                     "(loaded without comparing it with the source)")
    return found


def drop_checkout_from_sys_path(package_dir=None) -> list:
    """Remove the checkout root, ``''`` and the current directory from ``sys.path`` (realpath compare).

    ``python -m devtools`` puts the checkout root ahead of the standard library AND site-packages, so any
    top-level package an agent writes (``attrs/``, ``jsonschema/`` ...) would be imported by the CLI. The
    ``devtools`` package itself is already imported; its submodules load through ``devtools.__path__``.
    Returns the removed entries.
    """
    package_dir = os.path.realpath(package_dir or os.path.dirname(os.path.abspath(__file__)))
    bad = {os.path.dirname(package_dir)}
    try:
        bad.add(os.path.realpath(os.getcwd()))
    except OSError:
        pass
    removed = []
    for entry in list(sys.path):
        if entry == "" or os.path.realpath(entry) in bad:
            sys.path.remove(entry)
            removed.append(entry)
    return removed


def enforce(package_dir=None, path0=None, stream=None) -> None:
    found = problems(package_dir, path0)
    if not found:
        return
    stream = stream or sys.stderr
    stream.write("devtools: REFUSING TO RUN - possible planted code in the checkout:\n")
    for f in found:
        stream.write(f"  - {f}\n")
    stream.write(REMEDY + "\n")
    raise SystemExit(2)

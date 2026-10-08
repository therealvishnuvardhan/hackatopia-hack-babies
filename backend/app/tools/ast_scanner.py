"""AST scanner: imports and direct calls, alias aware (FR-13), with safe-pattern rules (FR-15).

Scope is import-level and direct-call-level only (PRD non-goal: no inter-procedural analysis),
so calls made through instances, e.g. `session.get()`, are not resolved.
"""
import ast
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "env", "node_modules", "site-packages", "__pycache__",
             "build", "dist", ".tox", ".eggs"}
MAX_EVIDENCE = 20


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


# --- FR-15: call patterns known to be safe ------------------------------------------------------

def _yaml_safe_loader(call: ast.Call) -> bool:
    loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
    if loader is None and len(call.args) >= 2:
        loader = call.args[1]
    name = _dotted(loader) if loader is not None else None
    return bool(name) and name.split(".")[-1] in {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


# {(import root, function name): (predicate, note)}
SAFE_PATTERNS = {
    ("yaml", "load"): (_yaml_safe_loader, "yaml.load with SafeLoader"),
    ("yaml", "load_all"): (_yaml_safe_loader, "yaml.load_all with SafeLoader"),
}


class _FileScanner(ast.NodeVisitor):
    def __init__(self, roots: set[str], targets: set[str]):
        self.roots = roots
        self.targets = targets          # bare function names, e.g. {"load", "full_load"}
        self.aliases: dict[str, str] = {}   # local name -> fully qualified name
        self.imports: list[int] = []
        self.calls: list[tuple[int, str, bool, str | None]] = []  # line, qualified name, safe, note

    def visit_Import(self, node: ast.Import):
        for a in node.names:
            root = a.name.split(".")[0]
            if root not in self.roots:
                continue
            self.imports.append(node.lineno)
            if a.asname:
                self.aliases[a.asname] = a.name      # import x.y as z
            else:
                self.aliases[root] = root            # import x.y binds x

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.level or not node.module or node.module.split(".")[0] not in self.roots:
            return
        self.imports.append(node.lineno)
        for a in node.names:
            if a.name != "*":
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"  # from x import f as g

    def visit_Call(self, node: ast.Call):
        name = _dotted(node.func)
        if name:
            head, _, tail = name.partition(".")
            if head in self.aliases:
                qualified = self.aliases[head] + (f".{tail}" if tail else "")
                root, func = qualified.split(".")[0], qualified.split(".")[-1]
                if func in self.targets:
                    rule = SAFE_PATTERNS.get((root, func))
                    safe = bool(rule and rule[0](node))
                    self.calls.append((node.lineno, qualified, safe, rule[1] if safe else None))
        self.generic_visit(node)


def iter_source_files(repo_dir: str):
    root = Path(repo_dir)
    for path in sorted(root.rglob("*.py")):
        if not SKIP_DIRS & set(path.relative_to(root).parts[:-1]):
            yield path


def imported_roots(repo_dir: str) -> set[str]:
    """Every top-level module name the application imports anywhere (absolute imports only)."""
    roots: set[str] = set()
    for path in iter_source_files(repo_dir):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (SyntaxError, ValueError, OSError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                roots.add(node.module.split(".")[0])
    return roots


def scan(repo_dir: str, import_roots: list[str], functions: list[str]) -> dict:
    """Scan the application source.

    Returns {"imports": [Evidence], "calls": [Evidence], "safe_calls": [Evidence], "safe_notes": [str]}.
    `functions` may be qualified ("yaml.load") or bare ("load"); matching is by final name,
    restricted to names that resolve to one of `import_roots`.
    """
    roots = set(import_roots)
    targets = {f.split(".")[-1].strip("() ") for f in functions if f}
    out = {"imports": [], "calls": [], "safe_calls": [], "safe_notes": []}
    for path in iter_source_files(repo_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(text)
        except (SyntaxError, ValueError, OSError):
            continue
        scanner = _FileScanner(roots, targets)
        scanner.visit(tree)
        if not scanner.imports:
            continue
        lines = text.splitlines()
        rel = path.relative_to(repo_dir).as_posix()

        def ev(line: int) -> dict:
            return {"file": rel, "line": line, "snippet": lines[line - 1].strip()[:200]}

        out["imports"] += [ev(n) for n in scanner.imports]
        for line, _qualified, safe, note in scanner.calls:
            out["safe_calls" if safe else "calls"].append(ev(line))
            if note and note not in out["safe_notes"]:
                out["safe_notes"].append(note)
    for key in ("imports", "calls", "safe_calls"):
        out[key] = out[key][:MAX_EVIDENCE]
    return out

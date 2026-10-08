"""AST scanner: imports + calls incl. aliases (FR-13), safe-pattern downgrade (FR-15)."""


def scan(repo_dir: str, package: str, functions: list[str]) -> dict:
    """Return {"imported": bool, "calls": [Evidence dicts], "safe_patterns": [...]}."""
    raise NotImplementedError

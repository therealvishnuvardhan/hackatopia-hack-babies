"""CVSS vector -> base score, severity-label fallback (FR-7). Use the `cvss` package."""


def base_score(vector: str | None, severity_label: str | None = None) -> float:
    raise NotImplementedError

"""OSV.dev client (FR-5, FR-6). TODO: querybatch, full record fetch, alias dedupe."""


def query_batch(components: list[dict]) -> dict[str, list[str]]:
    raise NotImplementedError


def get_vuln(vuln_id: str) -> dict:
    raise NotImplementedError


def dedupe(records: list[dict]) -> list[dict]:
    raise NotImplementedError

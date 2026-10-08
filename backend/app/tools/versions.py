"""Semver helpers (FR-19, FR-21) built on packaging.version."""


def highest(versions: list[str]) -> str:
    raise NotImplementedError


def is_major_bump(old: str, new: str) -> bool:
    raise NotImplementedError

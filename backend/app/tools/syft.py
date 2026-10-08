"""Workspace + SBOM generation (FR-1..FR-4, NFR-5).

prepare_workspace(): clone the repo and install its requirements into an isolated venv.
generate_components(): Syft CycloneDX SBOM, falling back to pipdeptree, then to the pinned manifest.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from app import config
from app.tools import cache
from app.tools.versions import normalize

MANIFEST = "requirements.txt"
TOOLING = {"pip", "setuptools", "wheel", "pipdeptree", "distribute"}
GITHUB_URL = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")


class SbomError(RuntimeError):
    pass


def parse_repo_url(url: str) -> tuple[str, str]:
    m = GITHUB_URL.match(url.strip())
    if not m:
        raise SbomError("repo_url must look like https://github.com/<owner>/<repo>")
    return m.group(1), m.group(2)


def venv_python(venv_dir: str | Path) -> Path:
    v = Path(venv_dir)
    return v / "Scripts" / "python.exe" if os.name == "nt" else v / "bin" / "python"


def _run(cmd: list[str], timeout: int, cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                          encoding="utf-8", errors="replace")


def _rmtree(path: Path) -> None:
    def on_error(func, p, _exc):  # git objects are read-only on Windows
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if path.exists():
        shutil.rmtree(path, onerror=on_error)


def parse_manifest(text: str) -> list[Requirement]:
    reqs = []
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        try:
            reqs.append(Requirement(line))
        except InvalidRequirement:
            continue
    return reqs


def prepare_workspace(repo_url: str, progress=lambda msg: None) -> dict:
    """Clone + install. Returns {"repo_dir", "venv_dir", "installed"}.

    The workspace is keyed by repo URL and reused: offline runs use the last clone, and the
    venv is rebuilt only when requirements.txt changed (NFR-1, NFR-2).
    """
    parse_repo_url(repo_url)
    work = config.WORK_DIR / hashlib.sha256(repo_url.encode()).hexdigest()[:12]
    repo_dir, venv_dir, stamp = work / "repo", work / "venv", work / "requirements.sha"
    work.mkdir(parents=True, exist_ok=True)

    if not (config.OFFLINE and repo_dir.exists()):
        if config.OFFLINE:
            raise SbomError("OFFLINE=true but this repository was never cloned")
        progress("Cloning repository")
        _rmtree(repo_dir)
        r = _run(["git", "clone", "--depth", "1", "--", repo_url, str(repo_dir)], timeout=180)
        if r.returncode != 0:
            raise SbomError(f"git clone failed: {r.stderr.strip()[-300:]}")

    manifest = repo_dir / MANIFEST
    if not manifest.exists():
        raise SbomError(f"{MANIFEST} not found at the repository root")

    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    fresh = venv_python(venv_dir).exists() and stamp.exists() and stamp.read_text() == digest
    if fresh:
        return {"repo_dir": str(repo_dir), "venv_dir": str(venv_dir), "installed": True}
    if config.OFFLINE:
        return {"repo_dir": str(repo_dir), "venv_dir": str(venv_dir), "installed": False}

    progress("Installing dependencies into an isolated venv")
    _rmtree(venv_dir)
    stamp.unlink(missing_ok=True)
    r = _run([sys.executable, "-m", "venv", str(venv_dir)], timeout=180)
    if r.returncode != 0:
        return {"repo_dir": str(repo_dir), "venv_dir": str(venv_dir), "installed": False}
    pip = [str(venv_python(venv_dir)), "-m", "pip", "install", "--disable-pip-version-check", "--no-input"]
    r = _run([*pip, "-r", MANIFEST], timeout=config.INSTALL_TIMEOUT, cwd=str(repo_dir))
    if r.returncode != 0:
        # One unbuildable pin (e.g. an old sdist with no wheel for this Python) must not hide
        # the rest of the tree: install what we can, the SBOM takes the others from the manifest.
        progress("Full install failed; installing packages one by one")
        for req in parse_manifest(manifest.read_text(encoding="utf-8", errors="replace")):
            _run([*pip, str(req)], timeout=config.INSTALL_TIMEOUT, cwd=str(repo_dir))
    stamp.write_text(digest)
    return {"repo_dir": str(repo_dir), "venv_dir": str(venv_dir), "installed": True}


def _pipdeptree(venv_dir: str) -> list[dict]:
    r = _run([sys.executable, "-m", "pipdeptree", "--python", str(venv_python(venv_dir)),
              "--json", "--warn", "silence"], timeout=120)
    if r.returncode != 0:
        raise SbomError(f"pipdeptree failed: {r.stderr.strip()[-300:]}")
    return json.loads(r.stdout)


def syft_binary() -> str | None:
    """SYFT_BIN, else backend/bin/syft(.exe) dropped in by hand, else whatever is on PATH."""
    local = config.ROOT / "bin" / ("syft.exe" if os.name == "nt" else "syft")
    for candidate in (config.SYFT_BIN, str(local)):
        if candidate and Path(candidate).is_file():
            return candidate
    return shutil.which("syft")


def _syft(venv_dir: str) -> list[tuple[str, str]]:
    """[(name, version)] from a Syft CycloneDX SBOM of the venv (FR-2)."""
    binary = syft_binary()
    if not binary:
        raise SbomError("syft is not installed")
    r = _run([binary, f"dir:{venv_dir}", "-o", "cyclonedx-json", "-q"], timeout=180)
    if r.returncode != 0:
        raise SbomError(f"syft failed: {r.stderr.strip()[-300:]}")
    bom = json.loads(r.stdout)
    return [(c["name"], c["version"]) for c in bom.get("components", [])
            if c.get("purl", "").startswith("pkg:pypi/") and c.get("version")]


def generate_components(repo_dir: str, venv_dir: str, installed: bool) -> tuple[list[dict], str]:
    """Return (schemas.Component dicts, source) where source is syft | pipdeptree | manifest."""
    manifest_reqs = parse_manifest((Path(repo_dir) / MANIFEST).read_text(encoding="utf-8", errors="replace"))
    direct = {normalize(r.name) for r in manifest_reqs}
    # Exactly pinned direct dependencies are known even when nothing could be installed.
    pinned = [{"name": normalize(r.name), "version": next(iter(r.specifier)).version,
               "direct": True, "parents": []}
              for r in manifest_reqs
              if len(r.specifier) == 1 and next(iter(r.specifier)).operator == "=="]

    if not installed:
        return pinned, "manifest"

    tree: list[dict] = []
    try:
        tree = _pipdeptree(venv_dir)
    except (SbomError, OSError, ValueError, subprocess.TimeoutExpired):
        pass
    parents: dict[str, set[str]] = {}
    for node in tree:
        for dep in node.get("dependencies", []):
            parents.setdefault(normalize(dep["package_name"]), set()).add(normalize(node["package"]["package_name"]))

    try:
        pairs, source = _syft(venv_dir), "syft"
    except (SbomError, OSError, ValueError, subprocess.TimeoutExpired):
        if not tree:
            raise SbomError("both syft and pipdeptree failed")  # noqa: B904
        pairs = [(n["package"]["package_name"], n["package"]["installed_version"]) for n in tree]
        source = "pipdeptree"

    seen, comps = set(), []
    for name, version in pairs:
        name = normalize(name)
        if name in TOOLING or (name, version) in seen:
            continue
        seen.add((name, version))
        comps.append({"name": name, "version": version, "direct": name in direct,
                      "parents": sorted(parents.get(name, set()) - TOOLING)})
    found = {c["name"] for c in comps}
    missing = [p for p in pinned if p["name"] not in found]   # pins that failed to install
    if missing:
        comps, source = comps + missing, f"{source}+manifest"
    return sorted(comps, key=lambda c: c["name"]), source


def components_for(repo_url: str, progress=lambda msg: None) -> dict:
    """Full SBOM step. Offline runs fall back to the cached component list for this repo."""
    ws = prepare_workspace(repo_url, progress)
    progress("Generating SBOM")
    try:
        comps, source = generate_components(ws["repo_dir"], ws["venv_dir"], ws["installed"])
    except SbomError:
        comps = cache.get("sbom", repo_url)
        if comps is None:
            raise
        source = "cache"
    if source != "manifest":
        cache.put("sbom", repo_url, comps)
    return {**ws, "components": comps, "source": source}

"""Multi-case workspace — lets FARO analyse different datasets without code
changes, and reuse a dataset it already processed (no re-run).

Design: the **active case** lives in the usual ``evidence/`` dirs (so every
reader/writer stays unchanged). Each processed dataset is **archived** under
``evidence/cases/{case_id}/``. Switching cases = copy the archive back into
``evidence/`` (fast; no re-ingest). A dataset is identified by the SHA-256 of
its content, so re-importing the same file is recognised and skipped.

Registry (`evidence/registry.json`)::

    {"active": "<case_id>",
     "cases": {"<case_id>": {"name", "csv_path", "sha256", "rows", "processed_at"}}}
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

EVIDENCE = Path("evidence")
REPORTS = Path("reports")
CASES = EVIDENCE / "cases"
REGISTRY = EVIDENCE / "registry.json"

#: Subdirectories under ``evidence/`` that constitute a case's artifacts.
ARTIFACT_SUBDIRS = ["aggregates", "evidence_packs", "enrichment", "agent_runs"]
#: Directories at repo root that are also per-case (archived/restored together).
ROOT_ARTIFACT_DIRS = ["reports"]
ARTIFACT_FILES = ["manifest.sha256"]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def _read_registry() -> dict:
    if REGISTRY.exists():
        try:
            return json.loads(REGISTRY.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"active": None, "cases": {}}


def _write_registry(reg: dict) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    REGISTRY.write_text(json.dumps(reg, indent=2, ensure_ascii=False), encoding="utf-8")


def registry() -> dict:
    return _read_registry()


def list_cases() -> list[dict]:
    """All registered cases, newest first, with ``active`` flag."""
    reg = _read_registry()
    out = []
    for cid, meta in reg.get("cases", {}).items():
        out.append({"case_id": cid, "active": cid == reg.get("active"), **meta})
    return sorted(out, key=lambda c: c.get("processed_at", ""), reverse=True)


def active_case() -> str | None:
    return _read_registry().get("active")


def is_processed(case_id: str) -> bool:
    """True if the case is registered AND its archive has the key artifact."""
    reg = _read_registry()
    if case_id not in reg.get("cases", {}):
        return False
    return (CASES / case_id / "evidence_packs" / "case_summary.json").exists()


def registry_is_empty() -> bool:
    return not _read_registry().get("cases")


# ---------------------------------------------------------------------------
# Case identity
# ---------------------------------------------------------------------------

def case_id_for(csv_path: str | Path, sha256: str) -> str:
    """Human-readable, content-unique id: ``{filename-stem}_{sha8}``."""
    stem = Path(csv_path).stem.replace(" ", "_")[:40]
    return f"{stem}_{sha256[:8]}"


def find_case_by_hash(sha256: str) -> str | None:
    for cid, meta in _read_registry().get("cases", {}).items():
        if meta.get("sha256") == sha256:
            return cid
    return None


# ---------------------------------------------------------------------------
# Archive / restore / activate
# ---------------------------------------------------------------------------

def archive_active(case_id: str) -> Path:
    """Mirror the current artifacts into ``evidence/cases/{id}/``.

    The archive is an EXACT mirror: each subdir is replaced (not merged), so a
    re-archive never leaves stale files from a previous run in the archive.

    Archives both ``evidence/`` subdirectories AND root-level artifact dirs
    like ``reports/`` so AI-generated content persists across dataset switches.
    """
    dst = CASES / case_id
    dst.mkdir(parents=True, exist_ok=True)
    for sub in ARTIFACT_SUBDIRS:
        src = EVIDENCE / sub
        d = dst / sub
        if d.exists():
            shutil.rmtree(d)
        if src.exists():
            shutil.copytree(src, d)
    for sub in ROOT_ARTIFACT_DIRS:
        src = Path(sub)
        d = dst / sub
        if d.exists():
            shutil.rmtree(d)
        if src.exists():
            shutil.copytree(src, d)
    for f in ARTIFACT_FILES:
        if (EVIDENCE / f).exists():
            shutil.copy2(EVIDENCE / f, dst / f)
    return dst


def restore(case_id: str) -> None:
    """Restore an archived case into the active directories.

    Every artifact subdir is cleared first, so a case that has no ``agent_runs``
    (agent never run) yields an empty ``evidence/agent_runs`` — the previous
    case's AI findings never linger into the newly-activated dataset.
    """
    src = CASES / case_id
    if not src.exists():
        raise FileNotFoundError(f"No archived case '{case_id}' at {src}")
    for sub in ARTIFACT_SUBDIRS:
        s = src / sub
        active = EVIDENCE / sub
        if active.exists():
            shutil.rmtree(active)
        if s.exists():
            shutil.copytree(s, active)
        else:
            active.mkdir(parents=True, exist_ok=True)
    for sub in ROOT_ARTIFACT_DIRS:
        s = src / sub
        active = Path(sub)
        if s.exists():
            # Only replace when the archive actually has this directory;
            # otherwise leave the current one alone (preserve existing reports).
            if active.exists():
                shutil.rmtree(active)
            shutil.copytree(s, active)
    for f in ARTIFACT_FILES:
        if (src / f).exists():
            shutil.copy2(src / f, EVIDENCE / f)


def set_active(case_id: str) -> None:
    reg = _read_registry()
    reg["active"] = case_id
    _write_registry(reg)


def register(case_id: str, *, name: str, csv_path: str, sha256: str, rows: int) -> None:
    reg = _read_registry()
    reg.setdefault("cases", {})[case_id] = {
        "name": name,
        "csv_path": str(csv_path),
        "sha256": sha256,
        "rows": rows,
        "processed_at": datetime.now(timezone.utc).isoformat(),
    }
    _write_registry(reg)

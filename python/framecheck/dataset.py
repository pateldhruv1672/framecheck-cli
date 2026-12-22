"""Dataset-level manifests, and comparison between dataset versions."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import __version__, engine

DatasetManifest = dict[str, Any]


def scan(
    root: Path,
    config: Path,
    calibration: Path | None,
    version: str,
    pattern: str = "**/*.log",
    jobs: int = 4,
) -> DatasetManifest:
    """Verify every capture under `root`. Unreadable files are listed, never skipped."""
    captures = sorted(p for p in root.glob(pattern) if p.is_file())

    def check(path: Path) -> dict[str, Any]:
        entry: dict[str, Any] = {"path": path.relative_to(root).as_posix()}
        try:
            result = engine.verify(path, config, calibration)
        except engine.EngineError as error:
            return {**entry, "verdict": "unreadable", "error": str(error)}
        kinds: dict[str, int] = {}
        for issue in result["issues"]:
            kinds[issue["kind"]] = kinds.get(issue["kind"], 0) + 1
        return {
            **entry,
            "verdict": result["verdict"],
            "sha256": result["capture"]["sha256"],
            "records": result["capture"]["records"],
            "issues": dict(sorted(kinds.items())),
            "quarantine": result["quarantine"],
            "config_sha256": result["config_sha256"],
            "calibration_sha256": result["calibration_sha256"],
        }

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        entries = list(pool.map(check, captures))
    summary = {name: 0 for name in ("pass", "warn", "quarantine", "unreadable")}
    for entry in entries:
        summary[entry["verdict"]] += 1
    return {
        "schema_version": 1,
        "tool": {"name": "framecheck", "version": __version__},
        "dataset_version": version,
        "summary": summary,
        "captures": entries,
    }


def diff(old: DatasetManifest, new: DatasetManifest) -> dict[str, list[dict[str, Any]]]:
    """What changed between two versions, most dangerous first.

    `content_changed` is silent corruption: same path, different bytes.
    `meaning_changed` has identical bytes but another config or calibration, so
    the decoded values differ even though every file hash still matches.
    """
    before = {c["path"]: c for c in old["captures"]}
    after = {c["path"]: c for c in new["captures"]}
    out: dict[str, list[dict[str, Any]]] = {
        "content_changed": [],
        "meaning_changed": [],
        "verdict_changed": [],
        "removed": [{"path": p} for p in sorted(before.keys() - after.keys())],
        "added": [
            {"path": p, "verdict": after[p]["verdict"]}
            for p in sorted(after.keys() - before.keys())
        ],
    }
    for path in sorted(before.keys() & after.keys()):
        a, b = before[path], after[path]
        if a.get("sha256") != b.get("sha256"):
            out["content_changed"].append(
                {"path": path, "old": a.get("sha256"), "new": b.get("sha256")}
            )
        changed = [k for k in ("config_sha256", "calibration_sha256") if a.get(k) != b.get(k)]
        if changed and a.get("sha256") == b.get("sha256"):
            out["meaning_changed"].append({"path": path, "changed": changed})
        if a["verdict"] != b["verdict"]:
            out["verdict_changed"].append({"path": path, "old": a["verdict"], "new": b["verdict"]})
    return out

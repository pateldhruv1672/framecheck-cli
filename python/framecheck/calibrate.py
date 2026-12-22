"""Fit bias and gain from captures taken at known reference loads."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import engine

# Problems that make a reference capture's mean untrustworthy. Dropped frames
# do not, and "calibration_invalid" is expected before a calibration exists.
BLOCKING = {"clipping", "short_frame", "parse_error", "stream_missing"}


class CalibrationError(ValueError):
    pass


@dataclass(frozen=True)
class Fit:
    bias: float
    gain: float
    residual_rms: float


def fit_line(raw: Sequence[float], load: Sequence[float]) -> Fit:
    """Least squares for load = (raw - bias) * gain."""
    if len(raw) != len(load) or len(raw) < 2:
        raise CalibrationError("need at least two reference points")
    n = len(raw)
    mean_raw, mean_load = math.fsum(raw) / n, math.fsum(load) / n
    sxx = math.fsum((r - mean_raw) ** 2 for r in raw)
    sxy = math.fsum((r - mean_raw) * (y - mean_load) for r, y in zip(raw, load, strict=True))
    if sxx == 0 or sxy == 0:
        raise CalibrationError("reference points do not span a range")
    gain = sxy / sxx
    bias = mean_raw - mean_load / gain
    residuals = [(r - bias) * gain - y for r, y in zip(raw, load, strict=True)]
    return Fit(bias, gain, math.sqrt(math.fsum(e * e for e in residuals) / n))


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def calibrate(
    plan_path: Path, config: Path, now: datetime, max_residual_fraction: float = 0.02
) -> dict[str, Any]:
    """Run a calibration plan; capture paths are relative to the plan file."""
    plan = json.loads(plan_path.read_text())
    manifests: dict[Path, engine.Manifest] = {}
    entries: list[dict[str, Any]] = []
    for item in plan["channels"]:
        name = f"{item['stream']}/{item['channel']}"
        raw: list[float] = []
        load: list[float] = []
        for point in item["points"]:
            capture = plan_path.parent / point["capture"]
            if capture not in manifests:
                manifests[capture] = engine.verify(capture, config)
            raw.append(_reference_mean(manifests[capture], item["stream"], item["channel"], name))
            load.append(float(point["load"]))
        fit = fit_line(raw, load)
        span = max(load) - min(load)
        if fit.residual_rms > max_residual_fraction * span:
            raise CalibrationError(
                f"{name}: residual {fit.residual_rms:.4g} {item['unit']} exceeds "
                f"{max_residual_fraction:.1%} of the {span:g} {item['unit']} span"
            )
        entries.append(
            {
                "stream": item["stream"],
                "channel": item["channel"],
                "sensor_serial": item["sensor_serial"],
                "bias": fit.bias,
                "gain": fit.gain,
                "unit": item["unit"],
                "created_at": _utc(now),
                "valid_until": _utc(now + timedelta(days=int(plan["valid_days"]))),
                "residual_rms": fit.residual_rms,
                "points": len(raw),
            }
        )
    return {"schema_version": 1, "calibrations": entries}


def _reference_mean(manifest: engine.Manifest, stream: str, channel: str, name: str) -> float:
    capture = manifest["capture"]["file"]
    for issue in manifest["issues"]:
        relevant = issue["stream"] in (None, stream) and issue["channel"] in (None, channel)
        if relevant and issue["kind"] in BLOCKING:
            raise CalibrationError(f"{name}: {capture} has {issue['kind']}: {issue['detail']}")
    for stats in manifest["streams"]:
        for item in stats["channels"]:
            if stats["name"] == stream and item["name"] == channel and item["samples"] > 0:
                return float(item["raw_mean"])
    raise CalibrationError(f"{name}: no samples in {capture}")

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from framecheck import calibrate, cli, dataset, engine, synth
from hypothesis import given
from hypothesis import strategies as st

from .test_verify import CALIBRATION, CONFIG

NOW = datetime(2023, 11, 14, tzinfo=UTC)


@given(
    bias=st.floats(-5000, 5000),
    gain=st.floats(1e-4, 10) | st.floats(-10, -1e-4),
    raw=st.lists(st.integers(-30000, 30000), min_size=2, max_size=8, unique=True),
)
def test_fit_recovers_a_known_line(bias: float, gain: float, raw: list[int]) -> None:
    fit = calibrate.fit_line(raw, [(r - bias) * gain for r in raw])
    for r in raw:
        assert (r - fit.bias) * fit.gain == pytest.approx((r - bias) * gain, abs=1e-3)


def write_plan(folder: Path, loads: dict[float, float], **faults: Any) -> Path:
    points = []
    for load, level in loads.items():
        name = f"load{load:g}.log"
        records = synth.generate(2000, level=(level, 0), amplitude=0, faults=synth.Faults(**faults))
        (folder / name).write_bytes(synth.to_candump(records))
        points.append({"capture": name, "load": load})
    plan = folder / "plan.json"
    channel = {
        "stream": "wrist", "channel": "fx", "sensor_serial": "FT-0042", "unit": "N",
        "points": points,
    }  # fmt: skip
    plan.write_text(json.dumps({"valid_days": 90, "channels": [channel]}))
    return plan


def test_calibration_round_trip(tmp_path: Path) -> None:
    plan = write_plan(tmp_path, {0: 100, 50: 5100, 100: 10100})
    result = calibrate.calibrate(plan, CONFIG, NOW)
    entry = result["calibrations"][0]
    assert entry["bias"] == pytest.approx(100, abs=1)
    assert entry["gain"] == pytest.approx(0.01, rel=1e-3)
    assert entry["valid_until"] == "2024-02-12T00:00:00Z"
    out = tmp_path / "cal.json"
    out.write_text(json.dumps(result))
    manifest = engine.verify(tmp_path / "load50.log", CONFIG, out)
    # fz was never calibrated; fx no longer appears.
    assert [i["channel"] for i in manifest["issues"]] == ["fz"]


def test_calibration_refuses_bad_references(tmp_path: Path) -> None:
    clipped = write_plan(tmp_path, {0: 0, 50: 5000}, clip=range(10, 60))
    with pytest.raises(calibrate.CalibrationError, match="clipping"):
        calibrate.calibrate(clipped, CONFIG, NOW)
    bent = write_plan(tmp_path, {0: 0, 50: 9000, 100: 10000})
    with pytest.raises(calibrate.CalibrationError, match="residual"):
        calibrate.calibrate(bent, CONFIG, NOW)


def test_dataset_versions(tmp_path: Path) -> None:
    root = tmp_path / "data"
    (root / "run").mkdir(parents=True)
    for i, name in enumerate(["a.log", "run/b.log", "run/c.log"]):
        (root / name).write_bytes(synth.to_candump(synth.generate(500, seed=i)))
    v1 = dataset.scan(root, CONFIG, CALIBRATION, "v1")
    assert v1["summary"]["pass"] == 3
    assert not any(dataset.diff(v1, v1).values())

    (root / "a.log").write_bytes(synth.to_candump(synth.generate(500, seed=99)))
    (root / "run/c.log").unlink()
    v2 = dataset.scan(root, CONFIG, CALIBRATION, "v2")
    changes = dataset.diff(v1, v2)
    assert [c["path"] for c in changes["content_changed"]] == ["a.log"]
    assert [c["path"] for c in changes["removed"]] == ["run/c.log"]

    document = json.loads(CALIBRATION.read_text())
    document["calibrations"][0]["gain"] = 0.02
    other = tmp_path / "other.json"
    other.write_text(json.dumps(document))
    v3 = dataset.scan(root, CONFIG, other, "v3")
    assert {c["path"] for c in dataset.diff(v2, v3)["meaning_changed"]} == {"a.log", "run/b.log"}

    paths = []
    for i, manifest in enumerate((v1, v2)):
        paths.append(tmp_path / f"{i}.json")
        paths[-1].write_text(json.dumps(manifest))
    assert cli.main(["diff", str(paths[0]), str(paths[1])]) == 1
    assert cli.main(["diff", str(paths[0]), str(paths[0])]) == 0

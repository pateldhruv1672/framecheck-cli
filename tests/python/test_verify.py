from __future__ import annotations

import csv
import hashlib
import io
import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from framecheck import cli, engine, synth
from hypothesis import given, settings
from hypothesis import strategies as st

EXAMPLES = Path(__file__).parents[2] / "examples"
CONFIG = EXAMPLES / "force-sensor.json"
CALIBRATION = EXAMPLES / "calibration.json"
ENCODERS = {"candump": synth.to_candump, "serial": synth.to_serial}


def verify_bytes(folder: Path, data: bytes) -> dict[str, Any]:
    path = folder / "capture.bin"
    path.write_bytes(data)
    manifest = engine.verify(path, CONFIG, CALIBRATION)
    schema = json.loads(
        (resources.files("framecheck") / "schemas" / "manifest.schema.json").read_text()
    )
    jsonschema.validate(manifest, schema)
    assert manifest["capture"]["sha256"] == hashlib.sha256(data).hexdigest()
    return manifest


def kinds(manifest: dict[str, Any]) -> set[str]:
    return {issue["kind"] for issue in manifest["issues"]}


@pytest.mark.parametrize("fmt", ENCODERS)
def test_clean_capture_passes(tmp_path: Path, fmt: str) -> None:
    manifest = verify_bytes(tmp_path, ENCODERS[fmt](synth.generate(5000)))
    assert manifest["issues"] == []
    assert manifest["verdict"] == "pass"
    assert manifest["capture"]["format"] == fmt
    assert abs(manifest["streams"][0]["clock_skew_ppm"]) < 10


@pytest.mark.parametrize("fmt", ENCODERS)
def test_each_fault_is_named(tmp_path: Path, fmt: str) -> None:
    faults = synth.Faults(
        drop={1000, 1001},
        duplicate={1500},
        clip=range(2000, 2050),
        uncalibrated=range(0, 100),
        corrupt={3000},
        skew_ppm=600,
    )
    manifest = verify_bytes(tmp_path, ENCODERS[fmt](synth.generate(5000, faults=faults)))
    assert kinds(manifest) == {
        "sequence_gap", "sequence_duplicate", "clipping", "uncalibrated", "parse_error",
        "clock_skew",
    }  # fmt: skip
    stream = manifest["streams"][0]
    assert stream["dropped"] == 3  # two dropped, one corrupted on disk
    assert stream["clock_skew_ppm"] == pytest.approx(600, abs=10)
    clip = next(i for i in manifest["issues"] if i["kind"] == "clipping")
    assert (clip["channel"], clip["count"]) == ("fx", 50)


@settings(max_examples=60, deadline=None)
@given(
    data=st.data(),
    frames=st.integers(min_value=50, max_value=1500),
    fmt=st.sampled_from(sorted(ENCODERS)),
)
def test_drop_count_is_exact(
    tmp_path_factory: pytest.TempPathFactory, data: st.DataObject, frames: int, fmt: str
) -> None:
    """Whatever is removed, including runs past the 8-bit counter, is counted."""
    start = data.draw(st.integers(1, frames - 2))
    length = data.draw(st.integers(1, frames - 1 - start))
    single = data.draw(st.sets(st.integers(1, frames - 2), max_size=10))
    drop = single | set(range(start, start + length))
    records = synth.generate(frames, faults=synth.Faults(drop=drop))
    manifest = verify_bytes(tmp_path_factory.mktemp("drop"), ENCODERS[fmt](records))
    dropped = manifest["streams"][0]["dropped"]
    # A run of exactly k*256 frames leaves the counter continuous, so it is
    # reported as a hole in time rather than as a number of frames.
    hidden = sum(run for run in _runs(drop) if run % 256 == 0)
    assert dropped == len(drop) - hidden
    assert ("timing_gap" in kinds(manifest)) == (hidden > 0)
    assert manifest["verdict"] == "quarantine"


def _runs(values: set[int]) -> list[int]:
    runs: list[int] = []
    for value in sorted(values):
        if value - 1 in values:
            runs[-1] += 1
        else:
            runs.append(1)
    return runs


@settings(max_examples=150, deadline=None)
@given(st.binary(max_size=600))
def test_garbage_never_crashes_the_engine(
    tmp_path_factory: pytest.TempPathFactory, blob: bytes
) -> None:
    manifest = verify_bytes(tmp_path_factory.mktemp("junk"), blob)
    assert "stream_missing" in kinds(manifest)
    assert manifest["verdict"] == "quarantine"


def test_decode_applies_calibration_and_marks_bad_rows(tmp_path: Path) -> None:
    faults = synth.Faults(clip=range(20, 30))
    path = tmp_path / "c.log"
    path.write_bytes(synth.to_candump(synth.generate(100, faults=faults)))
    rows = list(csv.DictReader(io.StringIO(engine.decode(path, CONFIG, "wrist", CALIBRATION))))
    assert len(rows) == 100
    assert [int(r["record"]) for r in rows if r["ok"] == "0"] == list(range(21, 31))
    assert float(rows[20]["fx_N"]) == pytest.approx((32767 - 12) * 0.01)
    raw = csv.DictReader(io.StringIO(engine.decode(path, CONFIG, "wrist")))
    assert raw.fieldnames is not None and "fx_raw" in raw.fieldnames


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("valid_until", "2023-11-02T00:00:00Z", "expired"),
        ("sensor_serial", "FT-0001", "belongs to sensor"),
        ("channel", "fy", "no calibration entry"),
    ],
)
def test_wrong_calibration_is_refused(tmp_path: Path, field: str, value: str, reason: str) -> None:
    document = json.loads(CALIBRATION.read_text())
    document["calibrations"][0][field] = value
    calibration = tmp_path / "cal.json"
    calibration.write_text(json.dumps(document))
    capture = tmp_path / "c.log"
    capture.write_bytes(synth.to_candump(synth.generate(100)))
    manifest = engine.verify(capture, CONFIG, calibration)
    assert [i["channel"] for i in manifest["issues"]] == ["fx"]
    assert reason in manifest["issues"][0]["detail"]


def test_cli_exit_codes_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, bad = tmp_path / "<good>.log", tmp_path / "bad.log"
    assert cli.main(["synth", str(good), "--frames", "3000"]) == 0
    assert cli.main(["synth", str(bad), "--frames", "3000", "--faulty"]) == 0
    base = ["--config", str(CONFIG), "--calibration", str(CALIBRATION)]
    page = tmp_path / "r.html"
    assert cli.main(["verify", str(good), *base, "--report", str(page)]) == 0
    assert "Safe to use" in page.read_text()
    assert "<good>" not in page.read_text()  # names are escaped
    assert cli.main(["verify", str(bad), *base, "--report", str(page)]) == 1
    assert "Quarantined" in page.read_text()
    assert cli.main(["verify", str(tmp_path / "missing.log"), *base]) == 2
    assert "framecheck:" in capsys.readouterr().err

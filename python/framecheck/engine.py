"""Thin wrapper around the native `framecheck-core` executable."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

Manifest = dict[str, Any]


class EngineError(RuntimeError):
    """The engine rejected its input, as opposed to finding bad data in it."""


def core_path() -> Path:
    """FRAMECHECK_CORE, then the binary shipped in the wheel, then PATH."""
    override = os.environ.get("FRAMECHECK_CORE")
    if override:
        return Path(override)
    bundled = Path(__file__).parent / "bin" / "framecheck-core"
    if bundled.exists():
        return bundled
    found = shutil.which("framecheck-core")
    if found is None:
        raise EngineError("framecheck-core not found; reinstall the package or set FRAMECHECK_CORE")
    return Path(found)


def _run(args: list[str]) -> str:
    done = subprocess.run([str(core_path()), *args], capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1):
        lines = done.stderr.strip().splitlines()
        message = lines[0] if lines else f"exited with status {done.returncode}"
        raise EngineError(message.removeprefix("framecheck-core: "))
    return done.stdout


def _common(capture: Path, config: Path, calibration: Path | None, fmt: str | None) -> list[str]:
    args = ["--config", str(config)]
    if calibration is not None:
        args += ["--calibration", str(calibration)]
    if fmt is not None:
        args += ["--format", fmt]
    # An absolute path cannot be mistaken for an option.
    return [*args, str(capture.absolute())]


def verify(
    capture: Path,
    config: Path,
    calibration: Path | None = None,
    fmt: str | None = None,
    plot: Path | None = None,
) -> Manifest:
    args = ["verify", *_common(capture, config, calibration, fmt)]
    if plot is not None:
        args += ["--plot", str(plot)]
    manifest: Manifest = json.loads(_run(args))
    return manifest


def decode(
    capture: Path,
    config: Path,
    stream: str,
    calibration: Path | None = None,
    fmt: str | None = None,
) -> str:
    return _run(["decode", "--stream", stream, *_common(capture, config, calibration, fmt)])

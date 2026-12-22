"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, calibrate, dataset, engine, report, synth

OK, QUARANTINE, USAGE = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="framecheck",
        description="Verify sensor captures before they reach training or tuning.",
        epilog="Exit status: 0 clean or warnings only, 1 quarantined, 2 usage or input error.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        return command

    def inputs(command: argparse.ArgumentParser) -> None:
        command.add_argument("capture", type=Path)
        command.add_argument("--config", type=Path, required=True)
        command.add_argument("--calibration", type=Path)
        command.add_argument("--format", choices=["candump", "serial"])

    verify = add("verify", "Check one capture and write its quarantine manifest.")
    inputs(verify)
    verify.add_argument("--out", type=Path, help="manifest path (default: standard output)")
    verify.add_argument("--report", type=Path, help="also write an HTML report")

    decode = add("decode", "Write one stream as calibrated CSV with an ok column.")
    inputs(decode)
    decode.add_argument("--stream", required=True)
    decode.add_argument("--out", type=Path)

    fit = add("calibrate", "Fit bias and gain from captures at known loads.")
    fit.add_argument("plan", type=Path)
    fit.add_argument("--config", type=Path, required=True)
    fit.add_argument("--out", type=Path)

    scan = add("scan", "Verify every capture in a dataset.")
    scan.add_argument("root", type=Path)
    scan.add_argument("--config", type=Path, required=True)
    scan.add_argument("--calibration", type=Path)
    scan.add_argument("--dataset-version", required=True)
    scan.add_argument("--pattern", default="**/*.log")
    scan.add_argument("--jobs", type=int, default=4)
    scan.add_argument("--out", type=Path)

    diff = add("diff", "Compare two dataset manifests; exit 1 on silent changes.")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)

    make = add("synth", "Write a synthetic capture, optionally with faults.")
    make.add_argument("out", type=Path)
    make.add_argument("--frames", type=int, default=10_000)
    make.add_argument("--format", choices=["candump", "serial"], default="candump")
    make.add_argument("--faulty", action="store_true")
    make.add_argument("--seed", type=int, default=0)
    return parser


def _emit(value: Any, out: Path | None) -> None:
    text = value if isinstance(value, str) else json.dumps(value, indent=2) + "\n"
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text)


def _verify(args: argparse.Namespace) -> int:
    if args.report is None:
        manifest = engine.verify(args.capture, args.config, args.calibration, args.format)
    else:
        with tempfile.TemporaryDirectory() as folder:
            plot = Path(folder) / "plot.json"
            manifest = engine.verify(args.capture, args.config, args.calibration, args.format, plot)
            args.report.write_text(report.render(manifest, json.loads(plot.read_text())))
    _emit(manifest, args.out)
    counts = f"{len(manifest['issues'])} issues, {len(manifest['quarantine'])} quarantined ranges"
    print(f"{manifest['capture']['file']}: {manifest['verdict']} ({counts})", file=sys.stderr)
    return QUARANTINE if manifest["verdict"] == "quarantine" else OK


def _decode(args: argparse.Namespace) -> int:
    _emit(
        engine.decode(args.capture, args.config, args.stream, args.calibration, args.format),
        args.out,
    )
    return OK


def _scan(args: argparse.Namespace) -> int:
    result = dataset.scan(
        args.root, args.config, args.calibration, args.dataset_version, args.pattern, args.jobs
    )
    if not result["captures"]:
        raise ValueError(f"no captures match {args.pattern} under {args.root}")
    _emit(result, args.out)
    summary = result["summary"]
    print(", ".join(f"{count} {name}" for name, count in summary.items()), file=sys.stderr)
    return QUARANTINE if summary["quarantine"] or summary["unreadable"] else OK


def _diff(args: argparse.Namespace) -> int:
    changes = dataset.diff(json.loads(args.old.read_text()), json.loads(args.new.read_text()))
    _emit(changes, None)
    return QUARANTINE if changes["content_changed"] or changes["meaning_changed"] else OK


def _synth(args: argparse.Namespace) -> int:
    faults = None
    if args.faulty:
        n = args.frames
        faults = synth.Faults(
            drop=set(range(n // 5, n // 5 + 7)),
            duplicate={n // 3},
            clip=range(n // 2, n // 2 + n // 40),
            uncalibrated=range(0, n // 50),
            corrupt={3 * n // 4},
            skew_ppm=450,
        )
    records = synth.generate(args.frames, faults=faults, seed=args.seed)
    encode = synth.to_candump if args.format == "candump" else synth.to_serial
    args.out.write_bytes(encode(records))
    return OK


def _calibrate(args: argparse.Namespace) -> int:
    _emit(calibrate.calibrate(args.plan, args.config, datetime.now(UTC)), args.out)
    return OK


COMMANDS = {
    "verify": _verify,
    "decode": _decode,
    "calibrate": _calibrate,
    "scan": _scan,
    "diff": _diff,
    "synth": _synth,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (engine.EngineError, OSError, ValueError) as error:
        print(f"framecheck: {error}", file=sys.stderr)
    except KeyError as error:
        print(f"framecheck: input file is missing key {error}", file=sys.stderr)
    return USAGE


if __name__ == "__main__":
    sys.exit(main())

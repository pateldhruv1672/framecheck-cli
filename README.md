# FrameCheck

FrameCheck verifies high-rate sensor captures before they reach model training or control tuning.
It reads SocketCAN `candump` logs and framed serial captures, finds the faults that quietly corrupt
a dataset, and writes a machine-readable quarantine manifest plus an HTML report.

A C++20 engine does the parsing and checking. A typed Python package adds calibration, dataset
manifests, reports and synthetic captures.

![FrameCheck report for a quarantined capture: two force signals with faulty spans shaded, above tables of stream statistics and issues](docs/images/report.png)

*The HTML report for a synthetic capture with known faults, made by the commands in
[Quick start](#quick-start).*

## What it detects

| Problem | How |
| --- | --- |
| Dropped, duplicated and late frames | Sequence ids of any width. Elapsed time resolves gaps longer than the counter range. |
| Counter restarts and pauses | Told apart from drops by comparing ids with elapsed time |
| Clock skew and clock jumps | Least-squares fit of device time against host time. Skew is flagged only when it exceeds the limit by three standard errors. |
| Clipping | Runs of samples held at the configured rails |
| Uncalibrated sensors | Status bits, and missing, expired or wrong-serial calibration entries |
| Damaged records | Bad lines, COBS framing or CRC. Reading continues after them. |

## Quick start

Needs CMake 3.24+, a C++20 compiler and Python 3.11+ on Linux or macOS.

```bash
pip install .

framecheck synth demo.log --frames 20000 --faulty
framecheck verify demo.log \
  --config examples/force-sensor.json \
  --calibration examples/calibration.json \
  --out manifest.json --report report.html
```

The exit status is `0` for clean data or warnings, `1` for quarantined data and `2` for bad input,
so `framecheck verify` can gate a pipeline directly.

## Commands

| Command | Purpose |
| --- | --- |
| `verify` | Check one capture |
| `decode` | Write one stream as calibrated CSV; quarantined rows have `ok=0`, uncalibrated columns end in `_raw` |
| `calibrate` | Fit bias and gain from captures at known loads; refuses clipped captures and poor fits |
| `scan` | Verify a whole dataset into one manifest |
| `diff` | Compare two dataset manifests |
| `synth` | Generate captures with known faults |

`diff` exits `1` when a file's bytes changed under the same path, and also when the bytes match but
the config or calibration used to interpret them does not.

### Calibration plan

```json
{
  "valid_days": 180,
  "channels": [{
    "stream": "wrist", "channel": "fx", "sensor_serial": "FT-0042", "unit": "N",
    "points": [{"capture": "zero.log", "load": 0}, {"capture": "5kg.log", "load": 49.03}]
  }]
}
```

## Capture config

[`examples/force-sensor.json`](examples/force-sensor.json) maps payload bytes to a sequence id,
device clock, status bits and channels. Unknown keys are rejected, so a misspelt threshold cannot
fall back to a default. A `severity` object can set any issue kind to `error`, `warning` or `ignore`.

## Capture formats

- **candump**: the text written by `candump -l`, including CAN FD and extended ids.
- **serial**: zero-delimited COBS packets of `id u16le | host_us u64le | payload | crc16le`
  (CRC-16/CCITT-FALSE).

The format is detected from the first byte; `--format` overrides it.

## Limits

- An outage of exactly a multiple of the counter range leaves ids continuous. It is reported as
  `timing_gap`, without a frame count.
- Gap sizes beyond the counter range rely on `rate_hz` being set correctly.
- The throughput below comes from synthetic captures, and the page cache was warm.

## Performance

Verifying one million 8-byte frames, including SHA-256, on an Apple silicon laptop:

| Capture | Size | Time |
| --- | --- | --- |
| candump text | 46 MB | 0.16 s |
| serial binary | 22 MB | 0.09 s |

## Development

```bash
cmake -S . -B build && cmake --build build -j && ctest --test-dir build
pip install '.[dev]' && pytest && mypy && ruff check .
```

CI also runs `clang-tidy` with warnings as errors, the tests under address and undefined-behaviour
sanitizers, and libFuzzer on the capture and config parsers.

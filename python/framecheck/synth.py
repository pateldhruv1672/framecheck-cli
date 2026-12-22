"""Deterministic synthetic captures with injected faults and known ground truth."""

from __future__ import annotations

import math
import random
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

T0_NS = 1_700_000_000_000_000_000
STREAM_ID = 0x120


@dataclass
class Faults:
    """Frame indices refer to the clean sequence, before anything is removed."""

    drop: set[int] = field(default_factory=set)
    duplicate: set[int] = field(default_factory=set)
    clip: range = range(0)
    uncalibrated: range = range(0)
    corrupt: set[int] = field(default_factory=set)
    skew_ppm: float = 0.0


@dataclass(frozen=True)
class Record:
    host_ns: int
    can_id: int
    data: bytes


def generate(
    frames: int,
    rate_hz: float = 1000.0,
    faults: Faults | None = None,
    seed: int = 0,
    level: tuple[float, float] = (0.0, 0.0),
    amplitude: float = 4000.0,
) -> list[Record | None]:
    """One 8-byte frame per tick; None marks a record to corrupt on disk.

    Layout: seq u8 | status u8 | device clock u16le (100 us) | fx i16le | fz i16le
    """
    faults = faults or Faults()
    rng = random.Random(seed)
    out: list[Record | None] = []
    for i in range(frames):
        if i in faults.drop:
            continue
        device_s = i / rate_hz
        host_s = device_s * (1 + faults.skew_ppm * 1e-6) + rng.uniform(0, 50e-6)
        wave = amplitude * math.sin(2 * math.pi * 1.5 * device_s)
        fx = round(level[0] + wave + rng.gauss(0, 6))
        fz = round(level[1] + wave / 2 + rng.gauss(0, 6))
        if i in faults.clip:
            fx = 32767
        data = struct.pack(
            "<BBHhh",
            i & 0xFF,
            int(i in faults.uncalibrated),
            round(device_s * 1e4) & 0xFFFF,
            max(-32768, min(32767, fx)),
            max(-32768, min(32767, fz)),
        )
        record = Record(T0_NS + round(host_s * 1e6) * 1000, STREAM_ID, data)
        out.append(None if i in faults.corrupt else record)
        if i in faults.duplicate:
            out.append(record)
    return out


def to_candump(records: Iterable[Record | None]) -> bytes:
    lines = []
    for r in records:
        if r is None:
            lines.append("(garbled) can0 12")
            continue
        sec, ns = divmod(r.host_ns, 1_000_000_000)
        lines.append(f"({sec}.{ns // 1000:06d}) can0 {r.can_id:03X}#{r.data.hex().upper()}")
    return ("\n".join(lines) + "\n").encode()


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return crc


def cobs_encode(data: bytes) -> bytes:
    out = bytearray()
    block = bytearray()
    for byte in data:
        if byte == 0:
            out.append(len(block) + 1)
            out += block
            block.clear()
            continue
        block.append(byte)
        if len(block) == 254:
            out.append(255)
            out += block
            block.clear()
    out.append(len(block) + 1)
    out += block
    return bytes(out)


def to_serial(records: Iterable[Record | None]) -> bytes:
    out = bytearray()
    for r in records:
        if r is None:
            out += b"\x03\x11\x22\x00"
            continue
        body = struct.pack("<HQ", r.can_id, r.host_ns // 1000) + r.data
        out += cobs_encode(body + struct.pack("<H", crc16_ccitt(body))) + b"\x00"
    return bytes(out)

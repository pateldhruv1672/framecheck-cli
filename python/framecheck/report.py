"""Self-contained HTML report for one manifest."""

from __future__ import annotations

from html import escape
from typing import Any

from .engine import Manifest

WIDTH, LANE = 1000, 110
STYLE = """
:root{color-scheme:light dark;--bg:light-dark(#fff,#10151b);--ink:light-dark(#111820,#e8edf2);
--soft:light-dark(#5a6673,#9aa7b5);--rule:light-dark(#d5dbe1,#2c3641);
--trace:light-dark(#1f5fbf,#7db2ff);--bad:light-dark(#c62828,#ff7a70);
--warn:light-dark(#9a6200,#f0b550);--good:light-dark(#1b7a43,#62cf8f)}
*{box-sizing:border-box}
body{margin:0 auto;max-width:1100px;padding:32px 20px;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,sans-serif}
h1{font-size:30px;line-height:1.15;margin:0}h2{font-size:19px;margin:36px 0 10px}
p{margin:6px 0;overflow-wrap:anywhere}.soft{color:var(--soft)}
.pass{color:var(--good)}.warn{color:var(--warn)}.quarantine,.error{color:var(--bad)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:7px 14px 7px 0;border-bottom:1px solid var(--rule);white-space:nowrap}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
svg{display:block;width:100%;height:auto}
.trace{fill:var(--trace)}.zone{fill:var(--bad);opacity:.22}.axis{stroke:var(--rule)}
"""


def _seconds(manifest: Manifest, ns: int) -> str:
    return f"{(ns - manifest['capture']['t_start_ns']) / 1e9:.3f}"


def _lane(trace: dict[str, Any], manifest: Manifest) -> str:
    lows, highs = trace["min"], trace["max"]
    known = [v for v in (*lows, *highs) if v is not None]
    if not known:
        return '<p class="soft">No samples.</p>'
    bottom, top = min(known), max(known)
    scale = (LANE - 10) / ((top - bottom) or 1)
    step = WIDTH / len(lows)
    bars = []
    for i, (low, high) in enumerate(zip(lows, highs, strict=True)):
        if low is None:
            continue
        y = 5 + (top - high) * scale
        bars.append(
            f"M{i * step:.1f} {y:.1f}h{step:.2f}v{max(1.0, (high - low) * scale):.1f}h-{step:.2f}z"
        )
    capture = manifest["capture"]
    span = max(1, capture["t_end_ns"] - capture["t_start_ns"])
    zones = []
    whole = []
    for issue in manifest["issues"]:
        if (
            issue["severity"] != "error"
            or issue["stream"] not in (None, trace["stream"])
            or issue["channel"] not in (None, trace["channel"])
        ):
            continue
        width = (issue["t_end_ns"] - issue["t_start_ns"]) / span * WIDTH
        why = escape(issue["kind"])
        if width > 0.98 * WIDTH:
            whole.append(why)  # shading everything would hide the local faults
            continue
        x = (issue["t_start_ns"] - capture["t_start_ns"]) / span * WIDTH
        zones.append(
            f'<rect class="zone" x="{x:.1f}" y="0" width="{max(3.0, width):.1f}" '
            f'height="{LANE}"><title>{why}</title></rect>'
        )
    note = (
        f' <span class="error">Entire stream quarantined: {", ".join(whole)}</span>'
        if whole
        else ""
    )
    label = escape(f"{trace['stream']} {trace['channel']}, raw {bottom:g} to {top:g}")
    return (
        f'<p>{label}.{note}</p><svg viewBox="0 0 {WIDTH} {LANE}" role="img" aria-label="{label}">'
        f'<line class="axis" x1="0" x2="{WIDTH}" y1="{LANE - 1}" y2="{LANE - 1}"/>'
        f'<path class="trace" d="{"".join(bars)}"/>{"".join(zones)}</svg>'
    )


def _table(head: list[tuple[str, bool]], rows: list[list[str]]) -> str:
    def cells(tag: str, values: list[str]) -> str:
        return "".join(
            f"<{tag}{' class=n' if numeric else ''}>{value}</{tag}>"
            for value, (_, numeric) in zip(values, head, strict=True)
        )

    body = "".join(f"<tr>{cells('td', row)}</tr>" for row in rows)
    return (
        f'<div class="scroll"><table><thead><tr>{cells("th", [h for h, _ in head])}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def render(manifest: Manifest, plot: dict[str, Any], max_issues: int = 200) -> str:
    capture = manifest["capture"]
    verdict = manifest["verdict"]
    title = {
        "pass": "Safe to use",
        "warn": "Usable, with warnings",
        "quarantine": "Quarantined",
    }[verdict]
    streams = _table(
        [("Stream", False), ("Frames", True), ("Dropped", True), ("Duplicate", True),
         ("Late", True), ("Rate (Hz)", True), ("Clock skew (ppm)", True)],
        [
            [
                escape(s["name"]), f"{s['frames']:,}", f"{s['dropped']:,}", str(s["duplicates"]),
                str(s["reordered"]), f"{s['observed_rate_hz']:.1f}",
                "n/a" if s["clock_skew_ppm"] is None else f"{s['clock_skew_ppm']:.1f}",
            ]
            for s in manifest["streams"]
        ],
    )  # fmt: skip
    issues = manifest["issues"]
    listed = _table(
        [("Issue", False), ("Where", False), ("Records", True), ("From (s)", True),
         ("To (s)", True), ("Count", True), ("Detail", False)],
        [
            [
                f'<span class="{i["severity"]}">{escape(i["kind"])}</span>',
                escape("/".join(x for x in (i["stream"], i["channel"]) if x) or "capture"),
                f"{i['first_record']}-{i['last_record']}",
                _seconds(manifest, i["t_start_ns"]) if i["first_record"] else "",
                _seconds(manifest, i["t_end_ns"]) if i["first_record"] else "",
                f"{i['count']:,}", escape(i["detail"]),
            ]
            for i in issues[:max_issues]
        ],
    ) if issues else "<p>None found.</p>"  # fmt: skip
    if len(issues) > max_issues:
        listed += (
            f'<p class="soft">First {max_issues} of {len(issues)} shown; '
            "the manifest lists them all.</p>"
        )
    lanes = "".join(_lane(t, manifest) for t in plot["traces"])
    seconds = (capture["t_end_ns"] - capture["t_start_ns"]) / 1e9
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FrameCheck: {escape(capture["file"])}</title><style>{STYLE}</style></head><body>
<h1><span class="{verdict}">{title}</span></h1>
<p>{escape(capture["file"])}: {capture["records"]:,} records over {seconds:.1f} s,
{capture["bad_records"]:,} unreadable.</p>
<p class="soft">SHA-256 {capture["sha256"]}</p>
<h2>Signals</h2><p class="soft">Shaded spans contain a fault.</p>{lanes}
<h2>Streams</h2>{streams}
<h2>Issues</h2>{listed}
</body></html>
"""

"""The dashboard: one self-contained HTML page for one scan.

A second view over the payload `emit.to_json` produces, beside the Markdown report. It
computes nothing the payload does not already hold: scores, bands and explanation lines
are shown as they are, and resources are folded by `summary.by_resource`, the same fold the
terminal uses.

Three properties are deliberate, and `tests/scoring/test_dashboard.py` holds each.

- **Self-contained.** One file with its style and script inline. It loads nothing from a
  network, so it opens from disk, works offline and sends nothing anywhere.
- **Complete without its script.** Every row and every explanation line is plain HTML,
  using `<details>` for the expandable rows. The script only filters, so the page still
  reads and prints with scripting off.
- **Everything from a scanned file is escaped.** Resource names, file paths and scanners'
  wording come from files the user pointed the tool at. All of it passes through
  `html.escape` on the way in, so none of it can become markup.

It was added after the evaluation, with the command that writes it, and no result in the
dissertation was read from it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from pathlib import Path
from typing import Any

from iacrisk.scoring.engine import FACTOR_ORDER
from iacrisk.scoring.summary import ResourceRow, by_resource, claimed

__all__ = ["render"]

_HERE = Path(__file__).resolve().parent
BANDS = ("Critical", "High", "Medium", "Low")
_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

_CONTEXT = {
    "declared": (
        "Declared: {count} of the ranked resources carry a declared sensitivity or criticality."
    ),
    "auto-inference": (
        "Inferred: sensitivity and criticality were read from tags, labels and names."
    ),
    "defaults": (
        "Defaults: no context was supplied, so sensitivity and criticality take the rubric's "
        "defaults on every finding."
    ),
}


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _pill(band: str, title: str = "") -> str:
    hint = f' title="{_e(title)}"' if title else ""
    return f'<span class="pill {_e(band.lower())}"{hint}>{_e(band)}</span>'


def _factors(contributions: Mapping[str, int], defaults: Sequence[str]) -> str:
    parts = []
    for key in FACTOR_ORDER:
        if key not in contributions:
            continue
        if key in defaults:
            parts.append(
                '<span class="factor default" title="a default: not read from the code, or '
                f'not declared">{_e(key)} <b>{_e(contributions[key])}</b>*</span>'
            )
        else:
            parts.append(f'<span class="factor">{_e(key)} <b>{_e(contributions[key])}</b></span>')
    return f'<div class="factors">{"".join(parts)}</div>'


def _finding(finding: Mapping[str, Any]) -> str:
    informational = not claimed(finding)
    sources = ", ".join(
        f"{_e(source['scanner'])} {_e(source['rule_id'])}" for source in finding["flagged_by"]
    )
    tag = ""
    if finding["unmapped"]:
        tag = '<span class="tag">unseen rule: informational, not ranked</span>'
    elif finding["baseline_only_informational"]:
        tag = '<span class="tag">no cloud resource: informational, not ranked</span>'
    whys = "".join(f'<li class="why">{_e(line)}</li>' for line in finding["explanation"])
    return (
        f'<li class="finding{" informational" if informational else ""}">'
        f'<div class="fhead"><span class="fscore">{_e(finding["score"])}</span>'
        f"{_pill(finding['band'])}"
        f'<span class="cls">{_e(finding["issue_class"])}</span>{tag}</div>'
        f'<div class="fmeta">reported by {sources} &middot; scanner severity alone: '
        f"{_e(finding['baseline_band'])} &middot; {_e(finding['file_path'])}</div>"
        f'<ul class="whys">{whys}</ul></li>'
    )


def _row(row: ResourceRow, kind: str) -> str:
    classes = sorted({str(finding["issue_class"]) for finding in row.members})
    text = " ".join([row.identity, *classes]).lower()
    count = f"{row.findings} finding{'' if row.findings == 1 else 's'}"
    flag = '<span class="flag">low confidence</span>' if row.low_confidence else ""
    if kind == "ranked":
        lead = (
            f'<span class="score num">{_e(row.score)}</span>{_pill(row.band)}'
            f"{_pill(row.baseline_band, 'the band scanner severity alone gives this resource')}"
        )
    else:
        lead = '<span class="score num">&ndash;</span><span></span><span></span>'
    findings = "".join(_finding(finding) for finding in row.members)
    return (
        f'<details class="res {kind}" data-identity="{_e(row.identity)}" '
        f'data-band="{_e(row.band)}" data-low="{1 if row.low_confidence else 0}" '
        f'data-text="{_e(text)}">'
        f'<summary>{lead}<span class="count">{_e(count)}</span>'
        f'<span><span class="identity">{_e(row.identity)}</span>{flag}'
        f"{_factors(row.contributions, row.defaults) if kind == 'ranked' else ''}</span></summary>"
        f'<div class="body"><ul class="findings">{findings}</ul></div></details>'
    )


def _bar(system: str, label: str, note: str, counts: Mapping[str, int]) -> str:
    total = sum(counts.values()) or 1
    segments = "".join(
        f'<div class="seg {band.lower()}{"" if counts[band] else " zero"}" '
        f'style="flex:{counts[band]} 1 0" data-system="{system}" data-band="{band}" '
        f'data-count="{counts[band]}" title="{band}: {counts[band]}">'
        f"{counts[band] if counts[band] / total >= 0.04 else ''}</div>"
        for band in BANDS
    )
    return (
        f'<div class="barrow"><div class="name">{_e(label)}<small>{_e(note)}</small></div>'
        f'<div class="bar">{segments}</div></div>'
    )


def _bands_section(findings: Sequence[Mapping[str, Any]]) -> str:
    counted = [finding for finding in findings if claimed(finding)]
    framework = {band: sum(1 for f in counted if f["band"] == band) for band in BANDS}
    scanners = {band: sum(1 for f in counted if f["baseline_band"] == band) for band in BANDS}
    higher = sum(1 for f in counted if _RANK[f["band"]] > _RANK[f["baseline_band"]])
    lower = sum(1 for f in counted if _RANK[f["band"]] < _RANK[f["baseline_band"]])
    same = len(counted) - higher - lower
    legend = "".join(f'<span><i class="dot {band.lower()}"></i>{band}</span>' for band in BANDS)
    aside = len(findings) - len(counted)
    note = f"{len(counted)} findings" + (f"; {aside} informational set aside" if aside else "")
    return (
        '<section id="bands"><h2>Priority bands</h2>'
        '<p class="sub">The same findings, banded by the framework and by scanner severity '
        "alone.</p>"
        f"{_bar('framework', 'Framework', note, framework)}"
        f"{_bar('scanners', 'Scanner severity', note, scanners)}"
        f'<div class="legend">{legend}</div>'
        f'<p class="moved">Against scanner severity, the framework places <b>{higher}</b> '
        f"finding(s) in a higher band, <b>{lower}</b> in a lower one and <b>{same}</b> in the "
        "same.</p></section>"
    )


def _controls(ranked: int) -> str:
    buttons = "".join(
        f'<button type="button" data-filter="{value}" aria-pressed="{pressed}">{label}</button>'
        for value, label, pressed in (
            ("all", "All", "true"),
            ("Critical", "Critical", "false"),
            ("High", "High", "false"),
            ("Medium", "Medium", "false"),
            ("Low", "Low", "false"),
        )
    )
    return (
        f'<div class="controls">{buttons}'
        '<input type="search" id="search" placeholder="Search resource or issue class" '
        'aria-label="Search">'
        '<label><input type="checkbox" id="hide-low"> hide low confidence</label>'
        '<span class="spacer"></span>'
        '<button type="button" id="expand">Open all</button>'
        '<button type="button" id="collapse">Close all</button>'
        f'<span class="tiny"><span id="shown">{ranked}</span> of {ranked} shown</span></div>'
    )


def render(payload: Mapping[str, Any]) -> str:
    """The whole page for one scan's payload."""
    population = payload["population"]
    summary = by_resource(payload)
    runs = payload["retention"]["scanners"]
    mode = str(payload.get("context_mode", "declared"))
    declared = sum(
        1
        for row in summary.ranked
        if "sensitivity" not in row.defaults or "criticality" not in row.defaults
    )
    not_found = list(payload.get("declared_identities_not_found", ()))

    chips = "".join(
        f'<span class="chip">{_e(name.replace("/", " on "))} <b>{_e(run["findings_out"])}</b>'
        " findings</span>"
        for name, run in runs.items()
    )
    tiles = "".join(
        f'<div class="tile"><span class="big num">{_e(value)}</span>'
        f'<span class="lbl">{_e(label)}</span></div>'
        for value, label in (
            (population["findings_in"], "findings reported by the scanners"),
            (population["tier1_collapsed"], "exact duplicates merged"),
            (population["ranked"], "findings ranked"),
            (len(summary.ranked), "resources ranked"),
        )
    )
    warning = ""
    if not_found:
        names = ", ".join(_e(name) for name in not_found)
        warning = (
            f'<div class="warning"><b>The context names {len(not_found)} resource(s) this '
            f"folder does not contain, so their values were not used:</b> {names}</div>"
        )

    ranked_rows = "".join(_row(row, "ranked") for row in summary.ranked)
    informational = ""
    if summary.informational_only:
        rows = "".join(_row(row, "informational") for row in summary.informational_only)
        informational = (
            '<section id="informational"><h2>Informational only</h2>'
            '<p class="sub">Every finding on these is from a rule the taxonomy has not seen, '
            "or has no cloud resource to attach context to. They are listed for completeness "
            f"and are not ranked.</p>{rows}</section>"
        )

    style = (_HERE / "dashboard.css").read_text(encoding="utf-8")
    script = (_HERE / "dashboard.js").read_text(encoding="utf-8")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>iacrisk - remediation priorities</title>
<style>
{style}</style>
</head>
<body data-context-mode="{_e(mode)}">
<div class="wrap">
<header>
  <p class="brand">iacrisk &middot; remediation priorities</p>
  <h1>What to fix first</h1>
  <p class="folder mono">{_e(payload.get("scan_root", ""))}</p>
  <div class="chips">{chips}</div>
  <p class="sub">{_e(_CONTEXT.get(mode, mode).format(count=declared))}</p>
  <div class="tiles">{tiles}</div>
</header>
{warning}
{_bands_section(payload["findings"])}
<section id="resources">
  <h2>Resources, each at its highest-scoring finding</h2>
  <p class="sub">Open a resource to see every finding on it and why each scored as it did.</p>
  {_controls(len(summary.ranked))}
  <div class="head"><span>Score</span><span>Framework</span><span>Scanners</span>
    <span>Findings</span><span>Resource, and the six factors of its top finding</span></div>
  {ranked_rows}
  <p class="note">* a default: the value could not be read from the code, or was not
  declared. "Low confidence" means three or more of the five contextual factors are
  defaults.</p>
</section>
{informational}
<footer><p class="tiny">Generated by iacrisk from the output of the pinned scanners. This
page is one file and loads nothing from a network.</p></footer>
</div>
<script>
{script}</script>
</body>
</html>
"""

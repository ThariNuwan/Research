"""One row per resource: the fold the terminal summary and the dashboard both show.

The ranked payload is a list of findings, and one resource can appear in it a dozen times.
A person deciding what to fix first thinks in resources. This module folds the list without
changing a score: a resource ranks where its highest-scoring finding ranks, which is the
rule the evaluation registered for a case (`eval/harness.py`, rule 1), and findings the
framework makes no quality claim about do not rank a resource (rule 2).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from iacrisk import rubric
from iacrisk.scoring.engine import FACTOR_ORDER

__all__ = ["ResourceRow", "Summary", "by_resource", "claimed"]


@dataclass(frozen=True)
class ResourceRow:
    """One resource, at the finding that ranks it, with every finding it carries."""

    identity: str
    score: int
    band: str
    baseline_band: str
    contributions: Mapping[str, int]
    defaults: tuple[str, ...]
    low_confidence: bool
    findings: int
    informational: int
    members: tuple[Mapping[str, Any], ...]


@dataclass(frozen=True)
class Summary:
    ranked: tuple[ResourceRow, ...]
    informational_only: tuple[ResourceRow, ...]


def claimed(finding: Mapping[str, Any]) -> bool:
    """Whether the framework makes a quality claim about a finding: mapped, with context."""
    return not finding["unmapped"] and not finding["baseline_only_informational"]


def by_resource(payload: Mapping[str, Any]) -> Summary:
    """The ranked findings folded to one row per resource.

    Findings from a rule the taxonomy has never seen, and findings with no context block,
    are counted on the row as `informational` and do not rank it. A resource with nothing
    else is listed apart. `baseline_band` is the highest band scanner severity alone gives
    any of the resource's ranking findings. `members` holds every finding on the resource,
    highest score first.
    """
    floor = {band.name: band.minimum for band in rubric.bands()}
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for finding in payload["findings"]:
        groups.setdefault(finding["resource_identity"], []).append(finding)

    ranked: list[ResourceRow] = []
    informational_only: list[ResourceRow] = []
    for identity, members in groups.items():
        counted = [f for f in members if claimed(f)]
        ranking = counted or members
        top = max(ranking, key=lambda f: f["score"])
        row = ResourceRow(
            identity=identity,
            score=top["score"],
            band=top["band"],
            baseline_band=max((f["baseline_band"] for f in ranking), key=floor.__getitem__),
            contributions=dict(top["contributions"]),
            defaults=tuple(
                key
                for key in FACTOR_ORDER
                if top["factor_states"].get(key, "resolved") != "resolved"
            ),
            low_confidence=bool(top["low_confidence"]),
            findings=len(members),
            informational=len(members) - len(counted),
            members=tuple(sorted(members, key=lambda f: -f["score"])),
        )
        (ranked if counted else informational_only).append(row)

    def order(row: ResourceRow) -> tuple[int, str]:
        return (-row.score, row.identity)

    return Summary(tuple(sorted(ranked, key=order)), tuple(sorted(informational_only, key=order)))

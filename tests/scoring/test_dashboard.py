"""`iacrisk.scoring.dashboard`: one self-contained page for one scan.

The dashboard is a view over the scored payload and holds no figure of its own. What the
tests protect is that the view is faithful - it shows every ranked resource once, at the
score the payload gives, and does not let a default pass for evidence or a set-aside
finding pass for a ranked one - and that it is safe to open: nothing in it comes from a
network, and nothing read out of a scanned file can become markup.

The page works without its script. Rows and explanations are plain HTML; the script only
filters. That is why almost everything here can be asserted on the rendered text.

The payload is the real one: the authored folder, replayed from the committed captures by
the stand-in `tests/test_cli.py` documents.
"""

from __future__ import annotations

import copy
import re
from functools import lru_cache
from typing import Any

from iacrisk.scoring import dashboard
from iacrisk.scoring.summary import by_resource
from test_cli import DECLARED, INFORMATIONAL_ONLY, RANKED, _authored


@lru_cache(maxsize=1)
def _payload() -> dict[str, Any]:
    return _authored(declared=DECLARED)


@lru_cache(maxsize=1)
def _page() -> str:
    return dashboard.render(_payload())


def _rows(page: str, kind: str) -> list[str]:
    """Each resource block of one kind, as its own piece of HTML."""
    return re.findall(rf'<details class="res {kind}".*?</details>', page, flags=re.S)


def _row_for(page: str, identity: str) -> str:
    (row,) = [r for r in _rows(page, "ranked") if f'data-identity="{identity}"' in r]
    return row


# --- the summary the page is built from --------------------------------------------------


def test_a_resource_row_carries_its_findings_highest_score_first() -> None:
    """Catches a row whose count and whose listed findings disagree."""
    summary = by_resource(_payload())
    for row in (*summary.ranked, *summary.informational_only):
        assert len(row.members) == row.findings
        scores = [finding["score"] for finding in row.members]
        assert scores == sorted(scores, reverse=True)
        assert {finding["resource_identity"] for finding in row.members} == {row.identity}


# --- the view is faithful ---------------------------------------------------------------


def test_every_ranked_resource_is_shown_once_in_rank_order() -> None:
    identities = re.findall(r'data-identity="([^"]+)"', "".join(_rows(_page(), "ranked")))

    assert identities == list(RANKED)


def test_a_row_shows_the_score_the_band_and_what_the_scanners_said() -> None:
    row = _row_for(_page(), "aws_s3_bucket.private_baseline")

    assert 'data-band="Medium"' in row
    assert re.search(r'class="score[^"]*">12<', row)
    assert re.search(r'class="pill medium">Medium<', row)
    assert re.search(r'class="pill high" title="[^"]*scanner[^"]*">High<', row)


def test_a_default_is_marked_and_a_value_read_from_the_code_is_not() -> None:
    """The public bucket's exposure of 5 was read from its code. Its encryption value of 2
    is the default for a state the source does not show."""
    row = _row_for(_page(), "aws_s3_bucket.public_exposed")

    assert re.search(r'<span class="factor">exposure <b>5</b></span>', row)
    assert re.search(r'<span class="factor default"[^>]*>encryption <b>2</b>\*</span>', row)


def test_opening_a_row_gives_every_finding_and_every_explanation_line() -> None:
    """Catches a dashboard that shows a score and not why."""
    payload = _payload()
    row = _row_for(_page(), "aws_iam_policy.unrestricted_scope")
    findings = [
        f
        for f in payload["findings"]
        if f["resource_identity"] == "aws_iam_policy.unrestricted_scope"
    ]

    assert row.count('<li class="finding') == len(findings) == 7
    assert row.count('<li class="why">') == sum(len(f["explanation"]) for f in findings)
    assert "highest Allow statement scores 5" in row


def test_a_finding_from_an_unseen_rule_is_labelled_inside_its_row() -> None:
    row = _row_for(_page(), "aws_iam_policy.unrestricted_scope")

    assert row.count('<li class="finding informational"') == 3
    assert "CKV_AWS_62" in row


def test_a_resource_with_nothing_but_informational_findings_is_shown_apart() -> None:
    page = _page()
    apart = re.findall(r'data-identity="([^"]+)"', "".join(_rows(page, "informational")))

    assert apart == list(INFORMATIONAL_ONLY)
    assert page.index('id="informational"') > page.index('id="resources"')


def test_the_band_comparison_counts_are_the_payloads() -> None:
    """Catches the two bars being drawn from anything but the ranked findings."""
    claimed = [
        f
        for f in _payload()["findings"]
        if not f["unmapped"] and not f["baseline_only_informational"]
    ]
    page = _page()
    for system, key in (("framework", "band"), ("scanners", "baseline_band")):
        for band in ("Critical", "High", "Medium", "Low"):
            count = sum(1 for f in claimed if f[key] == band)
            assert f'data-system="{system}" data-band="{band}" data-count="{count}"' in page


def test_the_accounting_and_the_context_mode_are_on_the_page() -> None:
    page = _page()

    for figure in ("60", "6", "54"):
        assert re.search(rf'class="big[^"]*">{figure}<', page), figure
    assert 'data-context-mode="declared"' in page
    assert 'data-context-mode="defaults"' in dashboard.render(_authored())


def test_a_declared_resource_that_was_not_found_is_warned_about_on_the_page() -> None:
    declared = {**DECLARED, "aws_s3_bucket.no_such_bucket": {"sensitivity": 5, "criticality": 5}}
    page = dashboard.render(_authored(declared=declared))

    assert 'class="warning"' in page and "aws_s3_bucket.no_such_bucket" in page
    assert 'class="warning"' not in _page()


# --- the page is safe to open -----------------------------------------------------------


def test_the_page_loads_nothing_from_anywhere_else() -> None:
    """One file, opened from disk, possibly offline: no remote script, style, font or image."""
    page = _page().lower()

    assert "http://" not in page and "https://" not in page
    for loader in ("<link", "<img", "<iframe", "@import", "url(", " src="):
        assert loader not in page, loader


def test_text_read_from_a_scanned_file_cannot_become_markup() -> None:
    """A resource name, a file path and a scanner's wording all come from files the user
    pointed the tool at. Catches any of them reaching the page unescaped."""
    payload = copy.deepcopy(_payload())
    hostile = '"><script>alert(1)</script><b x="'
    first = payload["findings"][0]
    first["resource_identity"] = f"aws_s3_bucket.{hostile}"
    first["file_path"] = f"{hostile}.tf"
    first["issue_class"] = f"storage-{hostile}"
    first["explanation"] = [f"severity: 4 (resolved) - {hostile}", *first["explanation"][1:]]
    first["flagged_by"] = [{"scanner": hostile, "rule_id": hostile}]

    page = dashboard.render(payload)

    assert "<script>alert(1)</script>" not in page
    assert page.count("<script>") == 1, "exactly the page's own script"
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_the_rows_and_explanations_do_not_depend_on_the_script() -> None:
    """With the script removed the page still holds every row and every explanation."""
    page = _page()
    without = re.sub(r"<script>.*?</script>", "", page, flags=re.S)

    assert len(_rows(without, "ranked")) == len(RANKED)
    assert without.count('<li class="why">') == page.count('<li class="why">') > 0

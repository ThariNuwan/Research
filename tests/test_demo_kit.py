"""The demo kit under `demo/`: what is shown to someone has to keep working.

A demonstration is the worst moment to find that a context file names a resource that was
renamed, or that the walkthrough gives a command the tool no longer accepts. These tests
hold the kit to the tool and to the corpus it demonstrates on, so that either fails here
first.

The context files are run through the command's own analysis, on the committed captures
for the authored folder (the stand-in `tests/test_cli.py` documents). One test runs the
kit's script for real, with the scanners, and is skipped where they are not installed.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from iacrisk import cli
from test_cli import AUTHORED, DECLARED, FIXTURES, _replayed, needs_scanners

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO = REPO_ROOT / "demo"
AS_EVALUATED = DEMO / "context-as-evaluated.json"
WHAT_IF = DEMO / "context-what-if.json"
WALKTHROUGH = DEMO / "README.md"
SCRIPT = DEMO / "run-demo.ps1"


def _load(path: Path) -> dict[str, dict[str, int]]:
    context: dict[str, dict[str, int]] = json.loads(path.read_text(encoding="utf-8"))
    return context


def _analyse(context: Path) -> dict[str, Any]:
    return cli.analyse(AUTHORED, declared=_load(context), scan=_replayed(FIXTURES / "authored"))


# --- the context files ------------------------------------------------------------------


def test_the_as_evaluated_context_is_what_the_evaluation_declared() -> None:
    """Catches the demo quietly showing different numbers from the dissertation's: the file
    must be the declarations corpus v1 makes for the five hand-written resources."""
    assert _load(AS_EVALUATED) == DECLARED


@pytest.mark.parametrize("context", [AS_EVALUATED, WHAT_IF], ids=lambda path: path.name)
def test_every_resource_a_context_file_names_is_in_the_demo_folder(context: Path) -> None:
    """Catches a renamed or mistyped resource, whose values would be dropped with only a
    warning while the demonstrator talks about a change that did not happen."""
    assert _analyse(context)["declared_identities_not_found"] == []


def test_the_what_if_context_produces_the_change_the_walkthrough_describes() -> None:
    """The point of the demonstration's third step: declared as sensitive production data,
    the public bucket rises to the top at 21; declared as low-value, the private one falls
    to Low at 8. Nothing in the infrastructure code differs between the two runs."""
    before = {row.identity: row for row in cli.by_resource(_analyse(AS_EVALUATED)).ranked}
    after = cli.by_resource(_analyse(WHAT_IF)).ranked

    assert (after[0].identity, after[0].score, after[0].band) == (
        "aws_s3_bucket.public_exposed",
        21,
        "High",
    )
    assert before["aws_s3_bucket.public_exposed"].score == 17
    private = next(row for row in after if row.identity == "aws_s3_bucket.private_baseline")
    assert (private.score, private.band) == (8, "Low")
    assert before["aws_s3_bucket.private_baseline"].score == 12


# --- the walkthrough --------------------------------------------------------------------


def _commands() -> list[list[str]]:
    """Every `uv run iacrisk ...` line in the walkthrough, as the arguments after `iacrisk`."""
    text = WALKTHROUGH.read_text(encoding="utf-8")
    lines = re.findall(r"^uv run iacrisk (.+)$", text, flags=re.M)
    return [shlex.split(line) for line in lines]


def test_every_command_in_the_walkthrough_is_one_the_tool_accepts() -> None:
    """Catches a walkthrough that has drifted from the command line: an option renamed, a
    folder or context file moved. Each command is parsed by the tool's own parser, and
    every folder and file it names has to exist."""
    commands = _commands()
    assert len(commands) >= 4, "the walkthrough shows fewer commands than the demo has steps"

    for arguments in commands:
        args = cli._parser().parse_args(arguments)
        assert (REPO_ROOT / args.folder).is_dir(), arguments
        if args.declared is not None:
            assert (REPO_ROOT / args.declared).is_file(), arguments


def test_the_walkthrough_and_the_script_run_the_same_scans() -> None:
    """Catches the script and the page that explains it showing different things."""
    script = SCRIPT.read_text(encoding="utf-8")
    for arguments in _commands():
        args = cli._parser().parse_args(arguments)
        if args.out is None:
            continue
        assert args.folder.as_posix() in script, arguments
        if args.declared is not None:
            assert args.declared.as_posix() in script, arguments


# --- the script, for real ---------------------------------------------------------------


@needs_scanners
@pytest.mark.skipif(shutil.which("powershell") is None, reason="needs Windows PowerShell")
def test_live_the_demo_script_writes_a_dashboard_for_every_step(tmp_path: Path) -> None:
    """Runs the kit exactly as a demonstrator would, except that it opens no browser."""
    out = tmp_path / "output"
    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SCRIPT),
            "-OutDir",
            str(out),
            "-NoOpen",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    dashboards = sorted(path.parent.name for path in out.glob("*/dashboard.html"))
    assert dashboards == ["1-no-context", "2-declared", "3-what-if", "4-terragoat"]
    what_if = (out / "3-what-if" / "dashboard.html").read_text(encoding="utf-8")
    assert 'data-identity="aws_s3_bucket.public_exposed" data-band="High"' in what_if

# Demonstrating iacrisk

A ten-minute demonstration of the framework on a small folder of deliberately insecure
Terraform, ending on a full repository. Everything here runs live: the three scanners are
launched each time, and each scan takes about eight seconds.

## Before you start

The scanners have to be installed on the machine you demonstrate from. Check once, on the
day:

```powershell
uv run pytest tests/test_cli.py tests/test_demo_kit.py
```

Every test should pass and **none should be skipped**. A skipped test means the scanners
are not installed here; run `.\tools\bootstrap.ps1` and check again.

## The quick way

```powershell
.\demo\run-demo.ps1
```

This runs the four scans below and opens a dashboard for each in your browser. The
dashboards are written to `demo/output/`, which git ignores.

## The same thing, step by step

Run these from the repository folder. After each one, open the `dashboard.html` it names.

### 1. The problem: scanner output without context

```powershell
uv run iacrisk corpus/authored --out demo/output/1-no-context
```

Three scanners report 60 findings on seven resources. In the *Priority bands* section the
scanner-severity bar is almost entirely High: the scanners cannot tell these resources
apart. In the resource list, a dashed factor with an asterisk is a default, a value the
tool could not read from the code and nobody declared.

### 2. Add what the code cannot say

```powershell
uv run iacrisk corpus/authored --declared demo/context-as-evaluated.json --out demo/output/2-declared
```

Open [context-as-evaluated.json](context-as-evaluated.json) first: two numbers per
resource, how sensitive its data is and how critical its environment. These are the values
the evaluation used. The resources now spread from 18 down to 12, and fewer factors are
defaults.

### 3. Change the context, not the code

```powershell
uv run iacrisk corpus/authored --declared demo/context-what-if.json --out demo/output/3-what-if
```

[context-what-if.json](context-what-if.json) declares the public bucket as highly
sensitive production data and the private one as low-value. The public bucket moves to the
top at 21 and the private one drops to Low at 8. No line of infrastructure code changed
between steps 2 and 3. This is the framework's central claim made visible.

Open the top resource in the dashboard. Each finding lists one line per factor saying
where its value came from. Nothing in the score is unexplained.

### 4. A whole repository

```powershell
uv run iacrisk corpus/vendor/terragoat/terraform/aws --out demo/output/4-terragoat
```

455 findings on a full, deliberately insecure repository, ranked in about eight seconds.
Try the filters: one priority band at a time, a search for `s3`, and *hide low confidence*,
which leaves only resources scored mostly on evidence.

### 5. The evaluation

Open `docs/results-overview.html`. It shows how the framework compares with scanner
severity across the evaluation, and what the evidence does and does not support.

## Questions worth being ready for

**Why does nothing reach Critical?** The worst case in step 3 scores 21 against a boundary
of 22. A bucket confers no IAM privilege, so that factor is 0. This is reported in Chapter
6 as a finding, not hidden.

**Why are so many factors defaults?** The tool reads literal values only and never guesses.
A value it cannot read takes a stated, conservative default and is marked. Chapter 6
reports how much of the ranking rests on defaults.

**What happens with a wrong path, or a folder mixing Terraform and Kubernetes?** The tool
stops with a message and reports nothing. Run it on `corpus/no-such-folder` to show this.

**Did the dissertation's results come from these commands?** No. They were computed from
saved scanner output. A test scans the same folders live and requires the same scores
back, finding for finding.

## What is in this folder

| File | What it is |
|---|---|
| `run-demo.ps1` | Runs the four scans and opens the dashboards. `-NoOpen` skips the browser; `-OutDir` writes somewhere else. |
| `context-as-evaluated.json` | The declared context the evaluation used for the five hand-written resources. |
| `context-what-if.json` | The same resources with the two buckets declared differently. |
| `output/` | Where the dashboards go. Ignored by git; safe to delete. |

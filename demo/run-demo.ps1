<#
.SYNOPSIS
    Runs the iacrisk demonstration: four live scans, and a dashboard for each.

.DESCRIPTION
    The same four scans demo\README.md walks through, in order. Each launches the three
    pinned scanners, so the machine needs them installed (.\tools\bootstrap.ps1). Stops at
    the first scan that fails instead of opening a partial set of dashboards.

.PARAMETER OutDir
    Where to write the reports. Defaults to demo\output, which git ignores.

.PARAMETER NoOpen
    Write the dashboards without opening them in a browser.
#>
param(
    [string]$OutDir = "",
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
if (-not $OutDir) { $OutDir = Join-Path $repo "demo\output" }

$steps = @(
    @{ Name = "1-no-context"; Title = "No context: every unknown is a default"
       Scan = @("corpus/authored") },
    @{ Name = "2-declared"; Title = "The context the evaluation declared"
       Scan = @("corpus/authored", "--declared", "demo/context-as-evaluated.json") },
    @{ Name = "3-what-if"; Title = "Same code, different context"
       Scan = @("corpus/authored", "--declared", "demo/context-what-if.json") },
    @{ Name = "4-terragoat"; Title = "A whole repository"
       Scan = @("corpus/vendor/terragoat/terraform/aws") }
)

foreach ($step in $steps) {
    $target = Join-Path $OutDir $step.Name
    Write-Host ""
    Write-Host "=== $($step.Name): $($step.Title) ==="
    $arguments = @("run", "iacrisk") + $step.Scan + @("--out", $target, "--top", "8")
    & uv $arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Step $($step.Name) failed with exit code $LASTEXITCODE. Nothing was opened."
    }
}

Write-Host ""
Write-Host "Dashboards are in $OutDir"
if (-not $NoOpen) {
    foreach ($step in $steps) {
        Start-Process (Join-Path (Join-Path $OutDir $step.Name) "dashboard.html")
    }
}
exit 0

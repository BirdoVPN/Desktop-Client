#!/usr/bin/env pwsh
# ============================================================================
# Self-test for pin-nsis.ps1 (MR-2359; review round 1 on #501). No network: every
# case either stops before a download or runs -Verify against a fake toolset.
#
# The pins in pin-nsis.ps1 are what tauri-bundler 2.10.6, i.e. the locked
# @tauri-apps/cli 2.12.6, downloads. Another CLI may download another NSIS or
# look for it elsewhere, so both modes refuse any other CLI version:
#
#   1. provision, CLI 2.13.0                        -> 1, says re-pin, writes nothing
#   2. provision, no CLI package.json               -> 1, says npm ci
#   3. provision, a package.json with no version    -> 1
#   4. -Verify, CLI 2.13.0, toolset intact          -> 1, says re-pin
#   5. -Verify, CLI 2.12.6, toolset intact, nothing
#      else under <LOCALAPPDATA>\tauri              -> 0 (the only passing case)
#   6. -Verify, 2.12.6, a WixTools folder beside NSIS -> 1
#   7. -Verify, 2.12.6, a stray file beside NSIS    -> 1
#   8. -Verify, 2.12.6, a toolset file changed      -> 1
#
# Each case runs pin-nsis.ps1 in a CHILD PowerShell with its own LOCALAPPDATA
# and RUNNER_TEMP, so exit codes are observed the way GitHub Actions sees them.
#   pwsh scripts/ci/pin-nsis.tests.ps1
# ============================================================================
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script = Join-Path $PSScriptRoot 'pin-nsis.ps1'
if (-not (Test-Path -LiteralPath $script)) { throw "script missing: $script" }
$hostExe = (Get-Process -Id $PID).Path
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('pin-nsis-selftest-' + [System.IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Force -Path $work | Out-Null
$failures = 0

# A case folder: LOCALAPPDATA, RUNNER_TEMP, a fake CLI package.json and, with
# -Toolset, a fake <LOCALAPPDATA>\tauri\NSIS and the manifest pin-nsis.ps1 writes.
function New-Case([string]$Name, [string]$Cli, [switch]$Toolset) {
  $root = Join-Path $work $Name
  $case = @{
    Lad = Join-Path $root 'LocalAppData'
    Rt  = Join-Path $root 'RunnerTemp'
    Pj  = Join-Path $root 'node_modules\@tauri-apps\cli\package.json'
  }
  New-Item -ItemType Directory -Force -Path $case.Lad, $case.Rt | Out-Null
  if ($Cli -ne 'none') {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $case.Pj) | Out-Null
    $json = if ($Cli -eq 'no-version') { '{"name":"@tauri-apps/cli"}' } else { '{"name":"@tauri-apps/cli","version":"' + $Cli + '"}' }
    Set-Content -LiteralPath $case.Pj -Value $json -Encoding ascii
  }
  if ($Toolset) {
    $nsis = Join-Path $case.Lad 'tauri\NSIS'
    foreach ($f in @('makensis.exe', 'Bin\makensis.exe', 'Include\MUI2.nsh')) {
      $p = Join-Path $nsis $f
      New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
      Set-Content -LiteralPath $p -Value "fake $f" -Encoding ascii
    }
    Get-ChildItem -LiteralPath $nsis -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
      '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(),
        $_.FullName.Substring($nsis.Length + 1).Replace('\', '/')
    } | Set-Content -LiteralPath (Join-Path $case.Rt 'nsis-toolset.sha256') -Encoding ascii
  }
  $case
}

function Invoke-Pin($Case, [switch]$Verify) {
  $saved = @($env:LOCALAPPDATA, $env:RUNNER_TEMP)
  $env:LOCALAPPDATA = $Case.Lad
  $env:RUNNER_TEMP = $Case.Rt
  $ErrorActionPreference = 'Continue' # the child's stderr is data here, not an error of ours
  try {
    $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script, '-CliPackageJson', $Case.Pj)
    if ($Verify) { $a += '-Verify' }
    $out = & $hostExe @a 2>&1 | Out-String
    @{ Code = $LASTEXITCODE; Output = $out }
  } finally {
    $env:LOCALAPPDATA = $saved[0]
    $env:RUNNER_TEMP = $saved[1]
  }
}

function Assert-Case([string]$Name, $Result, [int]$Want, [string]$Says) {
  $ok = $Result.Code -eq $Want
  if ($ok -and $Says) { $ok = $Result.Output -match $Says }
  if ($ok) {
    Write-Host ("PASS  {0} (exit {1})" -f $Name, $Result.Code)
  } else {
    $script:failures++
    Write-Host ("FAIL  {0}: expected exit {1}{2}, got exit {3}`n----- output -----`n{4}------------------" -f `
        $Name, $Want, $(if ($Says) { " and output matching '$Says'" } else { '' }), $Result.Code, $Result.Output)
  }
}

try {
  $c = New-Case 'p-cli-2.13.0' '2.13.0'
  Assert-Case '1 provision, CLI 2.13.0' (Invoke-Pin $c) 1 're-pin'
  if (Test-Path -LiteralPath (Join-Path $c.Lad 'tauri')) {
    $failures++
    Write-Host 'FAIL  1 provision, CLI 2.13.0: it created <LOCALAPPDATA>\tauri before refusing'
  }

  Assert-Case '2 provision, no CLI package.json' (Invoke-Pin (New-Case 'p-no-cli' 'none')) 1 'npm ci'
  Assert-Case '3 provision, package.json without a version' (Invoke-Pin (New-Case 'p-no-version' 'no-version')) 1 're-pin'
  Assert-Case '4 -Verify, CLI 2.13.0' (Invoke-Pin (New-Case 'v-cli-2.13.0' '2.13.0' -Toolset) -Verify) 1 're-pin'
  Assert-Case '5 -Verify, CLI 2.12.6, only the pinned toolset' (Invoke-Pin (New-Case 'v-ok' '2.12.6' -Toolset) -Verify) 0 'unchanged by the build'

  $c = New-Case 'v-wix' '2.12.6' -Toolset
  New-Item -ItemType Directory -Force -Path (Join-Path $c.Lad 'tauri\WixTools') | Out-Null
  Assert-Case '6 -Verify, a WixTools folder beside NSIS' (Invoke-Pin $c -Verify) 1 'WixTools'

  $c = New-Case 'v-stray' '2.12.6' -Toolset
  Set-Content -LiteralPath (Join-Path $c.Lad 'tauri\MicrosoftEdgeWebview2Setup.exe') -Value 'x' -Encoding ascii
  Assert-Case '7 -Verify, a stray file beside NSIS' (Invoke-Pin $c -Verify) 1 'MicrosoftEdgeWebview2Setup'

  $c = New-Case 'v-changed' '2.12.6' -Toolset
  Set-Content -LiteralPath (Join-Path $c.Lad 'tauri\NSIS\makensis.exe') -Value 'replaced' -Encoding ascii
  Assert-Case '8 -Verify, a toolset file changed' (Invoke-Pin $c -Verify) 1 'changed the pinned NSIS toolset'
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures) {
  Write-Host "::error::pin-nsis self-test: $failures case(s) failed"
  exit 1
}
Write-Host 'pin-nsis self-test: all cases behaved as specified'
exit 0

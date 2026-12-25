#!/usr/bin/env pwsh
# ============================================================================
# Self-test for install-wait-watch.ps1 (MR-3224) and for the check it stands
# beside, Assert-ShortHold of nsis-msi-era-upgrade.ps1. That check must stay red
# when the installer left no line about its wait, whatever the watcher does. No
# installer, no network; a temporary folder, a process that holds a file in it,
# and one key of its own under HKCU, both removed at the end.
#
#   1. the watcher writes down who holds the file, the value in both registry
#      views and when the key was written, and that the holder has let go
#   2. it writes no path and nothing of the holder's command line
#   3. no line, the watcher ran        -> red, and what it saw is printed
#   4. no line, the watcher did not start -> red
#   5. a good line                     -> green, with and without the watcher
#   6. the watcher ends with the stop file, and by itself
#   7. the upgrade test starts it before the holder and the installer
#
#   pwsh scripts/ci/install-wait-watch.tests.ps1
# ============================================================================
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'install-wait-watch.ps1')

# The two functions as nsis-msi-era-upgrade.ps1 has them, with what they use.
$errors = $null
$upgrade = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'nsis-msi-era-upgrade.ps1'), [ref]$null, [ref]$errors)
if ($errors.Count) { throw "nsis-msi-era-upgrade.ps1 does not parse: $($errors[0].Message)" }
function Get-Definition([string]$name) {
    $found = @($upgrade.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true))
    if ($found.Count -ne 1) { throw "nsis-msi-era-upgrade.ps1 has $($found.Count) functions $name" }
    return $found[0].Extent.Text
}
$waitValue = 'LastInstallWait'
function Fail([string]$msg) { throw "RED: $msg" }
. ([scriptblock]::Create((Get-Definition 'Assert-InstallWait')))
. ([scriptblock]::Create((Get-Definition 'Assert-ShortHold')))

$failures = 0
function Check([string]$what, [bool]$ok, [string]$more = '') {
    if ($ok) { Write-Host "PASS  $what" } else { $script:failures++; Write-Host "FAIL  $what  $more" }
}
# What Assert-ShortHold prints, and whether it is red.
function Test-ShortHold([string]$value, [string[]]$seen) {
    $text = @(& {
            try { Assert-ShortHold $value 'the step' $seen; 'green' }
            catch { if ("$_" -notlike 'RED:*') { throw }; "$_"; 'red' }
        } 6>&1 | ForEach-Object { "$_" })
    [pscustomobject]@{ Red = $text[-1] -ceq 'red'; Text = $text -join "`n" }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('install-wait-watch-' + [System.IO.Path]::GetRandomFileName())
$null = New-Item -ItemType Directory -Force -Path $work
$file = Join-Path $work 'held.exe'
Set-Content -LiteralPath $file -Value 'not a program' -Encoding ascii
$key = 'Software\BirdoCi-' + [System.IO.Path]::GetRandomFileName()
$here = @('-WatchHive', 'CurrentUser', '-WatchKey', $key)
$good = '2026-12-22 20:00:00 UTC before the step: waited 9640 ms for PowerShell (released)'
$holder = $null
try {
    # 1, 2 and 6
    Start-InstallWatch $file $work $here
    $watcher = $script:installWatch.Process
    $command = '$f = [IO.File]::Open(''{0}'', ''Open'', ''Read'', ''ReadWrite, Delete''); Start-Sleep -Seconds 60 # BIRDO-SECRET-WORD' -f $file
    $holder = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-NonInteractive', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command)))
    $until = [DateTime]::UtcNow.AddSeconds(30)
    while ((Get-FileHolder $file).Names.Count -eq 0 -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 100 }
    Start-Sleep -Milliseconds 1500
    $null = New-Item -Path "HKCU:\$key" -Force
    Set-ItemProperty -LiteralPath "HKCU:\$key" -Name LastInstallWait -Value $good
    Start-Sleep -Milliseconds 700
    $holder.Kill(); $holder.WaitForExit()
    Start-Sleep -Milliseconds 1500
    $lines = @(Stop-InstallWatch)
    $text = $lines -join "`n"
    $time = '\d\d:\d\d:\d\d\.\d{3}'
    Check 'it sees who holds the file' ($text -match "(?m)^$time the exe is open in: .+ \(pid $($holder.Id)\), reboot reasons \d+$") $text
    # Another program (a virus scanner) may open the file for a moment as well.
    $open = @($lines -match "^$time the exe is open in: ")
    Check 'it sees that the holder has let go' (@($open -match ': nobody$').Count -ge 2 -and $open[-1] -match ': nobody$') $text
    foreach ($bits in 64, 32) {
        Check "it sees the value come, $bits-bit view" ($text -match "(?m)^$time LastInstallWait \($bits-bit view\): no key$" -and $text -match "(?m)^$time LastInstallWait \($bits-bit view\): '$([regex]::Escape($good))', key written $time$") $text
    }
    Check 'it writes no path and no command line' (-not ($text -match '(?i)[a-z]:\\|\\users\\|SECRET-WORD|EncodedCommand')) $text
    Check 'it ends with the stop file' ($watcher.HasExited -and $watcher.ExitCode -eq 0)
    Check 'a second stop gives nothing' (@(Stop-InstallWatch).Count -eq 0)

    # 3
    $r = Test-ShortHold '' $lines
    Check 'no line, the watcher ran: red' $r.Red $r.Text
    Check 'and what it saw is printed first' ($r.Text.Contains("   | $($lines[0])") -and $r.Text.IndexOf($lines[0]) -lt $r.Text.IndexOf('RED:')) $r.Text
    Check 'a line of another kind: red' (Test-ShortHold ($good -replace 'released', 'still held') $lines).Red
    Check 'a wait that is too short: red' (Test-ShortHold ($good -replace '9640', '640') $lines).Red

    # 5
    foreach ($seen in @(, $lines), @(, @())) {
        $r = Test-ShortHold $good $seen[0]
        Check "a good line, $($seen[0].Count) lines of the watcher: green, and none is printed" (-not $r.Red -and $r.Text -notmatch 'watcher|\|') $r.Text
    }

    # 4
    $script:installWatchScript = Join-Path $work 'not-there.ps1'
    Start-InstallWatch $file $work $here
    Check 'a watcher that cannot start stops nothing' ($null -eq $script:installWatch)
    $seen = @(Stop-InstallWatch)
    $r = Test-ShortHold '' $seen
    Check 'no line, the watcher did not start: red' ($r.Red -and $r.Text -match 'it did not run') $r.Text
    $script:installWatchScript = Join-Path $PSScriptRoot 'install-wait-watch.ps1'

    # 6
    Start-InstallWatch $file $work ($here + @('-WatchSec', '1'))
    $watcher = $script:installWatch.Process
    Check 'it ends by itself' ($watcher.WaitForExit(15000) -and $watcher.ExitCode -eq 0)
    $null = Stop-InstallWatch

    # 7
    $held = Get-Definition 'Test-HeldExe'
    $steps = 'Start-InstallWatch $exe $work', '$null = Start-ExeHolder $ShortHoldSec', '$run = Start-Upgrade @(''/S'')', '$seen = @(Stop-InstallWatch)', 'Assert-ShortHold ($run.Wait -split ''; '')[0] $step $seen'
    $at = @($steps | ForEach-Object { $held.IndexOf($_, [Math]::Max(0, $held.IndexOf('Start-InstallWatch'))) })
    Check 'the upgrade test: watcher, holder, installer, stop, check' ($at -notcontains -1 -and (($at | Sort-Object) -join ' ') -eq ($at -join ' ')) ($at -join ' ')
} finally {
    $null = Stop-InstallWatch
    if ($holder -and -not $holder.HasExited) { $holder.Kill() }
    if (Test-Path -LiteralPath "HKCU:\$key") { Remove-Item -LiteralPath "HKCU:\$key" -Recurse -Force }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'install-wait-watch.ps1: all checks passed'
exit 0

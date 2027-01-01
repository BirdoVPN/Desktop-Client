#!/usr/bin/env pwsh
# ============================================================================
# Silent install + silent uninstall of the NSIS installer a CI build just
# produced (.github/workflows/nsis-installer.yml).
#
# THROWAWAY RUNNERS ONLY. This installs BirdoVPN machine-wide and then
# uninstalls it, which on a workstation would be the user's own BirdoVPN. It
# refuses to run anywhere but a GitHub-hosted runner, and refuses if any trace
# of BirdoVPN is already on the machine.
#
# What it proves, beyond "the installer runs":
#   - the installer lays down the app and its resources, the third-party
#     notices among them (and no dotfile such
#     as resources\.gitkeep), the Apps & features entry (version and
#     publisher as tauri.conf.json says) and birdo://;
#   - the hooks in src-tauri/nsis-hooks.nsh are compiled in AND run:
#       NSIS_HOOK_POSTINSTALL    writes the pre-D8 mirror HKLM\Software\Birdo VPN\BirdoVPN
#       NSIS_HOOK_PREUNINSTALL   runs "$INSTDIR\<exe>" --reconcile-and-exit, whose
#                                log line proves the exe started from the install dir
#       NSIS_HOOK_POSTUNINSTALL  drops the mirror again;
#   - the silent uninstaller removes the files, the entry and birdo://;
#   - R1: a FRESH install writes no legacy-upgrade marker
#     (HKLM\SOFTWARE\BirdoVPN LegacyUpgradePending), so the app trusts nothing
#     an older build could have left in the user's reach;
#   - R2: the uninstall (NSIS_HOOK_PREUNINSTALL's --remove-leftovers-and-exit)
#     removes %ProgramData%\BirdoVPN\updates and the set-aside
#     %ProgramData%\BirdoVPN.untrusted-* folders WITHOUT following a junction
#     planted in them, and keeps the admin-only directory's keys and markers.
#   - AUD-DESK-19: --with-app-data ("Delete this user's app data") also
#     removes the running account's settings key there, and keeps another
#     account's and the migration markers.
#   - MR-2606: the uninstall outlasts a moment in which the exe cannot be
#     deleted, instead of leaving the exe and the install folder behind.
#   - MR-3664: an install over a running xray.exe of the install folder ends that
#     program and replaces its file, and leaves another program's xray.exe alone.
#
# Safe on a runner, and checked rather than assumed. No VPN is started: a
# silent install without /R never launches the app. --reconcile-and-exit
# (main.rs) runs vpn::dns_journal::reconcile(), which returns before touching
# anything when %APPDATA%\BirdoVPN\dns-restore.json does not exist: no WFP
# filter, route or DNS setting is read or written, and it exits before any
# window, tray or network client. So this script requires that no journal
# exists beforehand, that the app logs "DNS restored: false", and that the
# routing table and DNS servers are the same before and after.
#
# Usage, from the repo root after the build:
#   pwsh scripts/ci/nsis-install-smoke.ps1 -Installer <...>_x64-setup.exe
# Exit 0 only when every check passes; otherwise ::error:: and exit 1.
# ============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [string]$MainBinaryName = 'birdo-vpn-desktop',
    [int]$TimeoutSec = 120, # per wait; three waits stay inside the step's 10 min
    # MR-2606: the uninstaller's own worst case is about 150 s (two exe runs
    # NSIS_HOOK_PREUNINSTALL bounds at 60 s each, then up to 30 s for the exe to
    # be let go), so its wait is longer than the others. It took 1-8 s on CI.
    [int]$UninstallTimeoutSec = 240,
    # MR-2606: how long the uninstall starts with the exe undeletable (see
    # there).
    [int]$DenyDeleteSec = 5
)

$ErrorActionPreference = 'Stop'

function Fail([string]$msg) {
    Write-Host "::error::nsis-install-smoke: $msg"
    exit 1
}
function Step([string]$msg) { Write-Host "-- $msg" }
function Get-DefaultValue([string]$key) {
    if (Test-Path -LiteralPath $key) { return (Get-Item -LiteralPath $key).GetValue('') }
    return $null
}
function Get-NetSnapshot {
    $routes = @(Get-NetRoute -ErrorAction SilentlyContinue |
            ForEach-Object { '{0} via {1} if{2} metric {3}' -f $_.DestinationPrefix, $_.NextHop, $_.ifIndex, $_.RouteMetric } |
            Sort-Object)
    $dns = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
            Where-Object { $_.ServerAddresses } |
            ForEach-Object { '{0}/{1}: {2}' -f $_.InterfaceAlias, $_.AddressFamily, ($_.ServerAddresses -join ',') } |
            Sort-Object)
    return @($routes + '--' + $dns)
}
# Start a process and wait for it, bounded. Returns the exited process, still
# open: the caller disposes it (Invoke-Bounded does at once).
function Wait-Bounded([string]$file, [string[]]$arguments, [string]$what) {
    $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    $null = $p.Handle # hold the handle, or ExitCode is unreadable once it exits
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill($true) } catch { Write-Host "could not kill $what`: $_" }
        Fail "$what did not finish within $TimeoutSec s"
    }
    return $p
}
# Start a process and wait for it, bounded. Returns its exit code.
#
# MR-2606: the process is disposed at once, not left to the garbage collector,
# so this script holds no handle to a process that ran the exe when the
# uninstall below starts. (Such a handle did not stop the uninstall's Delete
# on CI, run 47474416043; nothing here relies on that either way.)
function Invoke-Bounded([string]$file, [string[]]$arguments, [string]$what) {
    $p = Wait-Bounded $file $arguments $what
    try { return $p.ExitCode } finally { $p.Dispose() }
}

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    Fail 'refusing to run outside a GitHub-hosted runner: this installs and then UNINSTALLS BirdoVPN machine-wide'
}
if (-not (Test-Path -LiteralPath $Installer -PathType Leaf)) { Fail "installer not found: $Installer" }
$Installer = (Resolve-Path -LiteralPath $Installer).Path

$conf = Get-Content -Raw -LiteralPath 'src-tauri/tauri.conf.json' | ConvertFrom-Json
$product = $conf.productName
$version = $conf.version
$publisher = $conf.bundle.publisher
if ($conf.bundle.windows.nsis.installMode -ne 'perMachine') {
    Fail "expected bundle.windows.nsis.installMode perMachine (the hooks write HKLM), tauri.conf.json says '$($conf.bundle.windows.nsis.installMode)'"
}
$schemes = @($conf.plugins.'deep-link'.desktop.schemes)
if ($schemes.Count -eq 0) { Fail 'tauri.conf.json declares no deep-link scheme to check' }

$instDir = Join-Path $env:ProgramFiles $product              # $PROGRAMFILES64\<product>, the template's default
$exe = Join-Path $instDir "$MainBinaryName.exe"
$uninstaller = Join-Path $instDir 'uninstall.exe'
$uninstKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$product"
$recordKey = "HKLM:\SOFTWARE\$publisher\$product"            # the template's MANUPRODUCTKEY
$mirrorParent = 'HKLM:\SOFTWARE\Birdo VPN'                   # nsis-hooks.nsh BIRDO_LEGACY_MANUKEY
$mirrorKey = "$mirrorParent\$product"                        # nsis-hooks.nsh BIRDO_LEGACY_MANUPRODUCTKEY
$appData = Join-Path $env:APPDATA 'BirdoVPN'
$log = Join-Path $appData 'logs\birdo.log'
$journal = Join-Path $appData 'dns-restore.json'
$reconciled = '--reconcile-and-exit done (DNS restored: false)'
$stateKey = 'HKLM:\SOFTWARE\BirdoVPN'                         # utils/protected_dir.rs STATE_KEY
$markerValue = 'LegacyUpgradePending'                        # nsis-hooks.nsh BIRDO_LEGACY_UPGRADE_VALUE
$protected = Join-Path $env:ProgramData 'BirdoVPN'           # the admin-only state directory
function Get-LegacyMarker {
    $p = Get-ItemProperty -LiteralPath $stateKey -Name $markerValue -ErrorAction SilentlyContinue
    if ($p) { return $p.$markerValue }
    return $null
}

# -- a clean runner -----------------------------------------------------------
Step 'the runner has no BirdoVPN'
$traces = @($instDir, $uninstKey, $recordKey, $mirrorParent, $appData, $protected, $stateKey) +
    @($schemes | ForEach-Object { "HKLM:\SOFTWARE\Classes\$_" })
foreach ($t in $traces) {
    if (Test-Path -LiteralPath $t) { Fail "$t already exists: not a clean runner, refusing to install over or uninstall anything" }
}
$wv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue
Write-Host ('   WebView2 runtime: {0}' -f $(if ($wv -and $wv.pv) { $wv.pv } else { 'absent (the installer downloads the bootstrapper)' }))
$netBefore = Get-NetSnapshot
# Both cmdlets swallow their errors (-ErrorAction SilentlyContinue), so a
# snapshot that came back (nearly) empty would make "unchanged" below prove
# nothing. A runner has loopback and default routes and DNS servers: require
# at least one entry on EACH side of the '--' separator (routes, then DNS).
# A total count alone let an empty DNS half through.
$sep = [array]::IndexOf($netBefore, '--')
$routeCount = $sep
$dnsCount = $netBefore.Count - $sep - 1
Write-Host "   network snapshot: $routeCount routes, $dnsCount DNS server entries"
if (-not ($sep -ge 1 -and $dnsCount -ge 1)) {
    Fail "the network snapshot before the install has $routeCount routes and $dnsCount DNS server entries (want at least one of each): Get-NetRoute or Get-DnsClientServerAddress returned nothing usable, so the no-network-change check would be vacuous"
}

# -- install ------------------------------------------------------------------
Step "silent install: $Installer /S"
$code = Invoke-Bounded $Installer @('/S') 'the installer'
if ($code -ne 0) { Fail "the installer exited $code" }

Step "installed files under $instDir"
# THIRD-PARTY-NOTICES.txt: the licence notices that Settings > About >
# Licences reads from the install dir (MR-1685).
foreach ($f in @($exe, $uninstaller, (Join-Path $instDir 'resources\xray.exe'), (Join-Path $instDir 'resources\wintun.dll'), (Join-Path $instDir 'resources\THIRD-PARTY-NOTICES.txt'))) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "missing after install: $f" }
}
Get-ChildItem -LiteralPath $instDir -Recurse -File -Force |
    ForEach-Object { Write-Host ('   {0,10}  {1}' -f $_.Length, $_.FullName.Substring($instDir.Length + 1)) }
# bundle.resources is the glob "resources/*", which matches dotfiles too: the
# tracked src-tauri/resources/.gitkeep (there so builds that stage nothing
# still match it) was installed as resources\.gitkeep until the bundling
# builds started dropping it after staging the real files.
$dotfiles = @(Get-ChildItem -LiteralPath $instDir -Recurse -File -Force | Where-Object { $_.Name.StartsWith('.') })
if ($dotfiles.Count -ne 0) {
    Fail "the installer put repository placeholder files in ${instDir}: $(($dotfiles | ForEach-Object { $_.FullName.Substring($instDir.Length + 1) }) -join ', ')"
}
Write-Host '   no dotfiles (resources\.gitkeep is not installed)'

Step "Apps & features entry $uninstKey"
if (-not (Test-Path -LiteralPath $uninstKey)) { Fail "no Apps & features entry at $uninstKey" }
$entry = Get-ItemProperty -LiteralPath $uninstKey
$want = [ordered]@{
    DisplayName     = $product
    DisplayVersion  = $version
    Publisher       = $publisher
    UninstallString = "`"$uninstaller`""
    InstallLocation = "`"$instDir`""
}
foreach ($k in $want.Keys) {
    $actual = $entry.PSObject.Properties[$k]
    $actual = if ($actual) { $actual.Value } else { '<missing>' }
    if ($actual -ne $want[$k]) { Fail "Apps & features $k is '$actual', expected '$($want[$k])'" }
    Write-Host "   $k = $actual"
}

Step 'install records'
if ((Get-DefaultValue $recordKey) -ne $instDir) { Fail "$recordKey does not name $instDir (the template's install record)" }
if ((Get-DefaultValue $mirrorKey) -ne $instDir) {
    Fail "$mirrorKey does not name ${instDir}: NSIS_HOOK_POSTINSTALL did not run, so the hooks are not in this installer"
}
Write-Host "   $recordKey = $instDir"
Write-Host "   $mirrorKey = $instDir (NSIS_HOOK_POSTINSTALL ran)"
foreach ($s in $schemes) {
    $cmd = Get-DefaultValue "HKLM:\SOFTWARE\Classes\$s\shell\open\command"
    if ($cmd -ne "`"$exe`" `"%1`"") { Fail "${s}:// opens '$cmd', expected the installed exe" }
    Write-Host "   ${s}:// -> $cmd"
}

Step 'R1: a fresh install writes no legacy-upgrade marker'
$marker = Get-LegacyMarker
if ($null -ne $marker) { Fail "$stateKey $markerValue = $marker after a FRESH install: the app would migrate (trust) state an older build never left" }
Write-Host "   $stateKey $markerValue absent"

# -- MR-3664: BirdoVPN 1.4.45 and older leave their xray.exe running. Two of them
#    here: the installed one, and a copy in another program's folder. Each only
#    listens on this machine's own address.
Step 'MR-3664: an install ends the xray.exe of the install folder, and no other'
$ourXray = Join-Path $instDir 'resources\xray.exe'
$otherDir = Join-Path $env:RUNNER_TEMP 'another-vpn'
$otherXray = Join-Path $otherDir 'xray.exe'
New-Item -ItemType Directory -Force -Path $otherDir | Out-Null
Copy-Item -LiteralPath $ourXray -Destination $otherXray
# The installer gives a file it writes the time it had in the build. So this time
# stays only on a file that was not replaced.
$oldTime = [datetime]::new(2020, 1, 2, 3, 4, 6, [DateTimeKind]::Utc)
(Get-Item -LiteralPath $ourXray).LastWriteTimeUtc = $oldTime
function Start-Xray([string]$file, [int]$port) {
    $config = Join-Path $otherDir "$port.json"
    Set-Content -LiteralPath $config -Value ('{{"inbounds":[{{"listen":"127.0.0.1","port":{0},"protocol":"socks"}}],"outbounds":[{{"protocol":"freedom"}}]}}' -f $port)
    $p = Start-Process -FilePath $file -ArgumentList @('run', '-config', "`"$config`"") -PassThru -WindowStyle Hidden
    $null = $p.Handle
    if ($p.WaitForExit(3000)) { Fail "$file ended by itself (exit code $($p.ExitCode)): this step would prove nothing" }
    return $p
}
$ours = Start-Xray $ourXray 18081
$other = Start-Xray $otherXray 18082
$code = Invoke-Bounded $Installer @('/S') 'the installer (over a running xray.exe)'
if ($code -ne 0) { Fail "the installer exited $code over a running xray.exe" }
if (-not $ours.HasExited) { Fail "the install left $ourXray running" }
if ($other.HasExited) { Fail "the install ended another program's xray.exe ($otherXray)" }
if ((Get-Item -LiteralPath $ourXray).LastWriteTimeUtc -eq $oldTime) { Fail "the install did not replace $ourXray" }
Write-Host '   ours ended and replaced, the other one still running'
$other.Kill()
$other.WaitForExit()
$ours.Dispose()
$other.Dispose()
Remove-Item -LiteralPath $otherDir -Recurse -Force -ErrorAction SilentlyContinue

# -- D6c HIGH: --with-app-data removes the per-user folders without following
#    a junction planted at the top of, or inside, any of them.
Step 'D6c HIGH: --with-app-data deletes the per-user folders and follows no junction'
$victim0 = Join-Path $env:RUNNER_TEMP 'birdo-appdata-victim'
Remove-Item -LiteralPath $victim0 -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $victim0 | Out-Null
Set-Content -LiteralPath (Join-Path $victim0 'precious.txt') -Value 'keep'
$roamBirdo = Join-Path $env:APPDATA 'BirdoVPN'
$localBirdo = Join-Path $env:LOCALAPPDATA 'BirdoVPN'
$localBirdoSpace = Join-Path $env:LOCALAPPDATA 'Birdo VPN'
$roamId = Join-Path $env:APPDATA 'uk.birdo.vpn.desktop'
$localId = Join-Path $env:LOCALAPPDATA 'uk.birdo.vpn.desktop'
# %APPDATA%\BirdoVPN: a journal to KEEP, logs to remove, a junction inside.
New-Item -ItemType Directory -Force -Path (Join-Path $roamBirdo 'logs') | Out-Null
Set-Content -LiteralPath (Join-Path $roamBirdo 'dns-restore.json') -Value '{}'
Set-Content -LiteralPath (Join-Path $roamBirdo 'logs\birdo.log') -Value 'x'
New-Item -ItemType Junction -Path (Join-Path $roamBirdo 'logs\out') -Target $victim0 | Out-Null
# Removed entirely; one holds a junction, one IS a junction.
New-Item -ItemType Directory -Force -Path $localBirdo | Out-Null
Set-Content -LiteralPath (Join-Path $localBirdo 'device_id') -Value 'd'
New-Item -ItemType Junction -Path (Join-Path $localBirdo 'out') -Target $victim0 | Out-Null
New-Item -ItemType Junction -Path $localBirdoSpace -Target $victim0 | Out-Null
New-Item -ItemType Directory -Force -Path $roamId | Out-Null
Set-Content -LiteralPath (Join-Path $roamId 'settings.json') -Value '{}'
New-Item -ItemType Directory -Force -Path $localId | Out-Null
$code = Invoke-Bounded $exe @('--remove-leftovers-and-exit', '--with-app-data') 'the exe (--with-app-data)'
if ($code -ne 0) { Fail "$exe --remove-leftovers-and-exit --with-app-data exited $code" }
if (-not (Test-Path -LiteralPath (Join-Path $roamBirdo 'dns-restore.json'))) { Fail 'the DNS journal was not kept (W1-008)' }
foreach ($g in @((Join-Path $roamBirdo 'logs'), $localBirdo, $localBirdoSpace, $roamId, $localId)) {
    if (Test-Path -LiteralPath $g) { Fail "$g survived --with-app-data" }
}
if ((Get-Content -LiteralPath (Join-Path $victim0 'precious.txt') -ErrorAction SilentlyContinue) -ne 'keep') {
    Fail 'the --with-app-data sweep followed a junction: a file outside the app folders was deleted'
}
Write-Host '   per-user folders removed, dns-restore.json kept, no junction followed'
# Tidy the runner: the journal we kept, and the victim.
Remove-Item -LiteralPath $roamBirdo -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $victim0 -Recurse -Force -ErrorAction SilentlyContinue

# -- R2: what the uninstall must remove from %ProgramData%, and what it must keep
Step 'R2: plant the leftovers the uninstall removes, and the state it keeps'
# The admin-only directory, made by the app the way every start makes it (the
# reconcile is a no-op on a runner, as below). The exe is a GUI-subsystem
# binary, so it is waited for explicitly.
$code = Invoke-Bounded $exe @('--reconcile-and-exit') 'the exe (--reconcile-and-exit)'
if ($code -ne 0) { Fail "$exe --reconcile-and-exit exited $code" }
if (-not (Test-Path -LiteralPath $protected -PathType Container)) { Fail "the app did not create $protected" }
Write-Host "   $protected  $((Get-Acl -LiteralPath $protected).Sddl)"

# AUD-DESK-19 (owner, 2026-11-13): with the app data, the uninstalling
# account's settings key goes with its settings; another account's settings
# key and the migration markers stay.
Step "AUD-DESK-19: --with-app-data removes this account's settings key, not another's"
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$ownKey = Join-Path $protected "settings-hmac-$sid.key"
$otherKey = Join-Path $protected 'settings-hmac-S-1-5-21-0-0-0-1002.key'
foreach ($k in @($ownKey, $otherKey)) { Set-Content -LiteralPath $k -Value '00' }
$markers = @(Get-ChildItem -LiteralPath $protected -File -Filter 'dns-journal-migrated-*' | ForEach-Object { $_.FullName })
if ($markers.Count -eq 0) { Fail "the app wrote no dns-journal-migrated marker in $protected" }
$code = Invoke-Bounded $exe @('--remove-leftovers-and-exit', '--with-app-data') 'the exe (--with-app-data, settings keys)'
if ($code -ne 0) { Fail "$exe --remove-leftovers-and-exit --with-app-data exited $code" }
if (Test-Path -LiteralPath $ownKey) { Fail "$ownKey survived --with-app-data: this account's settings key goes with its settings" }
foreach ($k in @($otherKey) + $markers) {
    if (-not (Test-Path -LiteralPath $k -PathType Leaf)) { Fail "$k was deleted: another account's settings key and the markers stay" }
}
Write-Host "   gone: $(Split-Path -Leaf $ownKey); kept: $(Split-Path -Leaf $otherKey) and $($markers.Count) marker(s)"
Remove-Item -LiteralPath $otherKey -Force

# The log this run wrote must not stand in for the uninstaller's run below.
if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -Force }
# The updater's leftovers: its temp folder and the installer it launched.
$updater = Join-Path $protected 'updates\BirdoVPN-0.0.0-updater-ci'
New-Item -ItemType Directory -Force -Path $updater | Out-Null
Set-Content -LiteralPath (Join-Path $updater 'BirdoVPN_0.0.0_x64-setup.exe') -Value 'MZ'
# What must survive: a settings key, an ML-KEM key (a silent uninstall does
# not tick "Delete the application data") and the app's own markers.
$kept = @(
    (Join-Path $protected 'settings-hmac-S-1-5-21-0-0-0-1001.key'),
    (Join-Path $protected 'pq-S-1-5-21-0-0-0-1001.bin')
)
foreach ($k in $kept) { Set-Content -LiteralPath $k -Value '00' }
$kept += @(Get-ChildItem -LiteralPath $protected -File -Filter 'dns-journal-migrated-*' | ForEach-Object { $_.FullName })
if ($kept.Count -lt 3) { Fail "the app wrote no dns-journal-migrated marker in $protected" }
# Two squats the app set aside: a folder with a junction out of it, and a
# junction itself. The junctions point at a folder that must survive.
$victim = Join-Path $env:RUNNER_TEMP 'birdo-r2-victim'
New-Item -ItemType Directory -Force -Path $victim | Out-Null
Set-Content -LiteralPath (Join-Path $victim 'precious.txt') -Value 'keep'
$aside1 = Join-Path $env:ProgramData 'BirdoVPN.untrusted-1'
$aside2 = Join-Path $env:ProgramData 'BirdoVPN.untrusted-2'
New-Item -ItemType Directory -Force -Path $aside1 | Out-Null
Set-Content -LiteralPath (Join-Path $aside1 'planted.key') -Value 'x'
New-Item -ItemType Junction -Path (Join-Path $aside1 'out') -Target $victim | Out-Null
New-Item -ItemType Junction -Path $aside2 -Target $victim | Out-Null
Get-ChildItem -LiteralPath $protected -Recurse -Force | ForEach-Object { Write-Host "   $($_.FullName)" }

# -- uninstall ----------------------------------------------------------------
# MR-2606: the template deletes the exe straight after NSIS_HOOK_PREUNINSTALL
# has run it twice, with one Delete, and a Delete that fails says nothing: the
# exe stays, and RMDir then leaves the install folder. Three CI runs failed
# that way ("still exists after the uninstall": the uninstaller had finished,
# its records were gone, nothing was running, the exe was left). Something
# held the exe for a moment after the hook's runs. What held it (a scanner,
# the image's teardown after the run) is not known.
#
# This models that symptom, not a particular holder. For its first
# $DenyDeleteSec s the uninstall runs with the exe undeletable: explicit Deny
# ACEs say Everyone may not delete the exe, nor delete children of the install
# folder (that right on the folder would otherwise override a deny on the
# file). Nothing has the file open, so Restart Manager (the template's
# CheckIfAppIsRunning, and the hook's) finds nothing to stop, as on the failed
# runs. A separate process lifts the ACEs $DenyDeleteSec s in, whatever this
# script is doing by then; the finally below lifts them itself if that process
# did not. The uninstaller must outlast the hold, not leave the exe.
#
# (The first guess, an open handle to an exited run of the exe, does not stop
# the Delete: run 47474416043 held one through the uninstall and the exe went.)
$everyone = '*S-1-1-0'
function Clear-DenyDelete {
    foreach ($p in @($exe, $instDir)) {
        if (Test-Path -LiteralPath $p) {
            & icacls.exe $p /remove:d $everyone | Out-Null
            '{0} rc={1}' -f $p, $LASTEXITCODE
        } else { '{0} gone' -f $p }
    }
}
# What the lifter's log (below) says: its time, then one line per path it
# lifted. Why is $null when the lifter lifted the ACEs, or else why this
# script must lift them itself. Only a whole lift counts: a readable time, and
# a "rc=0" or "gone" line for each of the lifter's two paths (the exe, the
# folder). TryParse, not Parse: an unreadable time leads to the re-lift
# instead of throwing past it.
function Read-LifterLog([string[]]$lines) {
    $lines = @($lines)
    $parsed = [DateTime]::MinValue
    $at = if ($lines.Count -gt 0 -and [DateTime]::TryParse($lines[0], [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { $parsed.ToUniversalTime() } else { $null }
    $done = @($lines | Select-Object -Skip 1)
    $failed = @($done | Where-Object { $_ -notmatch ' (rc=0|gone)$' })
    $why = if ($lines.Count -eq 0) { 'the lifter wrote no log' }
    elseif ($null -eq $at) { "the lifter's log has no readable time" }
    elseif ($done.Count -ne 2) { "the lifter's log lists $($done.Count) of its 2 paths" }
    elseif ($failed.Count -gt 0) { "the lifter's icacls failed: $($failed -join '; ')" }
    else { $null }
    [pscustomobject]@{ At = $at; Lines = $done; Why = $why }
}

# The re-lift must happen for every log that is not a whole lift. The finally
# below reads the lifter's log once, at the end, so its edges are checked here
# on logs written for the purpose.
Step "MR-2606: this script lifts the ACEs itself unless the lifter's log shows both lifted"
$stamp = [DateTime]::UtcNow.ToString('o')
$cases = @(
    @{ What = 'no log'; Log = @(); Relift = $true }
    @{ What = 'the time only'; Log = @($stamp); Relift = $true }
    @{ What = "the exe's line only (the folder's missing)"; Log = @($stamp, "$exe rc=0"); Relift = $true }
    @{ What = 'an unreadable time'; Log = @('not a time', "$exe rc=0", "$instDir rc=0"); Relift = $true }
    @{ What = "the folder's icacls failed"; Log = @($stamp, "$exe rc=0", "$instDir rc=5"); Relift = $true }
    @{ What = 'both lifted'; Log = @($stamp, "$exe rc=0", "$instDir rc=0"); Relift = $false }
    @{ What = 'the exe lifted, the folder gone'; Log = @($stamp, "$exe rc=0", "$instDir gone"); Relift = $false }
)
foreach ($c in $cases) {
    try { $v = Read-LifterLog $c.Log } catch { Fail "reading a lifter's log with $($c.What) threw before any re-lift: $($_.Exception.Message)" }
    if (($null -ne $v.Why) -ne $c.Relift) {
        Fail ("a lifter's log with {0}: re-lift {1}, expected {2}" -f $c.What, ($null -ne $v.Why), $c.Relift)
    }
    Write-Host ('   {0}: {1}' -f $c.What, $(if ($null -ne $v.Why) { "re-lift ($($v.Why))" } else { 'no re-lift' }))
}

# The model must hold on this runner before the uninstall relies on it: a file
# with the ACEs cannot be deleted, and a file beside it still can (the
# uninstall deletes uninstall.exe and the resources from the same folder).
Step "MR-2606: Deny ACEs make a file in $instDir undeletable and leave the files beside it deletable"
$probe = Join-Path $instDir 'mr2606-probe-held.tmp'
$sibling = Join-Path $instDir 'mr2606-probe-free.tmp'
foreach ($f in @($probe, $sibling)) { Set-Content -LiteralPath $f -Value 'x' }
& icacls.exe $probe /deny "${everyone}:(DE)" | Out-Null
$rcFile = $LASTEXITCODE
& icacls.exe $instDir /deny "${everyone}:(DC)" | Out-Null
$rcDir = $LASTEXITCODE
foreach ($f in @($probe, $sibling)) {
    try { [System.IO.File]::Delete($f) } catch { Write-Host "   delete $(Split-Path -Leaf $f): $($_.Exception.Message)" }
}
$probeHeld = Test-Path -LiteralPath $probe
$siblingGone = -not (Test-Path -LiteralPath $sibling)
& icacls.exe $instDir /remove:d $everyone | Out-Null
if (Test-Path -LiteralPath $probe) {
    & icacls.exe $probe /remove:d $everyone | Out-Null
    Remove-Item -LiteralPath $probe -Force
}
Remove-Item -LiteralPath $sibling -Force -ErrorAction SilentlyContinue
if ($rcFile -ne 0 -or $rcDir -ne 0) { Fail "icacls could not set the Deny ACEs (rc $rcFile, $rcDir)" }
if (-not $probeHeld) { Fail "a Deny ACE did not stop a Delete in ${instDir}: this runner cannot model a held exe" }
if (-not $siblingGone) { Fail "the folder's Deny ACE also stopped the Delete of a file without one: the uninstall would leave more than the exe" }
foreach ($f in @($probe, $sibling)) { if (Test-Path -LiteralPath $f) { Fail "could not remove the probe $f" } }
Write-Host '   the file with the ACEs stayed, the file beside it went; both ACEs lifted, both probes removed'

Step "silent uninstall: $uninstaller /S, the exe undeletable for its first $DenyDeleteSec s (MR-2606)"
# An NSIS uninstaller copies itself to %TEMP%\~nsuN.tmp and runs that copy;
# the process Invoke-Bounded waits for only starts it. The copy is Un.exe from
# NSIS 3.11 on (Tauri's NSIS is 3.13), Un_A.exe before that, Au_.exe in NSIS 2.
$copyPattern = '^(Un|Un_[A-Z]|Au_)$'
function Show-UninstallState {
    Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -match $copyPattern -or $_.ProcessName -eq 'schtasks' -or $_.ProcessName -eq $MainBinaryName } |
        ForEach-Object { Write-Host ('   still running: {0} (pid {1})' -f $_.ProcessName, $_.Id) }
    foreach ($k in @($exe, $uninstaller, $uninstKey, $mirrorKey)) {
        Write-Host ('   {0}: {1}' -f $k, $(if (Test-Path -LiteralPath $k) { 'still there' } else { 'gone' }))
    }
}
$liftLog = Join-Path $env:RUNNER_TEMP 'mr2606-lift.log'
$liftScript = Join-Path $env:RUNNER_TEMP 'mr2606-lift.ps1'
Remove-Item -LiteralPath $liftLog -Force -ErrorAction SilentlyContinue
Set-Content -LiteralPath $liftScript -Value @'
param([string]$Exe, [string]$Dir, [long]$AtTicks, [string]$Log)
$wait = ([DateTime]::new($AtTicks, [DateTimeKind]::Utc) - [DateTime]::UtcNow).TotalMilliseconds
if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]$wait) }
$out = foreach ($p in @($Exe, $Dir)) {
    if (Test-Path -LiteralPath $p) {
        & icacls.exe $p /remove:d '*S-1-1-0' | Out-Null
        '{0} rc={1}' -f $p, $LASTEXITCODE
    } else { '{0} gone' -f $p }
}
Set-Content -LiteralPath $Log -Value (@([DateTime]::UtcNow.ToString('o')) + $out)
'@
$lifter = $null
$started = [DateTime]::UtcNow
$liftAt = $started.AddSeconds($DenyDeleteSec)
try {
    & icacls.exe $exe /deny "${everyone}:(DE)" | Out-Null
    $rcFile = $LASTEXITCODE
    & icacls.exe $instDir /deny "${everyone}:(DC)" | Out-Null
    $rcDir = $LASTEXITCODE
    $started = [DateTime]::UtcNow
    $liftAt = $started.AddSeconds($DenyDeleteSec)
    if ($rcFile -ne 0 -or $rcDir -ne 0) { Fail "icacls could not set the Deny ACEs on the exe and $instDir (rc $rcFile, $rcDir)" }
    Write-Host ('   Deny ACEs set at {0:HH:mm:ss.fff}Z; the lifter lifts them at {1:HH:mm:ss.fff}Z' -f $started, $liftAt)
    # Its own process, so the lift happens on time even if this script is
    # stopped or still waiting.
    $lifter = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList (
        '-NoProfile -NonInteractive -File "{0}" -Exe "{1}" -Dir "{2}" -AtTicks {3} -Log "{4}"' -f $liftScript, $exe, $instDir, $liftAt.Ticks, $liftLog)

    $code = Invoke-Bounded $uninstaller @('/S') 'the uninstaller'
    if ($code -ne 0) { Fail "the uninstaller exited $code" }
    $copies = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $copyPattern })
    Write-Host ('   uninstaller copies running: {0} {1}' -f $copies.Count, (($copies | ForEach-Object { '{0}.exe (pid {1})' -f $_.ProcessName, $_.Id }) -join ', '))
    # Wait for the copy to END, not for the side effects a partial run shows
    # too, within $UninstallTimeoutSec of the start. A copy still running then
    # is a failure in its own right, and what is still there says where it
    # stopped.
    $deadline = $started.AddSeconds($UninstallTimeoutSec)
    foreach ($c in $copies) {
        $left = [int][Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if (-not $c.WaitForExit($left)) {
            Show-UninstallState
            Fail "the uninstaller ($($c.ProcessName).exe) did not finish within $UninstallTimeoutSec s"
        }
    }
    # Backstop, for a copy that had already ended or that the pattern missed:
    # the template drops the Apps & features entry after RMDir "$INSTDIR", and
    # NSIS_HOOK_POSTUNINSTALL drops the mirror last.
    while (((Test-Path -LiteralPath $uninstKey) -or (Test-Path -LiteralPath $mirrorKey)) -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
    }
    if ((Test-Path -LiteralPath $uninstKey) -or (Test-Path -LiteralPath $mirrorKey)) {
        Show-UninstallState
        Fail "the uninstaller did not drop its records within $UninstallTimeoutSec s"
    }
    Write-Host ('   the uninstaller finished {0:N1} s after it started ({1} copy waited for)' -f ([DateTime]::UtcNow - $started).TotalSeconds, $copies.Count)
} finally {
    # The lift is the lifter's. This script lifts the ACEs itself if the
    # lifter has not written its log by $DenyDeleteSec + 30 s, or if the log
    # is not a whole lift (Read-LifterLog): its icacls failed, or the log is
    # cut short or unreadable.
    if ($null -ne $lifter) {
        $null = $lifter.WaitForExit([int][Math]::Max(0, ($liftAt.AddSeconds(30) - [DateTime]::UtcNow).TotalMilliseconds))
    }
    $lift = Read-LifterLog @(Get-Content -LiteralPath $liftLog -ErrorAction SilentlyContinue)
    if ($null -ne $lift.At) {
        Write-Host ('   Deny ACEs lifted by the lifter at {0:HH:mm:ss.fff}Z, {1:N1} s in: {2}' -f $lift.At, ($lift.At - $started).TotalSeconds, ($lift.Lines -join '; '))
    }
    if ($null -ne $lift.Why) {
        if ($null -ne $lifter -and -not $lifter.HasExited) { try { $lifter.Kill() } catch { Write-Host "   could not stop the lifter: $_" } }
        $out = Clear-DenyDelete
        $now = [DateTime]::UtcNow
        Write-Host ('   Deny ACEs lifted by this script at {0:HH:mm:ss.fff}Z, {1:N1} s in ({2}): {3}' -f $now, ($now - $started).TotalSeconds, $lift.Why, ($out -join '; '))
    }
}

Step 'NSIS_HOOK_PREUNINSTALL ran the installed exe with --reconcile-and-exit'
if (-not (Test-Path -LiteralPath $log -PathType Leaf)) {
    Fail "no ${log}: the uninstaller never started $exe --reconcile-and-exit"
}
Get-Content -LiteralPath $log | ForEach-Object { Write-Host "   | $_" }
if (-not (Select-String -LiteralPath $log -SimpleMatch -Pattern $reconciled -Quiet)) {
    Fail "the app log has no '$reconciled': the reconcile did not run to the end, or found something to restore on a clean runner"
}
if (Test-Path -LiteralPath $journal) { Fail "$journal exists after the uninstall: the reconcile wrote a DNS journal on a runner that had none" }

Step 'R2: the uninstall removed the leftovers, kept the keys and markers, and followed no junction'
foreach ($gone in @((Join-Path $protected 'updates'), $aside1, $aside2)) {
    if (Test-Path -LiteralPath $gone) { Fail "$gone is still there after the uninstall (--remove-leftovers-and-exit)" }
}
if ((Get-Content -LiteralPath (Join-Path $victim 'precious.txt') -ErrorAction SilentlyContinue) -ne 'keep') {
    Fail "$victim\precious.txt is gone: the uninstall followed a junction planted in a set-aside folder"
}
foreach ($k in $kept) {
    if (-not (Test-Path -LiteralPath $k -PathType Leaf)) { Fail "$k was deleted: the uninstall must keep the keys and markers" }
}
if ($null -ne (Get-LegacyMarker)) { Fail "$stateKey $markerValue exists after the uninstall" }
Write-Host "   gone: updates\, BirdoVPN.untrusted-1, BirdoVPN.untrusted-2; kept: $(($kept | ForEach-Object { Split-Path -Leaf $_ }) -join ', '); $victim intact"
Remove-Item -LiteralPath $victim -Recurse -Force
foreach ($k in $kept) { if ($k -notlike '*dns-journal-migrated-*') { Remove-Item -LiteralPath $k -Force } }

Step 'the uninstall removed what the install added'
$left = @(Get-Process -Name $MainBinaryName -ErrorAction SilentlyContinue)
if ($left.Count -ne 0) { Fail "$MainBinaryName is still running (pid $($left.Id -join ', ')) after the uninstall" }
if (Test-Path -LiteralPath $instDir) {
    Get-ChildItem -LiteralPath $instDir -Recurse -Force | ForEach-Object { Write-Host "   left: $($_.FullName)" }
    Fail "$instDir still exists after the uninstall"
}
if (Test-Path -LiteralPath $uninstKey) { Fail "the Apps & features entry $uninstKey is still there" }
if (Test-Path -LiteralPath $mirrorParent) { Fail "$mirrorParent is still there: NSIS_HOOK_POSTUNINSTALL did not run" }
foreach ($s in $schemes) {
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Classes\$s") { Fail "${s}:// is still registered" }
}
Write-Host "   gone: $instDir, $uninstKey, $mirrorParent (NSIS_HOOK_POSTUNINSTALL ran), $($schemes -join ', '):// handler"

Step 'no network change'
$netAfter = Get-NetSnapshot
$diff = @(Compare-Object -ReferenceObject $netBefore -DifferenceObject $netAfter)
if ($diff.Count -ne 0) {
    $diff | ForEach-Object { Write-Host ('   {0} {1}' -f $_.SideIndicator, $_.InputObject) }
    Fail 'the routing table or DNS servers changed between before the install and after the uninstall'
}
Write-Host "   $($netBefore.Count - 1) routes and DNS server entries, unchanged"

Write-Host 'OK - the installer installs, the hooks run, and the uninstaller removes it all, with no network change'
exit 0

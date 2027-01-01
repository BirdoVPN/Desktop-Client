#!/usr/bin/env pwsh
# ============================================================================
# WIN2-012: an upgrade over an MSI-era install leaves ONE Apps & features entry
# and no MSI, so that uninstalling a leftover MSI can never delete files this
# install owns (.github/workflows/nsis-installer.yml).
#
# THROWAWAY RUNNERS ONLY. This installs an MSI and two NSIS builds of BirdoVPN
# machine-wide, plants Apps & features entries, and removes it all again. It
# refuses to run anywhere but a GitHub-hosted runner, and refuses to start if
# BirdoVPN is already on the machine.
#
# The MSI is the one builds b15aece..79fd4ae shipped (no release keeps one
# now): Tauri's default WiX template, publisher "Birdo VPN", built by the
# workflow from this tree with `tauri bundle --bundles msi`. Its tables are
# checked against what that era's MSIs carry (the UpgradeCode, which Tauri
# derives from productName alone, the manufacturer and the folder).
#
# Phase A - MSI-era install only, then this build silently (/S): the case the
#   template never migrated, even before D8. Planted beside it:
#     - a leftover MSI-era entry that Windows Installer does not know, whose
#       UninstallString is a stub that leaves a marker file if it ever runs;
#     - an entry with DisplayName "BirdoVPN" from another publisher;
#     - an entry for the 1.0.0 product ("Birdo VPN", publisher "Birdo VPN").
#   The MSI is uninstalled and the leftover deleted, with the stub never run;
#   the other two are byte-for-byte untouched. Then two keys with a GUID's
#   length and braces but not a GUID (one carries " /qb"), with every other
#   MSI-era mark: running this build over itself must never start msiexec.
# Phase B - MSI-era install plus v1.4.46 over it: the TWO entries that the
#   shipped release leaves (the bug, reproduced). Then this build as the in-app
#   updater runs it (/P /UPDATE): one entry, and the shortcuts the MSI took
#   with it are re-created even in update mode.
# Phase C - v1.4.46 alone, then this build silently: the ordinary upgrade of a
#   release from before #287 (no MSI involved).
# Phase D - this build, then this build again: no legacy-upgrade marker.
# Phases E and F - MR-3027: another program has the installed exe open and the
#   installer may not close it; E over v1.4.46, F over an MSI-era install. Held
#   for longer than NSIS_HOOK_PREINSTALL waits (30 s), it stops the upgrade with
#   the old version intact and able to start (and, in F, the MSI still
#   installed). Held for a few seconds, it only delays the upgrade. Both leave
#   the wait and the program's name in HKLM\SOFTWARE\BirdoVPN LastInstallWait.
#   When any other upgrade here fails or had to wait, the log names the program.
#   In E also let go, and taken again right after the hook found it free: the
#   upgrade goes through. An installer that asks twice who has the exe, and stops
#   on the second answer, does not get through that. And open in a program that
#   can be closed, as BirdoVPN itself can: the upgrade closes it and goes through.
#   MR-3050: then our uninstaller, in phase E, with the exe held in the same way:
#   for longer than its 30 s, it stops with everything still installed, and the
#   same value says why; for a few seconds, it waits and removes everything.
#   MR-3026: phase E's stopped upgrade runs as the in-app updater runs it, so the
#   installer starts the old version again and leaves the note UpdateFailed in
#   the same key; the next upgrade that goes in deletes it. If the exe or
#   xray.exe changes during the wait, the note is all it leaves: a version that
#   may be half-written is not started. If BirdoVPN is running in this Windows
#   session by then (the user opened it), it leaves no note either; BirdoVPN
#   under another account in another session, or a process that only has its
#   name, does not count. Phase F's runs as an administrator's
#   silent install: no restart and no note.
#   In E also, with this build installed: the clean-up that every start does
#   leaves the record of routes alone while BirdoVPN under another account, which
#   wrote it, still runs.
# Phases G and H - MR-3065: an MSI-era install that msiexec cannot remove is
#   said, never passed over as a success. G: another installation holds Windows
#   Installer (a small MSI that waits, then fails and rolls back). Busy for longer
#   than the hook's 30 s, this build is installed all the same, the MSI and its
#   entry stay, the silent install exits 3 and HKLM\SOFTWARE\BirdoVPN
#   OldVersionLeft says which and why; the same installer again, with nothing in
#   the way, removes the MSI and deletes the record. Busy for a few seconds, it
#   only waits. The in-app updater's form (/P /UPDATE) also leaves
#   OldVersionLeftNotice for the app. H: Windows' cached copy of the MSI and the
#   MSI it was installed from are gone, so msiexec cannot remove it (1612). With
#   its entry naming another folder, the entry stays and the install says so;
#   naming ours, only the entry and its "Uninstall BirdoVPN.lnk" go, every file
#   of ours stays, and the record is deleted.
# R1, in every phase: an upgrade of a pre-#287 install (1.4.47 or older, or
#   MSI-era) leaves the legacy-upgrade marker HKLM\SOFTWARE\BirdoVPN
#   LegacyUpgradePending = 1 for the app's first start (nsis-install-smoke.ps1
#   checks that a fresh install leaves none), and our uninstall removes one
#   that was never consumed.
# After each upgrade:
#   - Windows Installer no longer knows the product;
#   - exactly one BirdoVPN entry (ours) remains;
#   - every file is in place, so the MSI ran BEFORE the files were laid down;
#   - birdo:// points at the installed exe;
#   - `msiexec /x {ProductCode}` - the leftover uninstall that used to delete
#     shared files - now finds no product (1605) and the exe survives it;
#   - our silent uninstaller then removes everything.
#
# No VPN is started: msiexec /qn does not launch the app, nor does a silent or
# passive install without /R. The uninstall runs the same
# --reconcile-and-exit as nsis-install-smoke.ps1, which is a no-op on a runner.
#
# Usage, from the repo root after the build:
#   pwsh scripts/ci/nsis-msi-era-upgrade.ps1 -Installer <this build's setup.exe> `
#        -Msi <the MSI-era .msi> -Previous <v1.4.46 setup.exe>
# Exit 0 only when every check passes; otherwise ::error:: and exit 1.
# ============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$Previous,
    [string]$MainBinaryName = 'birdo-vpn-desktop',
    # MR-3026: tauri.conf.json's identifier; the single-instance mutex is "<it>-sim".
    [string]$BundleId = 'uk.birdo.vpn.desktop',
    [int]$TimeoutSec = 180, # per wait
    # MR-3027: how long the exe is held. The long one must outlast the hook's
    # 30 s plus the installer's start; the short one, the installer's start.
    [int]$LongHoldSec = 60,
    [int]$ShortHoldSec = 10,
    # MR-3027: how long the exe is held when it is taken again, and how often that
    # is tried. Shorter than what the hook has left of its 30 s after the short one.
    [int]$RetakeSec = 2,
    [int]$RetakeUpgrades = 3
)

$ErrorActionPreference = 'Stop'

function Fail([string]$msg) {
    Write-Host "::error::nsis-msi-era-upgrade: $msg"
    exit 1
}
function Step([string]$msg) { Write-Host "-- $msg" }
function Get-DefaultValue([string]$key) {
    if (Test-Path -LiteralPath $key) { return (Get-Item -LiteralPath $key).GetValue('') }
    return $null
}
# MR-3027: start installers as a user's PC does, without the debug privilege.
# .NET switches it on in this process, once, when Get-Process first looks a
# process up, and every program started from here inherits it. With it an
# installer may close almost any program, so the case of phases E and F would not
# exist here. The first line makes sure that the "once" is already over.
function Disable-DebugPrivilege {
    $null = Get-Process -Id $PID
    [System.Diagnostics.Process]::LeaveDebugMode()
    # What a program started from here gets, asked of one.
    $whoami = Join-Path $env:SystemRoot 'System32\whoami.exe' # not Git's
    $state = @(& $whoami /priv /fo csv /nh | ConvertFrom-Csv -Header Name, Description, State | Where-Object { $_.Name -eq 'SeDebugPrivilege' })
    if ($state.Count -ne 1 -or $state[0].State -ne 'Disabled') { Fail "the programs started here get the debug privilege '$($state.State -join ', ')', expected one, 'Disabled'" }
}
# Start a process and wait for it, bounded. Returns its exit code.
function Invoke-Bounded([string]$file, [string[]]$arguments, [string]$what) {
    Disable-DebugPrivilege
    $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    $null = $p.Handle # hold the handle, or ExitCode is unreadable once it exits
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill($true) } catch { Write-Host "could not kill $what`: $_" }
        Fail "$what did not finish within $TimeoutSec s"
    }
    return $p.ExitCode
}

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    Fail 'refusing to run outside a GitHub-hosted runner: this installs, plants Apps & features entries and uninstalls BirdoVPN machine-wide'
}
foreach ($f in @($Installer, $Msi, $Previous)) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "not found: $f" }
}
$Installer = (Resolve-Path -LiteralPath $Installer).Path
$Msi = (Resolve-Path -LiteralPath $Msi).Path
$Previous = (Resolve-Path -LiteralPath $Previous).Path

$conf = Get-Content -Raw -LiteralPath 'src-tauri/tauri.conf.json' | ConvertFrom-Json
$product = $conf.productName
$version = $conf.version
$publisher = $conf.bundle.publisher
$schemes = @($conf.plugins.'deep-link'.desktop.schemes)
if ($schemes.Count -eq 0) { Fail 'tauri.conf.json declares no deep-link scheme to check' }

# What every MSI-era MSI carried (nsis-hooks.nsh, WIN2-012).
$msiEraPublisher = 'Birdo VPN'
$msiEraUpgradeCode = '{A5391D09-4F7F-5D63-841B-D35670681DB4}' # UUID v5 (DNS) of "BirdoVPN.exe.app.x64"

$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$uninstRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$instDir = Join-Path $env:ProgramFiles $product
$exe = Join-Path $instDir "$MainBinaryName.exe"
$uninstaller = Join-Path $instDir 'uninstall.exe'
$nsisKey = "$uninstRoot\$product"
$msiUninstallLnk = Join-Path $instDir "Uninstall $product.lnk"
$hkcuRecord = "HKCU:\Software\$msiEraPublisher\$product" # the MSI's InstallDir value
# NSIS_HOOK_POSTINSTALL's pre-D8 mirror lives under this key. POSTUNINSTALL
# drops the mirror and then this parent (if it is empty), as its last act.
$mirrorKey = "HKLM:\SOFTWARE\$msiEraPublisher"
$desktopLnk = Join-Path $env:PUBLIC "Desktop\$product.lnk"
$programs = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
$msiStartFolder = Join-Path $programs $product
$nsisStartLnk = Join-Path $programs "$product.lnk"
$hookLog = Join-Path $env:TEMP 'BirdoVPN-msi-era-uninstall.log' # nsis-hooks.nsh BirdoRemoveMsiEraEntry
$stateKey = 'HKLM:\SOFTWARE\BirdoVPN'                          # utils/protected_dir.rs STATE_KEY
$markerValue = 'LegacyUpgradePending'                         # nsis-hooks.nsh BIRDO_LEGACY_UPGRADE_VALUE
function Get-LegacyMarker {
    $p = Get-ItemProperty -LiteralPath $stateKey -Name $markerValue -ErrorAction SilentlyContinue
    if ($p) { return $p.$markerValue }
    return $null
}
# R1: after an upgrade of a pre-#287 install the marker is there, as DWORD 1.
function Assert-LegacyMarker([string]$when) {
    Step "R1: the legacy-upgrade marker is set ($when)"
    $m = Get-LegacyMarker
    if ($m -ne 1) { Fail "$stateKey $markerValue is '$m' $when, expected 1: the app's first start would not migrate the settings this install left" }
    Write-Host "   $stateKey $markerValue = $m"
}
function Assert-NoLegacyMarker([string]$when) {
    $m = Get-LegacyMarker
    if ($null -ne $m) { Fail "$stateKey $markerValue = $m ${when}: an unconsumed marker outlived the install" }
    Write-Host "   $stateKey $markerValue absent ($when)"
}
$waitValue = 'LastInstallWait'                                # nsis-hooks.nsh BIRDO_INSTALL_WAIT_VALUE
function Get-InstallWait {
    $p = Get-ItemProperty -LiteralPath $stateKey -Name $waitValue -ErrorAction SilentlyContinue
    if ($p) { return $p.$waitValue }
    return $null
}
$failedValue = 'UpdateFailed'                                 # nsis-hooks.nsh BIRDO_UPDATE_FAILED_VALUE
function Get-FailedUpdateNote {
    $p = Get-ItemProperty -LiteralPath $stateKey -Name $failedValue -ErrorAction SilentlyContinue
    if ($p) { return $p.$failedValue }
    return $null
}
$leftValue = 'OldVersionLeft'                                 # nsis-hooks.nsh BIRDO_OLD_VERSION_LEFT_VALUE
$noticeValue = 'OldVersionLeftNotice'                         # nsis-hooks.nsh BIRDO_OLD_VERSION_NOTICE_VALUE
function Get-StateValue([string]$name) {
    $p = Get-ItemProperty -LiteralPath $stateKey -Name $name -ErrorAction SilentlyContinue
    if ($p) { return $p.$name }
    return $null
}
$work = Join-Path $env:RUNNER_TEMP 'msi-era'
New-Item -ItemType Directory -Force -Path $work | Out-Null

Add-Type -Namespace BirdoCi -Name Msi -MemberDefinition @'
[DllImport("msi.dll", CharSet = CharSet.Unicode)]
public static extern int MsiQueryProductStateW(string product);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
public static extern uint GetLongPathNameW(string shortPath, System.Text.StringBuilder longPath, uint size);
'@

# Get-FileHolder (who has a file open), and the watcher of the short hold (MR-3224).
. (Join-Path $PSScriptRoot 'install-wait-watch.ps1')
function Get-ProductState([string]$code) { return [BirdoCi.Msi]::MsiQueryProductStateW($code) } # 5 installed, -1 unknown
function Get-LongPath([string]$path) {
    $sb = New-Object System.Text.StringBuilder 1024
    if ([BirdoCi.Msi]::GetLongPathNameW($path, $sb, 1024) -gt 0) { return $sb.ToString() }
    return $path
}

# One value from the MSI's Property table, read without installing anything.
function Get-MsiProperty([string]$path, [string]$name) {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($path, [int]0))
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$name'"))
    $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
    $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    $value = if ($null -ne $rec) { $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @([int]1)) } else { $null }
    $null = $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
    $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    return $value
}

# Every Apps & features entry that calls itself BirdoVPN or Birdo VPN.
function Get-BirdoEntries {
    @(Get-ChildItem -LiteralPath $uninstRoot | ForEach-Object {
            $p = Get-ItemProperty -LiteralPath $_.PSPath
            $dn = $p.PSObject.Properties['DisplayName']
            if ($dn -and ($dn.Value -ceq $product -or $dn.Value -ceq $msiEraPublisher)) {
                $get = { param($n) $v = $p.PSObject.Properties[$n]; if ($v) { "$($v.Value)" } else { '' } }
                [pscustomobject]@{
                    Key              = $_.PSChildName
                    DisplayName      = & $get 'DisplayName'
                    Publisher        = & $get 'Publisher'
                    DisplayVersion   = & $get 'DisplayVersion'
                    WindowsInstaller = & $get 'WindowsInstaller'
                    UninstallString  = & $get 'UninstallString'
                    InstallLocation  = & $get 'InstallLocation'
                }
            }
        })
}
function Show-Entries([string]$title) {
    Write-Host "   Apps & features, $title`:"
    Get-BirdoEntries | ForEach-Object {
        Write-Host ('     {0}  "{1}" / "{2}" {3} WindowsInstaller={4} Uninstall: {5}' -f $_.Key, $_.DisplayName, $_.Publisher, $_.DisplayVersion, $_.WindowsInstaller, $_.UninstallString)
    }
}
# Ours and the MSI era's: the entries the closure counts.
function Get-ProductEntries {
    @(Get-BirdoEntries | Where-Object { $_.DisplayName -ceq $product -and ($_.Publisher -ceq $publisher -or $_.Publisher -ceq $msiEraPublisher) })
}
function Get-KeySnapshot([string]$key) {
    $p = Get-ItemProperty -LiteralPath $key
    return (@($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) | Sort-Object) -join '; '
}

function Assert-Clean([string]$when) {
    Step "no BirdoVPN on the runner ($when)"
    # Not HKLM\SOFTWARE\<publisher>\<product>: a silent uninstall keeps that
    # record of the folder (the template drops it only with "Delete the
    # application data"), and nsis-install-smoke.ps1 has just run one.
    $traces = @($instDir, $nsisKey, 'HKLM:\SOFTWARE\Birdo VPN', $desktopLnk, $msiStartFolder, $nsisStartLnk) +
        @($schemes | ForEach-Object { "HKLM:\SOFTWARE\Classes\$_" })
    foreach ($t in $traces) {
        if (Test-Path -LiteralPath $t) { Fail "$t exists ($when)" }
    }
    $left = @(Get-BirdoEntries)
    if ($left.Count -ne 0) { Show-Entries $when; Fail "$($left.Count) BirdoVPN Apps & features entries exist ($when)" }
    $installDir = (Get-ItemProperty -LiteralPath $hkcuRecord -ErrorAction SilentlyContinue).InstallDir
    if ($installDir) { Fail "$hkcuRecord InstallDir is still '$installDir' ($when): the MSI's record" }
}

# $from: the MSI to install from (MR-3065, phase H, installs a copy it then deletes).
function Install-MsiEra([string]$code, [string]$from = $Msi) {
    Step "install the MSI-era MSI: msiexec /i $(Split-Path -Leaf $from) /qn"
    $log = Join-Path $work 'msi-install.log'
    $rc = Invoke-Bounded $msiexec @('/i', "`"$from`"", '/qn', '/norestart', '/l*v', "`"$log`"") 'msiexec /i'
    if ($rc -ne 0) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 40 | ForEach-Object { Write-Host "   | $_" } }
        Fail "msiexec /i exited $rc"
    }
    if ((Get-ProductState $code) -ne 5) { Fail "Windows Installer does not report $code as installed (state $(Get-ProductState $code))" }
    $e = @(Get-BirdoEntries | Where-Object { $_.Key -eq $code })
    if ($e.Count -ne 1) { Show-Entries 'after msiexec /i'; Fail "no Apps & features entry $code" }
    $e = $e[0]
    $want = [ordered]@{ DisplayName = $product; Publisher = $msiEraPublisher; WindowsInstaller = '1' }
    foreach ($k in $want.Keys) { if ($e.$k -cne $want[$k]) { Fail "the MSI's entry has $k '$($e.$k)', expected '$($want[$k])'" } }
    if ($e.UninstallString -notmatch '(?i)^msiexec\.exe /x\{') { Fail "the MSI's UninstallString is '$($e.UninstallString)'" }
    if ((Get-LongPath $e.InstallLocation.TrimEnd('\')) -ne $instDir) { Fail "the MSI installed into '$($e.InstallLocation)', not $instDir" }
    # What it shares with this installer: the exe's path, birdo://, the
    # desktop shortcut. Plus what only it has.
    foreach ($f in @($exe, $msiUninstallLnk, $desktopLnk, (Join-Path $msiStartFolder "$product.lnk"))) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "the MSI did not install $f" }
    }
    # The MSI writes the exe's SHORT path (Tauri's WiX template uses [!Path]):
    # the same file, the same key.
    foreach ($s in $schemes) {
        $cmd = Get-DefaultValue "HKLM:\SOFTWARE\Classes\$s\shell\open\command"
        if ($cmd -notmatch '^"([^"]+)" "%1"$' -or (Get-LongPath $Matches[1]) -ne $exe) { Fail "after the MSI, ${s}:// opens '$cmd'" }
        Write-Host "   ${s}:// -> $cmd (the MSI's short path for $exe)"
    }
    $rec = (Get-ItemProperty -LiteralPath $hkcuRecord -ErrorAction SilentlyContinue).InstallDir
    if (-not $rec -or (Get-LongPath $rec.TrimEnd('\')) -ne $instDir) { Fail "$hkcuRecord InstallDir is '$rec'" }
    Write-Host "   $code  ""$($e.DisplayName)"" / ""$($e.Publisher)"" $($e.DisplayVersion) WindowsInstaller=$($e.WindowsInstaller)"
    Write-Host "   UninstallString: $($e.UninstallString); InstallLocation: $($e.InstallLocation)"
    Write-Host "   shares with this installer: $exe, birdo://, $desktopLnk; only its own: $msiUninstallLnk, $msiStartFolder\, $hkcuRecord InstallDir"
}

# MR-3027: the installed version as a failed upgrade must leave it: every file,
# every Apps & features entry. (The entries through the .NET API: phase A plants
# a key with a "/" in its name, which the registry provider cannot open.)
function Get-InstallSnapshot {
    @(Get-ChildItem -LiteralPath $instDir -Recurse -File -Force | Sort-Object FullName |
            ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName })
    $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    foreach ($name in @($root.GetSubKeyNames() | Sort-Object)) {
        $k = $root.OpenSubKey($name)
        if (@($product, $msiEraPublisher) -ccontains $k.GetValue('DisplayName')) { 'entry {0} {1}' -f $name, $k.GetValue('DisplayVersion') }
        $k.Close()
    }
    $root.Close()
}
# What a failed upgrade changed, and whether the old version still starts.
# Nothing returned: it is as it was. (--reconcile-and-exit starts the exe and
# is a no-op on a runner, see the header.)
function Get-UpgradeDamage([string[]]$before) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return "$exe is gone" }
    Compare-Object -ReferenceObject $before -DifferenceObject @(Get-InstallSnapshot) |
        ForEach-Object { '{0} {1}' -f $(if ($_.SideIndicator -eq '<=') { 'was:' } else { 'now:' }), $_.InputObject }
    $rc = Invoke-Bounded $exe @('--reconcile-and-exit') 'the old version (--reconcile-and-exit)'
    if ($rc -ne 0) { "the old version exited $rc" }
}

# Runs this build's installer over what is installed. Returns its exit code,
# how long it took, and what it left in LastInstallWait.
function Start-Upgrade([string[]]$arguments) {
    if (Test-Path -LiteralPath $hookLog) { Remove-Item -LiteralPath $hookLog -Force }
    Remove-ItemProperty -LiteralPath $stateKey -Name $waitValue -ErrorAction SilentlyContinue
    Step "this build: $(Split-Path -Leaf $Installer) $($arguments -join ' ')"
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $rc = Invoke-Bounded $Installer $arguments 'the installer'
    [pscustomobject]@{ ExitCode = $rc; Seconds = $clock.Elapsed.TotalSeconds; Wait = Get-InstallWait }
}

function Invoke-Upgrade([string[]]$arguments) {
    $before = @(Get-InstallSnapshot)
    $run = Start-Upgrade $arguments
    if ($run.ExitCode -ne 0) {
        # MR-3027: upgrades stopped here now and then with exit code 2, and the
        # log said neither why nor what was left. Asked first: who has the exe.
        $holder = Get-FileHolder $exe
        Write-Host ('   the installer stopped after {0:N1} s' -f $run.Seconds)
        Write-Host "   open now in: $($holder.Text)"
        Write-Host "   $waitValue`: $(if ($run.Wait) { $run.Wait } else { 'not set (it did not wait)' })"
        $damage = @(Get-UpgradeDamage $before)
        $damage | ForEach-Object { Write-Host "   $_" }
        Fail ("the installer exited {0}; the old version {1}" -f $run.ExitCode, $(if ($damage.Count -eq 0) { 'is intact and starts' } else { 'is NOT intact (above)' }))
    }
    # Nothing here holds the exe, so a wait means that a program on the runner did.
    if ($run.Wait) { Write-Host "::notice::nsis-msi-era-upgrade: the installer had to wait (MR-3027): $($run.Wait)" }
}

function Assert-Upgraded([string]$code) {
    Step 'the MSI is gone, before our files were laid down'
    $state = Get-ProductState $code
    if ($state -ne -1) { Fail "Windows Installer still knows $code (state $state): the installer did not uninstall the MSI" }
    if (Test-Path -LiteralPath "$uninstRoot\$code") { Fail "the MSI's Apps & features entry $code is still there" }
    if (-not (Test-Path -LiteralPath $hookLog -PathType Leaf)) { Fail "no $hookLog`: NSIS_HOOK_PREINSTALL never ran msiexec /x" }
    $done = @(Select-String -LiteralPath $hookLog -Pattern 'Removal success or error status: (\d+)' | ForEach-Object { $_.Matches[0].Groups[1].Value })
    if ($done.Count -eq 0 -or @($done | Where-Object { $_ -ne '0' }).Count -ne 0) {
        Get-Content -LiteralPath $hookLog -Tail 40 | ForEach-Object { Write-Host "   | $_" }
        Fail "the hook's msiexec log reports removal status [$($done -join ',')], expected 0"
    }
    Select-String -LiteralPath $hookLog -SimpleMatch -Pattern 'Removal success or error status' | ForEach-Object { Write-Host "   | $($_.Line.Trim())" }
    foreach ($f in @($exe, $uninstaller, (Join-Path $instDir 'resources\xray.exe'), (Join-Path $instDir 'resources\wintun.dll'))) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "missing after the upgrade: $f (the MSI's uninstall ran after the files were laid down?)" }
    }
    if (Test-Path -LiteralPath $msiUninstallLnk) { Fail "$msiUninstallLnk (msiexec /x) is still there" }
    if (Test-Path -LiteralPath $msiStartFolder) { Fail "the MSI's Start-menu folder $msiStartFolder is still there" }
    $rec = (Get-ItemProperty -LiteralPath $hkcuRecord -ErrorAction SilentlyContinue).InstallDir
    if ($rec) { Fail "$hkcuRecord InstallDir is still '$rec'" }

    Step 'exactly one BirdoVPN entry: ours'
    Show-Entries 'after the upgrade'
    $mine = @(Get-ProductEntries)
    if ($mine.Count -ne 1) { Fail "$($mine.Count) BirdoVPN entries (want 1)" }
    $e = $mine[0]
    if ($e.Key -ne $product -or $e.Publisher -cne $publisher -or $e.DisplayVersion -ne $version) {
        Fail "the one entry is $($e.Key) ""$($e.Publisher)"" $($e.DisplayVersion), expected $product ""$publisher"" $version"
    }

    Step 'what the MSI took with it is back'
    foreach ($s in $schemes) {
        $cmd = Get-DefaultValue "HKLM:\SOFTWARE\Classes\$s\shell\open\command"
        if ($cmd -ne "`"$exe`" `"%1`"") { Fail "${s}:// opens '$cmd', expected the installed exe" }
        Write-Host "   ${s}:// -> $cmd"
    }
    foreach ($l in @($desktopLnk, $nsisStartLnk)) {
        if (-not (Test-Path -LiteralPath $l -PathType Leaf)) { Fail "no $l after the upgrade" }
        Write-Host "   $l"
    }

    Step "the leftover uninstall can no longer delete our files: msiexec /x $code /qn"
    $rc = Invoke-Bounded $msiexec @('/x', $code, '/qn', '/norestart') 'msiexec /x'
    if ($rc -ne 1605) { Fail "msiexec /x $code exited $rc, expected 1605 (ERROR_UNKNOWN_PRODUCT)" }
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "$exe is gone after msiexec /x" }
    if (@(Get-ProductEntries).Count -ne 1) { Fail 'the entry count changed after msiexec /x' }
    Write-Host "   msiexec /x $code -> 1605; $exe still there"
}

# The uninstaller re-runs itself from a copy, and the wait in
# Invoke-OurUninstall finds that copy by its process name: Un.exe from NSIS
# 3.11 on (Tauri's NSIS is 3.13), Un_A.exe before that, Au_.exe in NSIS 2.
# The same pattern as nsis-install-smoke.ps1's (MR-2606, #491).
$copyPattern = '^(Un|Un_[A-Z]|Au_)$'
# The copy is also found by WHERE it runs from, %TEMP%\~nsuN.tmp\, and every
# copy found that way must have a name $copyPattern matches. A copy the
# pattern does not match is one the wait cannot see, so a renamed copy fails
# here instead. Win32_Process, not Get-Process: its ExecutablePath is just
# empty for a process this script may not open.
$copyPathPattern = '\\~nsu[^\\]*\.tmp\\[^\\]+$'
$script:copiesSeen = 0
function Get-UninstallerCopy {
    @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, Name, ExecutablePath |
            Where-Object { $_.ExecutablePath -match $copyPathPattern })
}
function Assert-CopyNameMatched {
    $found = @(Get-UninstallerCopy)
    foreach ($c in $found) {
        Write-Host ('   uninstaller copy running: {0} (pid {1}) from {2}' -f $c.Name, $c.ProcessId, (Split-Path -Leaf (Split-Path -Parent $c.ExecutablePath)))
        if ([IO.Path]::GetFileNameWithoutExtension($c.Name) -notmatch $copyPattern) {
            Fail "the uninstaller copy $($c.Name) is not matched by $copyPattern`: the wait for the uninstall cannot see it"
        }
    }
    $script:copiesSeen += $found.Count
}

function Show-UninstallState {
    Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -match $copyPattern -or $_.ProcessName -eq 'schtasks' -or $_.ProcessName -eq $MainBinaryName } |
        ForEach-Object { Write-Host ('   still running: {0} (pid {1})' -f $_.ProcessName, $_.Id) }
    foreach ($k in @($exe, $uninstaller, $nsisKey, $mirrorKey)) {
        Write-Host ('   {0}: {1}' -f $k, $(if (Test-Path -LiteralPath $k) { 'still there' } else { 'gone' }))
    }
}

function Invoke-OurUninstall {
    Step "our silent uninstall: $uninstaller /S"
    # No copy may be running yet, or the one found below might not be ours.
    # This is also the run's first CIM query, the slow one, made before the
    # copy starts rather than while it runs.
    $already = @(Get-UninstallerCopy)
    if ($already.Count -ne 0) { Fail "an uninstaller copy is already running: $(($already | ForEach-Object { '{0} (pid {1})' -f $_.Name, $_.ProcessId }) -join ', ')" }
    $started = [DateTime]::UtcNow
    $rc = Invoke-Bounded $uninstaller @('/S') 'the uninstaller'
    if ($rc -ne 0) { Fail "the uninstaller exited $rc" }
    # That process only started the copy, which does the uninstall.
    $copies = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $copyPattern })
    Write-Host ('   uninstaller copies running: {0} {1}' -f $copies.Count, (($copies | ForEach-Object { '{0}.exe (pid {1})' -f $_.ProcessName, $_.Id }) -join ', '))
    Assert-CopyNameMatched
    # Wait for the copy to END, as nsis-install-smoke.ps1 does (MR-2606), not
    # for side effects that a partial run shows too, within $TimeoutSec. A copy
    # still running then is a failure in its own right, and what is still there
    # says where it stopped.
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    foreach ($c in $copies) {
        $left = [int][Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if (-not $c.WaitForExit($left)) {
            Show-UninstallState
            Fail "the uninstaller ($($c.ProcessName).exe) did not finish within $TimeoutSec s"
        }
    }
    # Backstop, for a copy that had already ended before it was looked for:
    # the template drops the entry after RMDir "$INSTDIR", and
    # NSIS_HOOK_POSTUNINSTALL drops the mirror key as its last act.
    while (((Test-Path -LiteralPath $nsisKey) -or (Test-Path -LiteralPath $mirrorKey)) -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
    }
    Write-Host ('   the wait ended {0:N1} s after the uninstaller started ({1} copy waited for)' -f ([DateTime]::UtcNow - $started).TotalSeconds, $copies.Count)
    if (Test-Path -LiteralPath $nsisKey) { Fail "$nsisKey is still there after our uninstall" }
    if (Test-Path -LiteralPath $mirrorKey) { Fail "$mirrorKey is still there: NSIS_HOOK_POSTUNINSTALL did not finish" }
    if (Test-Path -LiteralPath $instDir) {
        Get-ChildItem -LiteralPath $instDir -Recurse -Force | ForEach-Object { Write-Host "   left: $($_.FullName)" }
        Fail "$instDir is still there after our uninstall"
    }
}

# -- the MSI ------------------------------------------------------------------
Step "the MSI-era MSI: $Msi"
$props = [ordered]@{}
foreach ($n in @('ProductName', 'Manufacturer', 'ProductVersion', 'ProductCode', 'UpgradeCode', 'ALLUSERS')) {
    $props[$n] = Get-MsiProperty $Msi $n
    Write-Host "   $n = $($props[$n])"
}
if ($props.ProductName -cne $product) { Fail "ProductName '$($props.ProductName)', expected '$product'" }
if ($props.Manufacturer -cne $msiEraPublisher) { Fail "Manufacturer '$($props.Manufacturer)', expected '$msiEraPublisher'" }
if ($props.UpgradeCode -ne $msiEraUpgradeCode) { Fail "UpgradeCode $($props.UpgradeCode), expected the MSI era's $msiEraUpgradeCode" }
if ($props.ALLUSERS -ne '1') { Fail "ALLUSERS '$($props.ALLUSERS)': the MSI era's MSIs were per-machine" }
$code = $props.ProductCode
if ($code -notmatch '^\{[0-9A-F-]{36}\}$') { Fail "ProductCode '$code'" }

# -- phase A ------------------------------------------------------------------
Write-Host ''
Write-Host '== Phase A: MSI-era install (+ planted entries) -> this build, silent'
Assert-Clean 'before phase A'
Install-MsiEra $code

Step 'plant: a leftover MSI-era entry, and two entries that are not ours to touch'
$stub = Join-Path $work 'uninstall-stub.cmd'
Set-Content -LiteralPath $stub -Encoding ascii -Value "@echo off`r`necho ran %* > `"$work\stub-ran-%1.txt`"`r`n"
$planted = [ordered]@{
    leftover = @{ Key = '{0E1D2C3B-4A59-4687-9A6B-1C2D3E4F5A6B}'; DisplayName = $product; Publisher = $msiEraPublisher } # Windows Installer: unknown
    other    = @{ Key = '{1F2E3D4C-5B6A-4798-8B7C-2D3E4F5A6B7C}'; DisplayName = $product; Publisher = 'Someone Else' }
    v100     = @{ Key = '{2A3B4C5D-6E7F-4809-9C8D-3E4F5A6B7C8D}'; DisplayName = $msiEraPublisher; Publisher = $msiEraPublisher } # the 1.0.0 product
}
foreach ($name in $planted.Keys) {
    $p = $planted[$name]
    if ((Get-ProductState $p.Key) -ne -1) { Fail "$($p.Key) is a product Windows Installer knows: pick another GUID" }
    $k = New-Item -Path "$uninstRoot\$($p.Key)" -Force
    New-ItemProperty -LiteralPath $k.PSPath -Name DisplayName -Value $p.DisplayName | Out-Null
    New-ItemProperty -LiteralPath $k.PSPath -Name Publisher -Value $p.Publisher | Out-Null
    New-ItemProperty -LiteralPath $k.PSPath -Name DisplayVersion -Value '1.4.20' | Out-Null
    New-ItemProperty -LiteralPath $k.PSPath -Name WindowsInstaller -PropertyType DWord -Value 1 | Out-Null
    New-ItemProperty -LiteralPath $k.PSPath -Name UninstallString -Value "`"$stub`" $name" | Out-Null
}
$untouched = @{}
foreach ($name in @('other', 'v100')) { $untouched[$name] = Get-KeySnapshot "$uninstRoot\$($planted[$name].Key)" }
Show-Entries 'before the upgrade'
Assert-NoLegacyMarker 'before phase A'

Invoke-Upgrade @('/S')
Assert-Upgraded $code
Assert-LegacyMarker 'after the silent upgrade over the MSI-era install'

Step 'the planted entries: the leftover deleted, the others untouched, the stub never run'
if (Test-Path -LiteralPath "$uninstRoot\$($planted.leftover.Key)") { Fail "the leftover MSI-era entry $($planted.leftover.Key) is still there" }
foreach ($name in $untouched.Keys) {
    $key = "$uninstRoot\$($planted[$name].Key)"
    if (-not (Test-Path -LiteralPath $key)) { Fail "the $name entry $($planted[$name].Key) was deleted: it is not ours" }
    if ((Get-KeySnapshot $key) -ne $untouched[$name]) { Fail "the $name entry $($planted[$name].Key) was changed" }
}
$ran = @(Get-ChildItem -LiteralPath $work -Filter 'stub-ran-*.txt')
if ($ran.Count -ne 0) { Fail "an entry's UninstallString ran: $($ran.Name -join ', ')" }
Write-Host "   leftover $($planted.leftover.Key) deleted; other and 1.0.0 entries unchanged; stub never ran"

# A key that has a {GUID}'s length and braces but is no GUID, with every
# other MSI-era mark. Before IIDFromString, it passed the shape check:
#   - where MsiQueryProductStateW answers -2 (INVALIDARG), it reached
#     `msiexec /x` unquoted, able to pass arguments or leave a silent install
#     on msiexec's usage dialog;
#   - where it answers -1, as it does on the runner (printed below), it was
#     deleted as a "leftover".
# Now nothing matches it, so both checks hold: the hook's msiexec log never
# appears, and the entry is byte-for-byte unchanged. Planted with the .NET
# API, because the provider would split the "/" into a sub-key. Checked on
# their own, with the MSI already gone, by running this build over itself.
Step 'a 38-character key that is not a GUID never reaches msiexec'
$hklm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$uninstPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
function Get-RawSnapshot([string]$name) {
    $k = $hklm64.OpenSubKey("$uninstPath\$name")
    if ($null -eq $k) { return $null }
    try { return (@($k.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($k.GetValue($_))" }) -join '; ') } finally { $k.Close() }
}
$malformed = @('{BIRDOVPN-NOTA-GUID-0000-000000000000}', '{00000000-0000-0000-0000-00000000 /qb}')
$rawBefore = @{}
foreach ($m in $malformed) {
    if ($m.Length -ne 38) { Fail "test bug: '$m' has $($m.Length) characters, not 38" }
    $k = $hklm64.CreateSubKey("$uninstPath\$m")
    $k.SetValue('DisplayName', $product)
    $k.SetValue('Publisher', $msiEraPublisher)
    $k.SetValue('DisplayVersion', '1.4.20')
    $k.SetValue('WindowsInstaller', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
    $k.SetValue('UninstallString', "`"$stub`" malformed")
    $k.Close()
    $rawBefore[$m] = Get-RawSnapshot $m
    Write-Host "   planted $m (Windows Installer state $(Get-ProductState $m))"
}
Invoke-Upgrade @('/S')
if (Test-Path -LiteralPath $hookLog) {
    Get-Content -LiteralPath $hookLog -Tail 20 | ForEach-Object { Write-Host "   | $_" }
    Fail "msiexec ran for a key that is not a GUID ($hookLog exists)"
}
foreach ($m in $malformed) {
    if ((Get-RawSnapshot $m) -ne $rawBefore[$m]) { Fail "the entry '$m' was changed or deleted" }
    $hklm64.DeleteSubKeyTree("$uninstPath\$m")
}
$ran = @(Get-ChildItem -LiteralPath $work -Filter 'stub-ran-*.txt')
if ($ran.Count -ne 0) { Fail "an entry's UninstallString ran: $($ran.Name -join ', ')" }
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "$exe is missing after the re-run" }
Write-Host "   no msiexec log, both entries untouched, stub never ran"

Invoke-OurUninstall
Assert-NoLegacyMarker 'after our uninstall (phase A)'
foreach ($name in $untouched.Keys) { Remove-Item -LiteralPath "$uninstRoot\$($planted[$name].Key)" -Recurse -Force }

# -- phase B ------------------------------------------------------------------
Write-Host ''
Write-Host '== Phase B: MSI-era install + v1.4.46 over it -> this build as the in-app updater runs it'
Assert-Clean 'before phase B'
Install-MsiEra $code

Step "v1.4.46 over it, silently: $(Split-Path -Leaf $Previous) /S"
$rc = Invoke-Bounded $Previous @('/S') 'the v1.4.46 installer'
if ($rc -ne 0) { Fail "the v1.4.46 installer exited $rc" }
Show-Entries 'after v1.4.46'
$both = @(Get-ProductEntries)
if ($both.Count -ne 2 -or (Get-ProductState $code) -ne 5) {
    Fail "expected v1.4.46 to leave the MSI installed beside it, two entries (WIN2-012 as shipped); found $($both.Count), MSI state $(Get-ProductState $code)"
}
Write-Host '   two entries and the MSI still installed: WIN2-012 as v1.4.46 ships it'

# The in-app updater's arguments (tauri-plugin-updater: /P /R /UPDATE /ARGS),
# without /R and /ARGS, which only relaunch the app.
Invoke-Upgrade @('/P', '/UPDATE')
Assert-Upgraded $code
Assert-LegacyMarker 'after the in-app-update upgrade over v1.4.46 (passive: read in the GUI init)'

Invoke-OurUninstall
Assert-NoLegacyMarker 'after our uninstall (phase B)'
Assert-Clean 'after phase B'

# -- phase C ------------------------------------------------------------------
Write-Host ''
Write-Host '== Phase C: v1.4.46 alone -> this build, silent (the ordinary upgrade from before #287)'
Step "v1.4.46, silently: $(Split-Path -Leaf $Previous) /S"
$rc = Invoke-Bounded $Previous @('/S') 'the v1.4.46 installer'
if ($rc -ne 0) { Fail "the v1.4.46 installer exited $rc" }
$prior = @(Get-ProductEntries)
if ($prior.Count -ne 1 -or $prior[0].DisplayVersion -ne '1.4.46') { Show-Entries 'after v1.4.46'; Fail 'expected one v1.4.46 entry' }
Assert-NoLegacyMarker 'after installing v1.4.46'
Invoke-Upgrade @('/S')
if (@(Get-ProductEntries)[0].DisplayVersion -ne $version) { Show-Entries 'after the upgrade'; Fail "the entry does not say $version after the upgrade" }
Assert-LegacyMarker 'after the silent upgrade over v1.4.46 (read in NSIS_HOOK_PREINSTALL)'
# D6c LOW: the uninstaller's --reconcile-and-exit must NOT consume the marker
# (it used to), so running it now leaves the marker in place — which is what
# makes the POSTUNINSTALL DeleteRegValue check below non-vacuous.
Step 'D6c LOW: --reconcile-and-exit does not consume the legacy-upgrade marker'
$exeC = Join-Path $instDir "$MainBinaryName.exe"
$rc = Invoke-Bounded $exeC @('--reconcile-and-exit') 'the installed exe (--reconcile-and-exit)'
if ($rc -ne 0) { Fail "$exeC --reconcile-and-exit exited $rc" }
Assert-LegacyMarker 'after --reconcile-and-exit (it must not consume the marker)'
Invoke-OurUninstall
# The marker was present right above, and reconcile did not take it, so its
# absence now proves NSIS_HOOK_POSTUNINSTALL's DeleteRegValue ran.
Assert-NoLegacyMarker 'after our uninstall (phase C): POSTUNINSTALL deleted an unconsumed marker'
Assert-Clean 'after phase C'

# -- phase D ------------------------------------------------------------------
# D6c MEDIUM: an upgrade from a POST-#287 build (here, the same version over
# itself) writes NO marker — only a pre-#287 install (version <= the floor, or
# MSI-era) does. A build from main is >= 1.4.48, so a reinstall never re-opens
# the legacy-trust window.
Write-Host ''
Write-Host '== Phase D: this build, then this build again (same version) -> no marker'
Assert-Clean 'before phase D'
Step "install this build, silently: $(Split-Path -Leaf $Installer) /S"
$rc = Invoke-Bounded $Installer @('/S') 'this build (first install)'
if ($rc -ne 0) { Fail "the installer exited $rc" }
Assert-NoLegacyMarker 'after a fresh install of this build'
Invoke-Upgrade @('/S')
if (@(Get-ProductEntries)[0].DisplayVersion -ne $version) { Show-Entries 'after the same-version reinstall'; Fail "the entry does not say $version" }
Assert-NoLegacyMarker 'after reinstalling the same post-#287 version (no window re-opened)'
Invoke-OurUninstall
Assert-Clean 'after phase D'

# -- phases E and F -----------------------------------------------------------
# MR-3027. The holder is a process that has the exe open and that this
# installer may not close, which is how Restart Manager describes the programs
# the hook waits for. It ends by itself, after a time of its own.
$holderScript = Join-Path $work 'mr3027-holder.ps1'
Set-Content -LiteralPath $holderScript -Value @'
param([string]$Path, [int]$Seconds, [string]$Ready, [int]$ChangeAfter, [string]$Change, [int]$RetakeSec, [string]$StateKey, [int]$Closable)
$ErrorActionPreference = 'Stop'
Add-Type -Namespace BirdoCi -Name Holder -MemberDefinition '[DllImport("advapi32.dll", SetLastError = true)] public static extern bool SetKernelObjectSecurity(IntPtr handle, int info, byte[] descriptor);'
$sd = [System.Security.AccessControl.RawSecurityDescriptor]::new('D:(D;;0x1;;;WD)(A;;0x1fffff;;;WD)')
$bytes = [byte[]]::new($sd.BinaryLength)
$sd.GetBinaryForm($bytes, 0)
$me = [System.Diagnostics.Process]::GetCurrentProcess()
if (-not $Closable -and -not [BirdoCi.Holder]::SetKernelObjectSecurity($me.Handle, 4, $bytes)) { throw "SetKernelObjectSecurity: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
if ($RetakeSec) {
    # Swap: lets the file go, waits until a value in the key changes, and opens the
    # file again at once. The watch starts before the file is free, and everything
    # has run once before it counts, so that nothing is left to load by then.
    Add-Type -TypeDefinition @"
using System; using System.ComponentModel; using System.IO; using System.Runtime.InteropServices; using System.Threading;
public static class BirdoRetake {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyExW(IntPtr root, string path, int options, int access, out IntPtr key);
    [DllImport("advapi32.dll")] static extern int RegNotifyChangeKeyValue(IntPtr key, bool subtree, int filter, IntPtr changed, bool async);
    static FileStream Open(string path) { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
    public static FileStream Swap(FileStream file, string path, string stateKey, int timeoutMs) {
        IntPtr key;                                           // HKLM, KEY_NOTIFY | KEY_WOW64_64KEY
        int rc = RegOpenKeyExW((IntPtr)unchecked((int)0x80000002), stateKey, 0, 0x0110, out key);
        if (rc != 0) throw new Win32Exception(rc);
        Thread.CurrentThread.Priority = ThreadPriority.Highest;
        using (var changed = new ManualResetEvent(false)) {
            changed.WaitOne(0);                               // 4: REG_NOTIFY_CHANGE_LAST_SET
            rc = RegNotifyChangeKeyValue(key, false, 4, changed.SafeWaitHandle.DangerousGetHandle(), true);
            if (rc != 0) throw new Win32Exception(rc);
            Open(path).Dispose();
            file.Dispose();
            if (!changed.WaitOne(timeoutMs)) throw new TimeoutException("nothing changed in " + stateKey);
            return Open(path);
        }
    }
}
"@
}
$file = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
Set-Content -LiteralPath $Ready -Value $PID
if ($RetakeSec) {
    Start-Sleep -Seconds $Seconds
    $file = [BirdoRetake]::Swap($file, $Path, $StateKey, 60000)
    Start-Sleep -Seconds $RetakeSec
    $file.Dispose()
    exit 0
}
if ($ChangeAfter) {
    Start-Sleep -Seconds $ChangeAfter
    [System.IO.File]::SetLastWriteTimeUtc($Change, [DateTime]::UtcNow)
}
Start-Sleep -Seconds ($Seconds - $ChangeAfter)
$file.Dispose()
'@
$script:exeHolder = $null
# $changeAfter: give $change a new time after so many seconds (0: never).
# $retakeSec: after $seconds, let the exe go, open it again as soon as the installer
# has written into $stateKey, and keep it for so many seconds (0: do not).
# $closable: leave out what keeps the installer from closing it.
function Start-ExeHolder([int]$seconds, [int]$changeAfter = 0, [string]$change = $exe, [int]$retakeSec = 0, [switch]$closable) {
    $ready = Join-Path $work 'mr3027-ready.txt'
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-File', "`"$holderScript`"", '-Path', "`"$exe`"", '-Seconds', "$seconds", '-Ready', "`"$ready`"", '-ChangeAfter', "$changeAfter", '-Change', "`"$change`"", '-RetakeSec', "$retakeSec", '-StateKey', "`"$($stateKey -replace '^HKLM:\\')`"", '-Closable', "$([int][bool]$closable)")
    # Opened before the process refuses to be closed: Stop-ExeHolder needs it.
    $null = $p.Handle
    $script:exeHolder = $p
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while (-not (Test-Path -LiteralPath $ready) -and -not $p.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path -LiteralPath $ready)) { Fail 'the process that should hold the exe did not start' }
    # The model must hold on this runner before anything relies on it. Without
    # the debug privilege, as the installer will ask.
    Disable-DebugPrivilege
    $holder = Get-FileHolder $exe
    Write-Host "   the exe is open in: $($holder.Text), for $seconds s"
    if ($closable) {
        if (($holder.Reasons -band 15) -or @($holder.Names -match "\(pid $($p.Id)\)$").Count -ne 1) { Fail 'Restart Manager does not report the holder as a program that the installer may close: this runner cannot model it' }
        return $p
    }
    if (-not ($holder.Reasons -band 1) -or @($holder.Names -match "\(pid $($p.Id)\)$").Count -ne 1) { Fail 'Restart Manager does not report the holder as a program that the installer may not close: this runner cannot model a held exe' }
    return $p
}
# Ends the holder now, if it still runs. Also on every failure (Test-HeldExe).
function Stop-ExeHolder {
    $p = $script:exeHolder
    $script:exeHolder = $null
    if ($null -eq $p -or $p.HasExited) { return }
    try { $p.Kill() } catch { Write-Host "   could not stop the process that holds the exe (it ends by itself): $_" }
    if (-not $p.WaitForExit(($LongHoldSec + 30) * 1000)) { Write-Host '   the process that holds the exe did not end' }
}
# MR-3026: "BirdoVPN is running" is what the installer asks: the mutex
# "<identifier>-sim" that the single-instance plugin holds in the user's session.
# The stand-ins hold it, or have only the app's name; they end by themselves, or
# at once when the stop file is there.
Add-Type -Namespace BirdoCi -Name Desktop -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetShellWindow();'
$mutexScript = Join-Path $work 'mr3026-mutex.ps1'
Set-Content -LiteralPath $mutexScript -Encoding ascii -Value @'
param([string]$Name, [int]$Seconds, [string]$Ready, [string]$Named, [string]$Stop)
$ErrorActionPreference = 'Stop'
$other = $null
if ($Named) { $other = Start-Process -FilePath $Named -ArgumentList @('-n', "$Seconds", '127.0.0.1') -WindowStyle Hidden -PassThru }
$m = New-Object System.Threading.Mutex($true, $Name)
$line = '{0} {1}' -f $PID, (Get-Process -Id $PID).SessionId
if ($other) { $line += ' {0} {1}' -f $other.Id, (Get-Process -Id $other.Id).SessionId }
Set-Content -LiteralPath $Ready -Value $line
$until = [DateTime]::UtcNow.AddSeconds($Seconds)
while ([DateTime]::UtcNow -lt $until -and -not ($Stop -and (Test-Path -LiteralPath $Stop))) { Start-Sleep -Milliseconds 200 }
if ($other -and -not $other.HasExited) { $other.Kill() }
$m.ReleaseMutex()
$m.Dispose()
'@
# Whether this session sees the mutex. Access denied: it is there.
function Test-AppMutex {
    $m = $null
    try {
        if ([System.Threading.Mutex]::TryOpenExisting("$BundleId-sim", [ref]$m)) { $m.Dispose(); return $true }
        return $false
    } catch [System.UnauthorizedAccessException] { return $true }
}
$script:appStandIn = $null
function Start-AppStandIn([int]$seconds) {
    $ready = Join-Path $work 'mr3026-ready.txt'
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
    if (Test-AppMutex) { Fail "the mutex $BundleId-sim is there before the stand-in: this run would prove nothing" }
    $p = Start-Process -FilePath (Get-Process -Id $PID).Path -WindowStyle Hidden -PassThru -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-File', "`"$mutexScript`"", '-Name', "$BundleId-sim", '-Seconds', "$seconds", '-Ready', "`"$ready`"")
    $null = $p.Handle
    $script:appStandIn = $p
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while (-not (Test-Path -LiteralPath $ready) -and -not $p.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path -LiteralPath $ready)) { Fail 'the stand-in for a running BirdoVPN did not start' }
    if (-not (Test-AppMutex)) { Fail "this session does not see the stand-in's mutex $BundleId-sim: this runner cannot model a running BirdoVPN" }
    return $p
}
# Ends the stand-in now, if it still runs. Also on every failure (Test-HeldExe).
function Stop-AppStandIn {
    $p = $script:appStandIn
    $script:appStandIn = $null
    if ($null -eq $p -or $p.HasExited) { return }
    $p.Kill()
    $null = $p.WaitForExit(10000)
}
# Under SYSTEM, by a scheduled task: one process that holds the mutex, and
# Windows' ping under the app's name. Both run in SYSTEM's session, not in this
# job's. If they ran in this job's session they would be a running BirdoVPN
# here, and the step could not show what it is for: then it fails, it does not
# skip.
$systemTask = 'BirdoCi-RunningElsewhere'
$systemStop = Join-Path $work 'mr3026-system-stop.txt'
$script:systemPids = @()
function Start-SystemStandIns([int]$seconds) {
    $ready = Join-Path $work 'mr3026-system.txt'
    Remove-Item -LiteralPath $ready, $systemStop -Force -ErrorAction SilentlyContinue
    if (Test-AppMutex) { Fail "the mutex $BundleId-sim is there before the stand-ins: this run would prove nothing" }
    $named = Join-Path $work "system\$MainBinaryName.exe"
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $named) | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $named -Force
    $action = New-ScheduledTaskAction -Execute (Get-Process -Id $PID).Path -Argument (
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$mutexScript`" -Name `"$BundleId-sim`" -Seconds $seconds -Ready `"$ready`" -Named `"$named`" -Stop `"$systemStop`"")
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $systemTask -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $systemTask
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while (-not (Test-Path -LiteralPath $ready) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 200 }
    if (-not (Test-Path -LiteralPath $ready)) { Fail 'the stand-ins under SYSTEM did not start' }
    $f = @(-split (Get-Content -LiteralPath $ready -TotalCount 1))
    if ($f.Count -ne 4) { Fail "the stand-ins under SYSTEM wrote '$f', expected two process ids with their sessions" }
    $script:systemPids = @([int]$f[0], [int]$f[2])
    $mine = (Get-Process -Id $PID).SessionId
    Write-Host "   under SYSTEM: the mutex in session $($f[1]) (pid $($f[0])), $MainBinaryName.exe in session $($f[3]) (pid $($f[2])); this job runs in session $mine"
    if ([int]$f[1] -eq $mine -or [int]$f[3] -eq $mine) { Fail "SYSTEM runs in this job's session ($mine): this runner cannot show that BirdoVPN of another session does not count" }
    if (Test-AppMutex) { Fail "this session sees the mutex of the stand-in under SYSTEM: this runner cannot show that BirdoVPN of another session does not count" }
}
function Get-SystemStandInsLeft { return @($script:systemPids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }) }
function Test-SystemStandIns { return (Get-SystemStandInsLeft).Count -eq 2 }
# Ends both, and the task. Also on every failure (Test-HeldExe), with -Cleanup:
# then a stand-in that does not end is a warning, so the failure that brought
# the run here stays the one the job reports.
# Polled, not Wait-Process: on a hosted runner Wait-Process on these two came
# back at once while both still ran (PR #546's first run).
function Stop-SystemStandIns([switch]$Cleanup) {
    if (-not (Get-ScheduledTask -TaskName $systemTask -ErrorAction SilentlyContinue)) { return }
    Set-Content -LiteralPath $systemStop -Value 'stop'
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ((Get-SystemStandInsLeft).Count -ne 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 200 }
    Stop-ScheduledTask -TaskName $systemTask -ErrorAction SilentlyContinue
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while ((Get-SystemStandInsLeft).Count -ne 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 200 }
    $left = Get-SystemStandInsLeft
    $script:systemPids = @()
    Unregister-ScheduledTask -TaskName $systemTask -Confirm:$false
    if ($left.Count -ne 0) {
        $msg = "the stand-ins under SYSTEM did not end: pid $($left -join ', ')"
        if ($Cleanup) { Write-Host "::warning::nsis-msi-era-upgrade: $msg (while cleaning up)" } else { Fail $msg }
    }
}
# One line of LastInstallWait: the time, the next step, the wait, who, the outcome.
function Assert-InstallWait([string]$value, [string]$step, [string]$outcome, [int]$minMs) {
    if ($value -notmatch "^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC before $step`: waited (\d+) ms for [^;]+ \($outcome\)$") {
        Fail "$waitValue is '$value', expected one wait before $step that ended '$outcome'"
    }
    if ([int]$Matches[1] -lt $minMs) { Fail "the installer waited $($Matches[1]) ms, expected at least $minMs" }
    Write-Host "   $waitValue = $value"
}
# What a short hold has to leave: the line that says that the installer waited.
# Without it, what the watcher saw is printed first (MR-3224); the answer stays
# the same.
function Assert-ShortHold([string]$value, [string]$step, [string[]]$seen) {
    if (-not $value) {
        Write-Host "   no $waitValue. What the watcher saw (MR-3224), UTC:"
        if ($seen.Count -eq 0) { Write-Host '   | nothing, it did not run' }
        $seen | ForEach-Object { Write-Host "   | $_" }
    }
    Assert-InstallWait $value $step 'released' 1000
}
# MR-3026: whether the installer started the app again. Its /ARGS are
# --reconcile-and-exit here, so the app logs one line and ends: no window, no
# network (see the header).
$appLog = Join-Path $env:APPDATA 'BirdoVPN\logs\birdo.log'
function Clear-AppLog { if (Test-Path -LiteralPath $appLog) { Remove-Item -LiteralPath $appLog -Force } }
function Test-AppStarted([int]$withinSec) {
    $deadline = [DateTime]::UtcNow.AddSeconds($withinSec)
    do {
        if ((Test-Path -LiteralPath $appLog) -and (Select-String -LiteralPath $appLog -SimpleMatch -Pattern '--reconcile-and-exit done' -Quiet)) { return $true }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    return $false
}
# The second line that a failed in-app update adds to LastInstallWait, after the
# wait's: what the installer did about the app. $value: both lines.
$startedAgain = 'starting BirdoVPN gave 0 (0: started)'
function Assert-AfterFailedUpdate([string]$value, [string]$want) {
    $lines = @($value -split '; ')
    if ($lines.Count -ne 2 -or $lines[1] -notmatch '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC after the failed update: (.+)$') {
        Fail "$waitValue is '$value', expected a second line that says what the installer did after the failed update"
    }
    $did = $Matches[1]
    Write-Host "   after the failed update: $did"
    if ($did -ceq $want) { return }
    # The plugin starts the app through the desktop shell: without one it cannot.
    if ($want -ceq $startedAgain -and [BirdoCi.Desktop]::GetShellWindow() -eq [IntPtr]::Zero) {
        Fail "the installer could not start the old version again ($did), and this runner has no desktop shell: that is the runner, not the installer"
    }
    Fail "after the failed update the installer says '$did', expected '$want'"
}
# $step: what the install does next where it waits. $code: the MSI, if any.
# $inApp: the upgrade that is stopped runs as the in-app updater runs it, but
# silently (a window would wait for a click).
function Test-HeldExe([string]$step, [string]$code, [bool]$inApp) {
    $inAppArguments = @('/S', '/R', '/UPDATE', '/ARGS', '--reconcile-and-exit')
    try {
        Step "the exe held for $LongHoldSec s: the upgrade stops, and changes nothing"
        $before = @(Get-InstallSnapshot)
        if ($null -ne (Get-FailedUpdateNote)) { Fail "$stateKey $failedValue is there before the upgrade" }
        Clear-AppLog
        $p = Start-ExeHolder $LongHoldSec
        $run = Start-Upgrade $(if ($inApp) { $inAppArguments } else { @('/S') })
        $held = -not $p.HasExited
        Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
        if (-not $held) { Fail "the holder had ended before the installer did: this run proves nothing (raise -LongHoldSec)" }
        if ($run.ExitCode -ne 2) { Fail "the installer exited $($run.ExitCode) with the exe held, expected 2 (stopped by the installer)" }
        # Written only by an installer that could not close the holder.
        Assert-InstallWait ($run.Wait -split '; ')[0] $step 'still held' 30000
        $note = Get-FailedUpdateNote
        if ($inApp) {
            Assert-AfterFailedUpdate $run.Wait $startedAgain
            if (-not (Test-AppStarted 30)) { Fail "the installer did not start the old version again (no --reconcile-and-exit line in $appLog)" }
            if ($note -ne $version) { Fail "$stateKey $failedValue is '$note', expected $version" }
            Write-Host "   the installer started the old version again; $failedValue = $note"
        } else {
            if ($run.Wait -match '; ') { Fail "$waitValue is '$($run.Wait)', expected only the wait" }
            if (Test-AppStarted 5) { Fail 'the installer started the app after an administrator''s silent install' }
            if ($null -ne $note) { Fail "$stateKey $failedValue = $note after an administrator's silent install" }
            Write-Host "   not started again, and no $failedValue"
        }
        $damage = @(Get-UpgradeDamage $before)
        if ($damage.Count -ne 0) { $damage | ForEach-Object { Write-Host "   $_" }; Fail 'the stopped upgrade did not leave the old version as it was' }
        if ($code) {
            if ((Get-ProductState $code) -ne 5) { Fail "the MSI is no longer installed after a stopped upgrade (state $(Get-ProductState $code))" }
            if (Test-Path -LiteralPath $hookLog) { Fail "msiexec /x ran although the exe was still held ($hookLog exists)" }
        }
        Write-Host '   every file and entry as before; the old version starts'
        Stop-ExeHolder

        if ($inApp) {
            # MR-3026: BirdoVPN is running by the time the installer gives up,
            # as when the user opened it during the wait. The stand-in holds the
            # app's mutex in this session, and nothing else: not the exe.
            Step 'BirdoVPN is already running when the update fails: no second start, and no note'
            Remove-ItemProperty -LiteralPath $stateKey -Name $failedValue
            Clear-AppLog
            $null = Start-ExeHolder $LongHoldSec
            $running = Start-AppStandIn ($LongHoldSec + 30)
            $run = Start-Upgrade $inAppArguments
            $still = -not $running.HasExited
            Stop-AppStandIn
            Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
            if ($run.ExitCode -ne 2 -or -not $still) { Fail "the installer exited $($run.ExitCode) (expected 2), the stand-in still ran: $still (expected True): this run proves nothing" }
            Assert-InstallWait ($run.Wait -split '; ')[0] $step 'still held' 30000
            Assert-AfterFailedUpdate $run.Wait 'BirdoVPN is already running'
            if (Test-AppStarted 5) { Fail 'the installer started BirdoVPN although it was running' }
            $note = Get-FailedUpdateNote
            if ($null -ne $note) { Fail "$stateKey $failedValue = $note although BirdoVPN was running" }
            Write-Host "   not started again, and no $failedValue"
            Stop-ExeHolder

            # MR-3026: only BirdoVPN in this Windows session counts. Under SYSTEM,
            # in another session, one stand-in holds the app's mutex and one has
            # the app's name: the old version is started again all the same.
            Step 'BirdoVPN in another session, and a process with its name: the old version still starts again'
            Remove-ItemProperty -LiteralPath $stateKey -Name $failedValue -ErrorAction SilentlyContinue
            Clear-AppLog
            $null = Start-ExeHolder $LongHoldSec
            Start-SystemStandIns ($LongHoldSec + 30)
            $run = Start-Upgrade $inAppArguments
            $still = Test-SystemStandIns
            Stop-SystemStandIns
            Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
            if ($run.ExitCode -ne 2 -or -not $still) { Fail "the installer exited $($run.ExitCode) (expected 2), the stand-ins under SYSTEM still ran: $still (expected True): this run proves nothing" }
            Assert-InstallWait ($run.Wait -split '; ')[0] $step 'still held' 30000
            Assert-AfterFailedUpdate $run.Wait $startedAgain
            if (-not (Test-AppStarted 30)) { Fail "the installer did not start the old version again (no --reconcile-and-exit line in $appLog), although BirdoVPN ran only in another session" }
            $note = Get-FailedUpdateNote
            if ($note -ne $version) { Fail "$stateKey $failedValue is '$note', expected $version" }
            Write-Host "   started again; $failedValue = $note"
            Stop-ExeHolder

            # MR-3026: only the version that the installer found may be started,
            # not a half-written one. Here the holder gives one file a new time
            # during the wait, as a write that was cut off does. Its bytes stay,
            # so the app would start (the last check): the installer must be what
            # refuses.
            foreach ($file in @($exe, (Join-Path $instDir 'resources\xray.exe'))) {
                Step "$(Split-Path -Leaf $file) changed while the installer waited: the old version is not started again"
                $timeBefore = (Get-Item -LiteralPath $file).LastWriteTimeUtc
                Remove-ItemProperty -LiteralPath $stateKey -Name $failedValue -ErrorAction SilentlyContinue
                Clear-AppLog
                $null = Start-ExeHolder $LongHoldSec 15 $file
                $run = Start-Upgrade $inAppArguments
                $changed = (Get-Item -LiteralPath $file).LastWriteTimeUtc -ne $timeBefore
                Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
                if ($run.ExitCode -ne 2 -or -not $changed) { Fail "the installer exited $($run.ExitCode) (expected 2), the file's time changed: $changed (expected True): this run proves nothing" }
                Assert-InstallWait ($run.Wait -split '; ')[0] $step 'still held' 30000
                Assert-AfterFailedUpdate $run.Wait 'BirdoVPN not started, its files are not as they were'
                if (Test-AppStarted 5) { Fail 'the installer started a version that had changed since it found it' }
                $note = Get-FailedUpdateNote
                if ($note -ne $version) { Fail "$stateKey $failedValue is '$note', expected $version" }
                $rc = Invoke-Bounded $exe @('--reconcile-and-exit') 'the old version (--reconcile-and-exit)'
                if ($rc -ne 0 -or -not (Test-AppStarted 5)) { Fail "the old version does not start at all (exit $rc): this run proves nothing" }
                Write-Host "   not started again, although it can be; $failedValue = $note"
                Stop-ExeHolder
            }
        }

        Step "the exe held for $ShortHoldSec s: the upgrade waits, and goes through"
        Start-InstallWatch $exe $work
        $null = Start-ExeHolder $ShortHoldSec
        $run = Start-Upgrade @('/S')
        if (-not $run.Wait) { Start-Sleep -Seconds 2 } # a line that comes late is seen as well
        $seen = @(Stop-InstallWatch)
        Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
        if ($run.ExitCode -ne 0) { Fail "the installer exited $($run.ExitCode) although the exe was released after $ShortHoldSec s ($waitValue`: $($run.Wait))" }
        # The first line: the template's check may have had to wait as well.
        Assert-ShortHold ($run.Wait -split '; ')[0] $step $seen
        if ($null -ne (Get-FailedUpdateNote)) { Fail "$stateKey $failedValue is still there after an upgrade that went in" }
    } finally {
        $null = Stop-InstallWatch
        Stop-ExeHolder
        Stop-AppStandIn
        Stop-SystemStandIns -Cleanup
    }
}

# MR-3027: the exe can be free at the hook's look and taken again before the
# template's check asks, a moment later. On 2026-12-24 the hook had nothing to wait
# for, and that check stopped the install; most likely this is why. Here it is no
# chance: the holder lets the exe go while the hook waits for it, sees the hook
# write $waitValue, which says that the exe is free, and opens it again at once. An
# installer that asks twice, and stops on the second answer, stops here. This one
# waits a second time, before the last check, and goes through.
function Test-RetakenExe([string]$step) {
    try {
        Step "the exe let go, and taken again for $RetakeSec s right after the hook's look: $RetakeUpgrades upgrades all go through"
        $retaken = 0
        foreach ($n in 1..$RetakeUpgrades) {
            $null = Start-ExeHolder $ShortHoldSec -retakeSec $RetakeSec
            $run = Start-Upgrade @('/S')
            Write-Host ('   {0}: the installer exited {1} after {2:N1} s; {3}: {4}' -f $n, $run.ExitCode, $run.Seconds, $waitValue, $(if ($run.Wait) { $run.Wait } else { 'none' }))
            if ($run.ExitCode -ne 0) { Fail "the installer exited $($run.ExitCode) although nobody kept the exe (MR-3027)" }
            $waits = @($run.Wait -split '; ')
            Assert-InstallWait $waits[0] $step 'released' 1000
            if ($waits.Count -gt 1) { Assert-InstallWait $waits[1] 'the last check' 'released' 250; $retaken++ }
            Stop-ExeHolder
        }
        # The holder can be too late, now and then. Not every time.
        if ($retaken -eq 0) { Fail 'the exe was never taken again before the last check: this run proves nothing' }
        Write-Host "   taken again before the last check in $retaken of $RetakeUpgrades upgrades"
    } finally {
        Stop-ExeHolder
    }
}

# A program that can be closed, as BirdoVPN itself can: the installer does not wait
# for it. The template's check closes it, and the upgrade goes through.
function Test-ClosableExe {
    try {
        Step 'the exe open in a program that can be closed: the upgrade closes it, and goes through'
        $p = Start-ExeHolder $LongHoldSec -closable
        $run = Start-Upgrade @('/S')
        $closed = $p.WaitForExit(5000)
        Write-Host ('   the installer exited {0} after {1:N1} s; {2}: {3}; the program was closed: {4}' -f $run.ExitCode, $run.Seconds, $waitValue, $(if ($run.Wait) { $run.Wait } else { 'none' }), $closed)
        if ($run.ExitCode -ne 0) { Fail "the installer exited $($run.ExitCode) although it could close the program that had the exe open" }
        if (-not $closed) { Fail 'the program that had the exe open still runs after the upgrade' }
        if ($run.Seconds -ge $LongHoldSec - 10) { Fail "the upgrade took $($run.Seconds) s: the program may have ended by itself, so this run proves nothing (raise -LongHoldSec)" }
    } finally {
        Stop-ExeHolder
    }
}

# Another Windows user starts BirdoVPN beside a live one: the app's lock against a
# second copy is per session. --reconcile-and-exit is the clean-up of that start,
# without the window. A process with the app's name, in SYSTEM's session, is the
# live copy. The planted record names one route between two documentation
# addresses and no boot: cleaned up or not, only the record itself changes.
$journal = Join-Path $env:ProgramData 'BirdoVPN\dns-restore.json' # vpn/mod.rs dns_journal::path
function Assert-Reconcile([string]$what, $writer, [bool]$kept) {
    $route = @{ dest = '203.0.113.7'; prefix_len = 32; next_hop = '192.0.2.1'; if_index = 1 }
    $record = @{ os = 'windows'; routes = @($route); writer = $writer } | ConvertTo-Json -Depth 4 -Compress
    [System.IO.File]::WriteAllText($journal, $record) # no BOM: the app refuses one
    $rc = Invoke-Bounded $exe @('--reconcile-and-exit') 'this version (--reconcile-and-exit)'
    if ($rc -ne 0) { Fail "this version exited $rc beside $what" }
    $left = if (Test-Path -LiteralPath $journal) { [System.IO.File]::ReadAllText($journal) } else { $null }
    if ($kept -and $left -cne $record) { Fail "$what was not left alone: '$left', expected '$record'" }
    if (-not $kept -and $null -ne $left) { Fail "$what was not cleaned up: '$left'" }
    Write-Host "   $what`: $(if ($kept) { 'left alone' } else { 'cleaned up' })"
}
function Test-ReconcileBesideAnotherUser {
    try {
        Step 'BirdoVPN runs under another account: a start leaves its record of routes alone'
        Start-SystemStandIns $LongHoldSec
        $id = $script:systemPids[1]
        $started = (Get-Process -Id $id).StartTime.ToFileTimeUtc()
        Assert-Reconcile 'the record of the copy that runs' @{ pid = $id; started = $started } $true
        Assert-Reconcile 'a record that names no writer' $null $true
        Assert-Reconcile 'the record of an earlier process with the same id' @{ pid = $id; started = $started - 1 } $false
        if (-not (Test-SystemStandIns)) { Fail 'the stand-ins under SYSTEM ended too early: this run proves nothing (raise -LongHoldSec)' }
        Stop-SystemStandIns
        Assert-Reconcile 'the record of the copy, once it has ended' @{ pid = $id; started = $started } $false
    } finally {
        Stop-SystemStandIns -Cleanup
    }
}

# MR-3050: the same two cases for our uninstaller, which asks the same question.
function Test-HeldUninstall {
    try {
        Step "the exe held for $LongHoldSec s: the uninstall stops, and changes nothing"
        $before = @(Get-InstallSnapshot)
        Remove-ItemProperty -LiteralPath $stateKey -Name $waitValue -ErrorAction SilentlyContinue
        $p = Start-ExeHolder $LongHoldSec
        # With _?= the uninstaller does the work itself instead of starting a
        # copy of it, so this is the exit code of the uninstall. It has to be the
        # last argument, without quotes.
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $rc = Invoke-Bounded $uninstaller @('/S', "_?=$instDir") 'the uninstaller'
        $held = -not $p.HasExited
        Write-Host ('   the uninstaller exited {0} after {1:N1} s' -f $rc, $clock.Elapsed.TotalSeconds)
        if (-not $held) { Fail "the holder had ended before the uninstaller did: this run proves nothing (raise -LongHoldSec)" }
        if ($rc -ne 2) { Fail "the uninstaller exited $rc with the exe held, expected 2 (stopped by the uninstaller)" }
        Assert-InstallWait (Get-InstallWait) 'uninstalling' 'still held' 30000
        $damage = @(Get-UpgradeDamage $before)
        if ($damage.Count -ne 0) { $damage | ForEach-Object { Write-Host "   $_" }; Fail 'the stopped uninstall did not leave the install as it was' }
        Write-Host '   every file and entry as before; the app starts'
        Stop-ExeHolder

        # It removes everything, which an uninstall that does not wait cannot.
        Step "the exe held for $ShortHoldSec s: the uninstall waits, and goes through"
        $null = Start-ExeHolder $ShortHoldSec
        Invoke-OurUninstall
    } finally {
        Stop-ExeHolder
    }
}

Write-Host ''
Write-Host '== Phase E: v1.4.46, its exe held by a program the installer may not close -> this build (MR-3027)'
Assert-Clean 'before phase E'
Step "v1.4.46, silently: $(Split-Path -Leaf $Previous) /S"
$rc = Invoke-Bounded $Previous @('/S') 'the v1.4.46 installer'
if ($rc -ne 0) { Fail "the v1.4.46 installer exited $rc" }
Test-HeldExe 'copying the files' '' $true
$entries = @(Get-ProductEntries)
if ($entries.Count -ne 1 -or $entries[0].DisplayVersion -ne $version) { Show-Entries 'after the upgrade'; Fail "expected one entry, for $version" }
Test-RetakenExe 'copying the files'
Test-ClosableExe
Test-ReconcileBesideAnotherUser
Test-HeldUninstall
if ($null -ne (Get-InstallWait)) { Fail "$stateKey $waitValue outlived the install" }
Assert-Clean 'after phase E'

Write-Host ''
Write-Host '== Phase F: MSI-era install, its exe held by a program the installer may not close -> this build (MR-3027)'
Install-MsiEra $code
Test-HeldExe 'removing the old MSI' $code $false
Assert-Upgraded $code
Invoke-OurUninstall
Assert-Clean 'after phase F'

# -- phases G and H -----------------------------------------------------------
# MR-3065. The stand-in for another installation is a real one: an MSI whose only
# action, in its execute sequence, runs $busyScript and waits for it. While it
# does, Windows Installer answers 1618 to every other installation. (Holding
# its Global\_MSIExecute mutex from outside is not enough: msiexec /x went
# through.) The script ends after $Seconds, or sooner when $Stop appears, and
# always with 1: the installation then fails (1603) before it has installed or
# registered anything, so it leaves nothing on the runner.
$busyScript = Join-Path $work 'mr3065-busy.ps1'
$busyReady = Join-Path $work 'mr3065-ready.txt'
$busyStop = Join-Path $work 'mr3065-stop.txt'
$busyMsi = Join-Path $work 'mr3065-busy.msi'
$busyLog = Join-Path $work 'mr3065-busy.log'
$busyProduct = '{5B0D8E0C-7C0B-4E57-9B3C-3065A1D0C1E5}'
Set-Content -LiteralPath $busyScript -Encoding ascii -Value @'
param([int]$Seconds, [string]$Ready, [string]$Stop)
Set-Content -LiteralPath "$Ready.tmp" -Value "$PID"
Move-Item -LiteralPath "$Ready.tmp" -Destination $Ready -Force
$deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
while ([DateTime]::UtcNow -lt $deadline -and -not (Test-Path -LiteralPath $Stop)) { Start-Sleep -Milliseconds 200 }
exit 1
'@
function New-BusyMsi {
    $com = [System.Collections.Generic.List[object]]::new()
    function Invoke-Com($object, [string]$name, [string]$kind, [object[]]$arguments) {
        # Plain values: Windows Installer refuses the wrapper PowerShell puts around what a cmdlet returned.
        $plain = if ($null -ne $arguments) { , [object[]]@($arguments | ForEach-Object { $_.PSObject.BaseObject }) } else { $null }
        $object.GetType().InvokeMember($name, $kind, $null, $object, $plain)
    }
    try {
        $wi = New-Object -ComObject WindowsInstaller.Installer
        $com.Add($wi)
        $db = Invoke-Com $wi 'OpenDatabase' 'InvokeMethod' @($busyMsi, 3) # msiOpenDatabaseModeCreate
        $com.Add($db)
        $command = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$busyScript`" -Seconds [HOLDSECONDS] -Ready `"$busyReady`" -Stop `"$busyStop`""
        $sql = @(
            'CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)'
            'CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` LONGCHAR PRIMARY KEY `Action`)'
            'CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
            # 50: run the program that the property names, and wait for it; anything but 0 fails the installation.
            "INSERT INTO ``CustomAction`` (``Action``, ``Type``, ``Source``, ``Target``) VALUES ('HoldInstaller', 50, 'HOLDEXE', '$command')"
            "INSERT INTO ``InstallExecuteSequence`` (``Action``, ``Sequence``) VALUES ('HoldInstaller', 100)"
        )
        $properties = [ordered]@{
            ProductCode = $busyProduct; ProductName = 'Installer test stand-in'; ProductVersion = '1.0.0'; ProductLanguage = '1033'
            Manufacturer = 'Installer test'; ALLUSERS = '1'; HOLDSECONDS = '10'; HOLDEXE = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
        }
        foreach ($name in $properties.Keys) { $sql += "INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('$name', '$($properties[$name])')" }
        foreach ($q in $sql) {
            $view = Invoke-Com $db 'OpenView' 'InvokeMethod' @($q)
            $com.Add($view)
            $null = Invoke-Com $view 'Execute' 'InvokeMethod' $null
            $null = Invoke-Com $view 'Close' 'InvokeMethod' $null
        }
        $info = Invoke-Com $db 'SummaryInformation' 'GetProperty' @(10)
        $com.Add($info)
        # Template, package code, Windows Installer 2.0 or later, source type (compressed, long names).
        foreach ($pair in @(@(7, 'Intel;1033'), @(9, "{$([guid]::NewGuid().ToString().ToUpperInvariant())}"), @(14, 200), @(15, 2))) {
            $null = Invoke-Com $info 'Property' 'SetProperty' $pair
        }
        $null = Invoke-Com $info 'Persist' 'InvokeMethod' $null
        $null = Invoke-Com $db 'Commit' 'InvokeMethod' $null
    } catch {
        Fail "the stand-in MSI cannot be made: $($_.Exception.Message)"
    } finally {
        # msiexec opens the file only once this process has let go of it.
        for ($i = $com.Count - 1; $i -ge 0; $i--) { $null = [System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($com[$i]) }
    }
}
$script:msiBusy = $null
function Start-MsiBusy([int]$seconds) {
    Remove-Item -LiteralPath $busyReady, $busyStop, $busyLog -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $busyMsi)) { New-BusyMsi }
    $p = Start-Process -FilePath $msiexec -PassThru -ArgumentList @('/i', "`"$busyMsi`"", '/qn', '/norestart', '/l*v', "`"$busyLog`"", "HOLDSECONDS=$seconds")
    $null = $p.Handle
    $script:msiBusy = $p
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while (-not (Test-Path -LiteralPath $busyReady) -and -not $p.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path -LiteralPath $busyReady)) {
        if (Test-Path -LiteralPath $busyLog) { Get-Content -LiteralPath $busyLog -Tail 40 | ForEach-Object { Write-Host "   | $_" } }
        Fail "the stand-in for another installation did not start (msiexec $(if ($p.HasExited) { "exited $($p.ExitCode)" } else { 'still runs' }))"
    }
    Write-Host "   another installation runs (msiexec, pid $($p.Id)), for at most $seconds s"
    return $p
}
function Stop-MsiBusy {
    $p = $script:msiBusy
    $script:msiBusy = $null
    if ($null -eq $p) { return }
    Set-Content -LiteralPath $busyStop -Value 'stop'
    if (-not $p.WaitForExit(30000)) { Fail "the stand-in for another installation (msiexec, pid $($p.Id)) did not end" }
    Remove-Item -LiteralPath $busyStop -Force -ErrorAction SilentlyContinue
    # Not through, or not rolled back: then it was no such installation, or it left something.
    if ($p.ExitCode -ne 1603) { Fail "the stand-in for another installation ended with $($p.ExitCode), expected 1603" }
    if ((Get-ProductState $busyProduct) -ne -1) { Fail "the stand-in for another installation is installed (state $(Get-ProductState $busyProduct))" }
}
# The line of LastInstallWait that the MSI's wait left, if any.
function Get-MsiWaitLine([string]$value) {
    @(($value -split '; ') | Where-Object { $_ -match ' UTC before removing the old MSI: waited \d+ ms for another installation ' })
}
function Assert-NoOldVersionRecord([string]$when) {
    foreach ($n in @($leftValue, $noticeValue)) {
        $v = Get-StateValue $n
        if ($null -ne $v) { Fail "$stateKey $n = '$v' $when" }
    }
    Write-Host "   no $leftValue and no $noticeValue ($when)"
}
# This version installed beside the old MSI: our entry, every file, and it starts.
function Assert-InstalledBesideMsi([string]$code) {
    $mine = @(Get-ProductEntries | Where-Object { $_.Key -eq $product })
    if ($mine.Count -ne 1 -or $mine[0].DisplayVersion -ne $version) { Show-Entries 'after the upgrade'; Fail "our entry does not say $version" }
    if (-not (Test-Path -LiteralPath "$uninstRoot\$code")) { Fail "the MSI's entry $code is gone" }
    foreach ($f in @($exe, $uninstaller, (Join-Path $instDir 'resources\xray.exe'), (Join-Path $instDir 'resources\wintun.dll'))) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "missing after the upgrade: $f" }
    }
    $rc = Invoke-Bounded $exe @('--reconcile-and-exit') 'this version (--reconcile-and-exit)'
    if ($rc -ne 0) { Fail "this version exited $rc" }
    Write-Host "   $version installed and starts; the MSI's entry $code is still there"
}
# The upgrade over an MSI-era install while Windows Installer is busy for
# longer than the hook waits. $arguments: how the installer runs.
function Test-BusyMsi([string]$code, [string[]]$arguments, [bool]$inApp) {
    try {
        Assert-NoOldVersionRecord 'before the upgrade'
        $p = Start-MsiBusy $LongHoldSec
        $run = Start-Upgrade $arguments
        $held = -not $p.HasExited
        Stop-MsiBusy
        Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
        if (-not $held) { Fail "the stand-in had ended before the installer did: this run proves nothing (raise -LongHoldSec)" }
        $line = @(Get-MsiWaitLine $run.Wait)
        if ($line.Count -ne 1) {
            if (Test-Path -LiteralPath $hookLog) { Get-Content -LiteralPath $hookLog | Select-String -Pattern 'mutex|1618|another installation|MainEngineThread' | Select-Object -Last 20 | ForEach-Object { Write-Host "   | $_" } }
            Fail "$waitValue is '$($run.Wait)': msiexec never answered 1618 while another installation ran, so this run proves nothing"
        }
        Assert-InstallWait $line[0] 'removing the old MSI' 'still running' 30000
        if ($run.ExitCode -ne 3) { Fail "the installer exited $($run.ExitCode), expected 3 (installed, but the old MSI is still there)" }
        if ((Get-ProductState $code) -ne 5) { Fail "the MSI is not installed any more (state $(Get-ProductState $code)): the stand-in did not keep msiexec out" }
        Assert-InstalledBesideMsi $code
        $left = Get-StateValue $leftValue
        if ($left -cne "$code another installation was still running (msiexec 1618)") { Fail "$stateKey $leftValue is '$left'" }
        $notice = Get-StateValue $noticeValue
        if ($inApp -and $notice -ne 1) { Fail "$stateKey $noticeValue is '$notice' after an in-app update, expected 1" }
        if (-not $inApp -and $null -ne $notice) { Fail "$stateKey $noticeValue = $notice after an administrator's install" }
        Write-Host "   $leftValue = $left; $noticeValue = $(if ($null -ne $notice) { $notice } else { 'not set' })"
    } finally {
        Stop-MsiBusy
    }
    Step 'the same installer again, with nothing in the way: the MSI goes, and so does the record'
    Invoke-Upgrade $arguments
    Assert-Upgraded $code
    Assert-NoOldVersionRecord 'after the upgrade that removed the MSI'
}

Write-Host ''
Write-Host '== Phase G: MSI-era install while another installation is running -> this build (MR-3065)'
Assert-Clean 'before phase G'
Install-MsiEra $code
Step "Windows Installer busy for $LongHoldSec s, silent install: this build goes in, the MSI stays, exit code 3"
Test-BusyMsi $code @('/S') $false
Invoke-OurUninstall
Assert-Clean 'after phase G, silent'

Install-MsiEra $code
Step "Windows Installer busy for $LongHoldSec s, as the in-app updater runs it: also the notice for the app"
Test-BusyMsi $code @('/P', '/UPDATE') $true
Invoke-OurUninstall
Assert-Clean 'after phase G, in-app'

Install-MsiEra $code
Step "Windows Installer busy for $ShortHoldSec s: the installer only waits"
try {
    $null = Start-MsiBusy $ShortHoldSec
    $run = Start-Upgrade @('/S')
} finally {
    Stop-MsiBusy
}
Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
if ($run.ExitCode -ne 0) { Fail "the installer exited $($run.ExitCode) although the other installation ended after $ShortHoldSec s ($waitValue`: $($run.Wait))" }
$line = @(Get-MsiWaitLine $run.Wait)
if ($line.Count -ne 1) { Fail "$waitValue is '$($run.Wait)', expected one wait before removing the old MSI" }
Assert-InstallWait $line[0] 'removing the old MSI' 'ended' 1000
Assert-Upgraded $code
Assert-NoOldVersionRecord 'after the upgrade that waited'
Step 'our uninstall deletes a record that an earlier install left'
Set-ItemProperty -LiteralPath $stateKey -Name $leftValue -Value "$code another installation was still running (msiexec 1618)"
New-ItemProperty -LiteralPath $stateKey -Name $noticeValue -PropertyType DWord -Value 1 -Force | Out-Null
Invoke-OurUninstall
Assert-NoOldVersionRecord 'after our uninstall'
Assert-Clean 'after phase G'

Write-Host ''
Write-Host '== Phase H: MSI-era install whose MSI Windows can no longer open -> this build (MR-3065)'
Assert-Clean 'before phase H'
$goneDir = Join-Path $work 'gone'
New-Item -ItemType Directory -Force -Path $goneDir | Out-Null
$goneMsi = Join-Path $goneDir (Split-Path -Leaf $Msi)
Copy-Item -LiteralPath $Msi -Destination $goneMsi -Force
Install-MsiEra $code $goneMsi
$wi = New-Object -ComObject WindowsInstaller.Installer
$cache = $wi.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $wi, @([string]$code, 'LocalPackage'))
if (-not $cache -or -not (Test-Path -LiteralPath $cache -PathType Leaf)) { Fail "Windows Installer names no cached copy of $code ('$cache')" }
Remove-Item -LiteralPath $cache, $goneMsi -Force
Write-Host "   deleted Windows' cached copy $cache and the MSI it was installed from"
$entryKey = "$uninstRoot\$code"
$location = (Get-ItemProperty -LiteralPath $entryKey).InstallLocation

Step 'its entry names another folder: the entry stays, and the install says so'
Set-ItemProperty -LiteralPath $entryKey -Name InstallLocation -Value 'C:\Elsewhere\BirdoVPN\'
$run = Start-Upgrade @('/S')
Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
if ((Get-ProductState $code) -ne 5) { Fail "msiexec removed the MSI without its cached copy and its source (state $(Get-ProductState $code)): this runner cannot model a lost MSI" }
if ($run.ExitCode -ne 3) { Fail "the installer exited $($run.ExitCode), expected 3 (installed, but the old entry is still there)" }
Assert-InstalledBesideMsi $code
if (-not (Test-Path -LiteralPath $msiUninstallLnk -PathType Leaf)) { Fail "$msiUninstallLnk was deleted although the entry stays" }
$left = Get-StateValue $leftValue
if ($left -cnotmatch "^$([regex]::Escape($code)) msiexec (1612|1619|1620), its folder is not this install's$") { Fail "$stateKey $leftValue is '$left'" }
Write-Host "   $leftValue = $left"

Step 'its entry names our folder: only the entry and its uninstall shortcut go, every file of ours stays'
Set-ItemProperty -LiteralPath $entryKey -Name InstallLocation -Value $location
Invoke-Upgrade @('/S')
if ((Get-ProductState $code) -ne 5) { Fail "Windows Installer no longer lists $code (state $(Get-ProductState $code)): this run proves nothing" }
if (Test-Path -LiteralPath $entryKey) { Fail "the MSI's entry $code is still there" }
if (Test-Path -LiteralPath $msiUninstallLnk) { Fail "$msiUninstallLnk (msiexec /x) is still there" }
Assert-NoOldVersionRecord 'after the upgrade that removed the lost MSI''s entry'
Show-Entries 'after the upgrade'
$mine = @(Get-ProductEntries)
if ($mine.Count -ne 1 -or $mine[0].Key -ne $product -or $mine[0].DisplayVersion -ne $version) { Fail "expected one entry, ours, for $version" }
foreach ($f in @($exe, $uninstaller, (Join-Path $instDir 'resources\xray.exe'), (Join-Path $instDir 'resources\wintun.dll'))) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "missing after the upgrade: $f" }
}
foreach ($s in $schemes) {
    $cmd = Get-DefaultValue "HKLM:\SOFTWARE\Classes\$s\shell\open\command"
    if ($cmd -ne "`"$exe`" `"%1`"") { Fail "${s}:// opens '$cmd', expected the installed exe" }
}
Step "msiexec /x $code still cannot remove it, and our files survive"
$rc = Invoke-Bounded $msiexec @('/x', $code, '/qn', '/norestart') 'msiexec /x'
if (@(1612, 1619, 1620) -notcontains $rc) { Fail "msiexec /x $code exited $rc, expected 1612, 1619 or 1620" }
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "$exe is gone after msiexec /x" }
Write-Host "   msiexec /x $code -> $rc; $exe still there"
# The last phase, and nothing is uninstalled after it: Windows Installer still
# lists the lost MSI, with its own Start-menu folder and HKCU record, as it
# would on a user's PC, so our uninstall could not leave the runner clean
# (phase G has checked that it deletes the record). The runner is thrown away.

# The copy-name check in Invoke-OurUninstall proves something only if it saw a
# copy: one that runs from somewhere else is not checked at all.
Step 'the copy-name check saw the uninstaller copy'
if ($script:copiesSeen -eq 0) { Fail 'no uninstaller copy was seen running from %TEMP%\~nsu*.tmp in any uninstall: the copy-name check checked nothing' }
Write-Host "   $($script:copiesSeen) uninstaller copies seen by where they ran from, every one matched by $copyPattern"

Write-Host ''
Write-Host 'OK - an upgrade over an MSI-era install leaves one entry and no MSI, matches nothing else, never runs an UninstallString, and survives the old msiexec /x; a pre-#287 upgrade leaves the legacy-upgrade marker (which --reconcile-and-exit does not consume and the uninstall removes), and a post-#287 reinstall writes none; an exe held by a program the installer may not close delays an upgrade or an uninstall, or stops it with everything still installed, and after a failed in-app update the old version starts again; an MSI-era install that cannot be removed is said (exit code 3, OldVersionLeft, the notice for the app) and removed by the next install, a busy Windows Installer is waited for, and a lost MSI loses only its entry, and only when its folder is ours'
exit 0

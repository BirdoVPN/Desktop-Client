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
#   MR-3050: then our uninstaller, in phase E, with the exe held in the same way:
#   for longer than its 30 s, it stops with everything still installed, and the
#   same value says why; for a few seconds, it waits and removes everything.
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
    [int]$TimeoutSec = 180, # per wait
    # MR-3027: how long the exe is held. The long one must outlast the hook's
    # 30 s plus the installer's start; the short one, the installer's start.
    [int]$LongHoldSec = 60,
    [int]$ShortHoldSec = 10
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
$work = Join-Path $env:RUNNER_TEMP 'msi-era'
New-Item -ItemType Directory -Force -Path $work | Out-Null

Add-Type -Namespace BirdoCi -Name Msi -MemberDefinition @'
[DllImport("msi.dll", CharSet = CharSet.Unicode)]
public static extern int MsiQueryProductStateW(string product);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
public static extern uint GetLongPathNameW(string shortPath, System.Text.StringBuilder longPath, uint size);
'@

# MR-3027: who has a file open, asked the way the installer asks: Restart
# Manager, and its reasons why one of them cannot be closed (nsis-hooks.nsh,
# BIRDO_RM_CANNOT_CLOSE; 1 is "no permission").
Add-Type -Namespace BirdoCi -Name RestartManager -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct ProcessInfo {
    public uint ProcessId;
    public uint StartTimeLow;
    public uint StartTimeHigh;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string AppName;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string ServiceShortName;
    public int ApplicationType;
    public uint AppStatus;
    public uint TSSessionId;
    public int Restartable;
}
[DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
static extern int RmStartSession(out uint session, int flags, System.Text.StringBuilder key);
[DllImport("rstrtmgr.dll")]
static extern int RmEndSession(uint session);
[DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
static extern int RmRegisterResources(uint session, uint files, string[] names, uint apps, IntPtr appList, uint services, IntPtr serviceList);
[DllImport("rstrtmgr.dll")]
static extern int RmGetList(uint session, out uint needed, ref uint count, [In, Out] ProcessInfo[] list, out uint reasons);
// An error is returned as an error, never as "nobody has it open".
public static int Query(string path, out uint reasons, out ProcessInfo[] list) {
    uint session, needed, count;
    reasons = 0;
    list = new ProcessInfo[0];
    int rc = RmStartSession(out session, 0, new System.Text.StringBuilder(33));
    if (rc != 0) return rc;
    try {
        rc = RmRegisterResources(session, 1, new string[] { path }, 0, IntPtr.Zero, 0, IntPtr.Zero);
        for (int i = 0; rc == 0 && i < 5; i++) {
            count = (uint)list.Length;
            rc = RmGetList(session, out needed, ref count, count == 0 ? null : list, out reasons);
            if (rc != 234) { // ERROR_MORE_DATA: try again with room for them
                System.Array.Resize(ref list, rc == 0 ? (int)count : 0);
                return rc;
            }
            rc = 0;
            list = new ProcessInfo[needed];
        }
        return rc == 0 ? 234 : rc;
    } finally { RmEndSession(session); }
}
'@
function Get-FileHolder([string]$path) {
    $reasons = [uint32]0
    $list = $null
    $rc = [BirdoCi.RestartManager]::Query($path, [ref]$reasons, [ref]$list)
    $names = @($list | ForEach-Object { '{0} (pid {1})' -f $_.AppName, $_.ProcessId })
    [pscustomobject]@{
        Error   = $rc
        Names   = $names
        Reasons = $reasons
        Text    = if ($rc -ne 0) { "unknown (Restart Manager error $rc)" }
        elseif ($names.Count -eq 0) { 'nobody' }
        else { "$($names -join ', '), reboot reasons $reasons" }
    }
}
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
    $left = Get-BirdoEntries
    if ($left.Count -ne 0) { Show-Entries $when; Fail "$($left.Count) BirdoVPN Apps & features entries exist ($when)" }
    $installDir = (Get-ItemProperty -LiteralPath $hkcuRecord -ErrorAction SilentlyContinue).InstallDir
    if ($installDir) { Fail "$hkcuRecord InstallDir is still '$installDir' ($when): the MSI's record" }
}

function Install-MsiEra([string]$code) {
    Step "install the MSI-era MSI: msiexec /i $(Split-Path -Leaf $Msi) /qn"
    $log = Join-Path $work 'msi-install.log'
    $rc = Invoke-Bounded $msiexec @('/i', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$log`"") 'msiexec /i'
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
    $mine = Get-ProductEntries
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
    if ((Get-ProductEntries).Count -ne 1) { Fail 'the entry count changed after msiexec /x' }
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
$both = Get-ProductEntries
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
if ((Get-ProductEntries)[0].DisplayVersion -ne $version) { Show-Entries 'after the upgrade'; Fail "the entry does not say $version after the upgrade" }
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
if ((Get-ProductEntries)[0].DisplayVersion -ne $version) { Show-Entries 'after the same-version reinstall'; Fail "the entry does not say $version" }
Assert-NoLegacyMarker 'after reinstalling the same post-#287 version (no window re-opened)'
Invoke-OurUninstall
Assert-Clean 'after phase D'

# -- phases E and F -----------------------------------------------------------
# MR-3027. The holder is a process that has the exe open and that this
# installer may not close, which is how Restart Manager describes the programs
# the hook waits for. It ends by itself, after a time of its own.
$holderScript = Join-Path $work 'mr3027-holder.ps1'
Set-Content -LiteralPath $holderScript -Value @'
param([string]$Path, [int]$Seconds, [string]$Ready)
$ErrorActionPreference = 'Stop'
Add-Type -Namespace BirdoCi -Name Holder -MemberDefinition '[DllImport("advapi32.dll", SetLastError = true)] public static extern bool SetKernelObjectSecurity(IntPtr handle, int info, byte[] descriptor);'
$sd = [System.Security.AccessControl.RawSecurityDescriptor]::new('D:(D;;0x1;;;WD)(A;;0x1fffff;;;WD)')
$bytes = [byte[]]::new($sd.BinaryLength)
$sd.GetBinaryForm($bytes, 0)
$me = [System.Diagnostics.Process]::GetCurrentProcess()
if (-not [BirdoCi.Holder]::SetKernelObjectSecurity($me.Handle, 4, $bytes)) { throw "SetKernelObjectSecurity: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
$file = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
Set-Content -LiteralPath $Ready -Value $PID
Start-Sleep -Seconds $Seconds
$file.Dispose()
'@
$script:exeHolder = $null
function Start-ExeHolder([int]$seconds) {
    $ready = Join-Path $work 'mr3027-ready.txt'
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-File', "`"$holderScript`"", '-Path', "`"$exe`"", '-Seconds', "$seconds", '-Ready', "`"$ready`"")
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
# One line of LastInstallWait: the time, the next step, the wait, who, the outcome.
function Assert-InstallWait([string]$value, [string]$step, [string]$outcome, [int]$minMs) {
    if ($value -notmatch "^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC before $step`: waited (\d+) ms for [^;]+ \($outcome\)$") {
        Fail "$waitValue is '$value', expected one wait before $step that ended '$outcome'"
    }
    if ([int]$Matches[1] -lt $minMs) { Fail "the installer waited $($Matches[1]) ms, expected at least $minMs" }
    Write-Host "   $waitValue = $value"
}
# $step: what the install does next where it waits. $code: the MSI, if any.
function Test-HeldExe([string]$step, [string]$code) {
    try {
        Step "the exe held for $LongHoldSec s: the upgrade stops, and changes nothing"
        $before = @(Get-InstallSnapshot)
        $p = Start-ExeHolder $LongHoldSec
        $run = Start-Upgrade @('/S')
        $held = -not $p.HasExited
        Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
        if (-not $held) { Fail "the holder had ended before the installer did: this run proves nothing (raise -LongHoldSec)" }
        if ($run.ExitCode -ne 2) { Fail "the installer exited $($run.ExitCode) with the exe held, expected 2 (stopped by the installer)" }
        # Written only by an installer that could not close the holder.
        Assert-InstallWait $run.Wait $step 'still held' 30000
        $damage = @(Get-UpgradeDamage $before)
        if ($damage.Count -ne 0) { $damage | ForEach-Object { Write-Host "   $_" }; Fail 'the stopped upgrade did not leave the old version as it was' }
        if ($code) {
            if ((Get-ProductState $code) -ne 5) { Fail "the MSI is no longer installed after a stopped upgrade (state $(Get-ProductState $code))" }
            if (Test-Path -LiteralPath $hookLog) { Fail "msiexec /x ran although the exe was still held ($hookLog exists)" }
        }
        Write-Host '   every file and entry as before; the old version starts'
        Stop-ExeHolder

        Step "the exe held for $ShortHoldSec s: the upgrade waits, and goes through"
        $null = Start-ExeHolder $ShortHoldSec
        $run = Start-Upgrade @('/S')
        Write-Host ('   the installer exited {0} after {1:N1} s' -f $run.ExitCode, $run.Seconds)
        if ($run.ExitCode -ne 0) { Fail "the installer exited $($run.ExitCode) although the exe was released after $ShortHoldSec s ($waitValue`: $($run.Wait))" }
        Assert-InstallWait $run.Wait $step 'released' 1000
    } finally {
        Stop-ExeHolder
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
Test-HeldExe 'copying the files' ''
$entries = @(Get-ProductEntries)
if ($entries.Count -ne 1 -or $entries[0].DisplayVersion -ne $version) { Show-Entries 'after the upgrade'; Fail "expected one entry, for $version" }
Test-HeldUninstall
if ($null -ne (Get-InstallWait)) { Fail "$stateKey $waitValue outlived the install" }
Assert-Clean 'after phase E'

Write-Host ''
Write-Host '== Phase F: MSI-era install, its exe held by a program the installer may not close -> this build (MR-3027)'
Install-MsiEra $code
Test-HeldExe 'removing the old MSI' $code
Assert-Upgraded $code
Invoke-OurUninstall
Assert-Clean 'after phase F'

# The copy-name check in Invoke-OurUninstall proves something only if it saw a
# copy: one that runs from somewhere else is not checked at all.
Step 'the copy-name check saw the uninstaller copy'
if ($script:copiesSeen -eq 0) { Fail 'no uninstaller copy was seen running from %TEMP%\~nsu*.tmp in any uninstall: the copy-name check checked nothing' }
Write-Host "   $($script:copiesSeen) uninstaller copies seen by where they ran from, every one matched by $copyPattern"

Write-Host ''
Write-Host 'OK - an upgrade over an MSI-era install leaves one entry and no MSI, matches nothing else, never runs an UninstallString, and survives the old msiexec /x; a pre-#287 upgrade leaves the legacy-upgrade marker (which --reconcile-and-exit does not consume and the uninstall removes), and a post-#287 reinstall writes none; an exe held by a program the installer may not close delays an upgrade or an uninstall, or stops it with everything still installed'
exit 0

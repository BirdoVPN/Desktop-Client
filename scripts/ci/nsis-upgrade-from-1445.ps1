#!/usr/bin/env pwsh
# ============================================================================
# An upgrade from the published 1.4.45 to a published later version, one way
# per run, on a fresh machine (.github/workflows/nsis-upgrade-from-1445.yml).
#
# 1.4.45 is the last release with the publisher "Birdo VPN". Its uninstaller
# deletes the launch-at-login task on every run, and its record of the install
# folder has another name than the one later versions read.
#
# THROWAWAY RUNNERS ONLY. This installs BirdoVPN machine-wide and makes a
# scheduled task. It refuses to run anywhere but a GitHub-hosted runner, and
# refuses to start if BirdoVPN is or was on the machine. It removes nothing at
# the end: every way has a runner of its own, which is thrown away.
#
# Both installers are the published ones, checked against a SHA-256 before
# they are started. No account, no secret, no VPN connection. The app is
# started in one way only ("window"). First the Windows firewall blocks every
# outgoing connection of the app and of WebView2, the program that runs the page
# in its window; no WebView2 found is a FAIL. While the app runs, it and every
# program started from it are looked at for a connection to outside.
#
# The ways:
#   window          with the window, every page as it comes: "Uninstall before
#                   installing" is chosen already, so 1.4.45's own uninstaller
#                   runs first, with its window
#   window-keep     with the window, "Do not uninstall" chosen
#   updater         /P /UPDATE, as the in-app updater runs it
#   silent          /S
#   folder-silent   1.4.45 is in a folder of the user's choice; /S
#   folder-updater  the same, /P /UPDATE
#   cancel          with the window, Cancel on the page about the old version
#
# Checked after each way that finishes:
#   - exactly one Apps & features entry, publisher "Birdo Networks Ltd", the
#     new version;
#   - the app is in the folder where 1.4.45 was, and only there;
#   - both records of the folder exist, the new name's and the old one's (the
#     mirror that a way back to 1.4.45 needs);
#   - the task "BirdoVPN Launch At Login" exists and starts the installed app.
#     In "window" 1.4.45's uninstaller deletes it, and the first start of the
#     new version makes it again, because the setting is on.
# After "cancel": every file, both the entry and the record, and the task are
# as they were, and nothing of the new version is left.
#
# Usage (the workflow does it):
#   pwsh nsis-upgrade-from-1445.ps1 -Way <way> -Old <1.4.45 setup.exe> `
#        -New <setup.exe> -NewVersion <x.y.z> -NewSha256 <64 hex digits>
# Exit 0 only when every check passes, with a last line "VERDICT: PASS ...";
# otherwise ::error:: and exit 1.
# ============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('window', 'window-keep', 'updater', 'silent', 'folder-silent', 'folder-updater', 'cancel')]
    [string]$Way,
    [Parameter(Mandatory = $true)][string]$Old,
    [Parameter(Mandatory = $true)][string]$New,
    [Parameter(Mandatory = $true)][string]$NewVersion,
    [Parameter(Mandatory = $true)][string]$NewSha256,
    [int]$TimeoutSec = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

function Fail([string]$msg) {
    Write-Host "::error::nsis-upgrade-from-1445 ($Way): $msg"
    Write-Host "VERDICT: FAIL $Way"
    exit 1
}
function Step([string]$msg) { Write-Host "-- $msg" }

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    Fail 'refusing to run outside a GitHub-hosted runner: this installs BirdoVPN machine-wide and leaves it there'
}

$oldVersion = '1.4.45'
$oldSha256 = '5DAE949142A4B53E185584129C86005299B9F307F4F9AFCEE4F8ED48F196482B'
$oldPublisher = 'Birdo VPN'
$newPublisher = 'Birdo Networks Ltd'
$product = 'BirdoVPN'
$bundleId = 'uk.birdo.vpn.desktop'
$exeName = 'birdo-vpn-desktop.exe'
$webViewName = 'msedgewebview2.exe'
$task = 'BirdoVPN Launch At Login'
$uninstRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$oldRecord = "HKLM:\SOFTWARE\$oldPublisher\$product"
$newRecord = "HKLM:\SOFTWARE\$newPublisher\$product"
$stateKey = 'HKLM:\SOFTWARE\BirdoVPN'
$defaultDir = Join-Path $env:ProgramFiles $product
$folder = if ($Way -like 'folder-*') { Join-Path $env:ProgramFiles 'Birdo Test Folder' } else { $defaultDir }
$exe = Join-Path $folder $exeName
$settingsDir = Join-Path $env:APPDATA $bundleId
$settingsFile = Join-Path $settingsDir 'settings.json'
$schtasks = Join-Path $env:SystemRoot 'System32\schtasks.exe'
$evidence = [ordered]@{ way = $Way; from = $oldVersion; to = $NewVersion }

# ── looks ───────────────────────────────────────────────────────────────────

# Every Apps & features entry that calls itself BirdoVPN or Birdo VPN, in both
# registry views and for the user too, so that a second one cannot hide.
function Get-Entries {
    $roots = @(
        $uninstRoot,
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $root) {
            $name = "$($key.GetValue('DisplayName'))"
            if ($name -ceq $product -or $name -ceq $oldPublisher) {
                [pscustomobject]@{
                    Key       = $key.Name
                    Publisher = "$($key.GetValue('Publisher'))"
                    Version   = "$($key.GetValue('DisplayVersion'))"
                    Location  = "$($key.GetValue('InstallLocation'))".Trim('"').TrimEnd('\')
                    Uninstall = "$($key.GetValue('UninstallString'))"
                }
            }
        }
    }
}
function Get-Record([string]$key) {
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    return "$((Get-Item -LiteralPath $key).GetValue(''))"
}
# The program that the task starts, or $null when there is no such task. The
# module, not schtasks /Query: its words are in the machine's language.
function Get-TaskProgram {
    $t = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -ceq $task })
    if ($t.Count -eq 0) { return $null }
    if ($t.Count -ne 1 -or @($t[0].Actions).Count -ne 1) { Fail "the task '$task' exists $($t.Count) times or has more than one action" }
    if ("$($t[0].Principal.RunLevel)" -ne 'Highest') { Fail "the task '$task' runs with '$($t[0].Principal.RunLevel)', expected Highest" }
    return $t[0].Actions[0].Execute.Trim('"')
}
function Get-Files([string]$dir) {
    @(Get-ChildItem -LiteralPath $dir -Recurse -File -Force | Sort-Object FullName |
            ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName })
}
function Show-State([string]$when) {
    Write-Host "   state $when"
    foreach ($e in @(Get-Entries)) { Write-Host ('     entry   "{0}" {1} in {2}   [{3}]' -f $e.Publisher, $e.Version, $e.Location, $e.Key) }
    foreach ($r in @($oldRecord, $newRecord)) {
        $v = Get-Record $r
        Write-Host ('     record  {0} = {1}' -f $r, $(if ($null -eq $v) { '(none)' } else { $v }))
    }
    $t = Get-TaskProgram
    Write-Host ('     task    {0}' -f $(if ($null -eq $t) { '(none)' } else { $t }))
}
function Get-Marker {
    if (-not (Test-Path -LiteralPath $stateKey)) { return $null }
    return (Get-Item -LiteralPath $stateKey).GetValue('LegacyUpgradePending')
}

# ── starting programs ───────────────────────────────────────────────────────

# As a user's PC starts them, without the debug privilege: .NET switches it on
# in this process when Get-Process first looks a process up, and every program
# started from here would inherit it (MR-3027, nsis-msi-era-upgrade.ps1).
function Disable-DebugPrivilege {
    $null = Get-Process -Id $PID
    [System.Diagnostics.Process]::LeaveDebugMode()
}
# One string of arguments, not a list: NSIS wants /D= last and without quotes.
function Start-Bounded([string]$file, [string]$arguments, [string]$what) {
    Disable-DebugPrivilege
    Step "$what`: $(Split-Path -Leaf $file) $arguments"
    $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    $null = $p.Handle # hold the handle, or ExitCode is unreadable once it exits
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { Fail "$what did not finish within $TimeoutSec s" }
    return $p.ExitCode
}

# ── the first start, without a network ──────────────────────────────────────

# Every WebView2 program on this machine: the page in the app's window runs in
# one of them and not in the app, and it can ask our website by itself.
function Get-WebViewPrograms {
    $folders = @(Join-Path $env:SystemRoot 'System32\Microsoft-Edge-WebView')
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:LOCALAPPDATA)) {
        $folders += @(Get-ChildItem -Path (Join-Path $base 'Microsoft\Edge*') -Directory -ErrorAction SilentlyContinue | ForEach-Object FullName)
    }
    foreach ($f in $folders) {
        if (Test-Path -LiteralPath $f) { Get-ChildItem -LiteralPath $f -Recurse -File -Filter $webViewName | ForEach-Object FullName }
    }
}
# One rule for each program, and each is looked up in the set that is in force.
function Block-Outgoing([string[]]$programs) {
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
    foreach ($program in $programs) {
        $rule = New-NetFirewallRule -DisplayName "BirdoVPN upgrade check: no connection for $(Split-Path -Leaf $program)" `
            -Direction Outbound -Program $program -Action Block -Profile Any -Enabled True
        $live = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $rule.Name -ErrorAction SilentlyContinue)
        if ($live.Count -ne 1 -or "$($live[0].Action)" -ne 'Block' -or "$($live[0].Enabled)" -ne 'True') { Fail "the firewall does not block $program" }
        Write-Host "   blocked: $program"
    }
}
# The app, every program started from it, and every WebView2 process, which on
# this machine can only be the app's. Names and paths only.
function Get-AppProcesses([int]$appId) {
    $all = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath)
    $ids = [System.Collections.Generic.HashSet[int]]::new()
    $null = $ids.Add($appId)
    do {
        $before = $ids.Count
        foreach ($p in $all) {
            if ($ids.Contains([int]$p.ParentProcessId) -or $p.Name -eq $webViewName) { $null = $ids.Add([int]$p.ProcessId) }
        }
    } while ($ids.Count -ne $before)
    return @($all | Where-Object { $ids.Contains([int]$_.ProcessId) })
}
# Fails on a WebView2 or app process from a place without a rule, and on a TCP
# connection to outside in any state. Returns the names of the programs.
function Assert-Offline([int]$appId, [string[]]$blocked) {
    $processes = @(Get-AppProcesses $appId)
    foreach ($p in $processes) {
        if ($p.Name -in $exeName, $webViewName -and $p.ExecutablePath -and $p.ExecutablePath -notin $blocked) {
            Fail "$($p.ExecutablePath) runs, and the firewall does not block it"
        }
    }
    $ids = @($processes | ForEach-Object { [int]$_.ProcessId })
    $outside = @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Where-Object { [int]$_.OwningProcess -in $ids -and $_.RemoteAddress -notin '127.0.0.1', '::1', '0.0.0.0', '::' })
    if ($outside.Count -ne 0) {
        $who = @($processes | Where-Object { [int]$_.ProcessId -eq [int]$outside[0].OwningProcess })[0].Name
        Fail "$who has a connection to outside ($($outside[0].State)) although the firewall blocks it"
    }
    return @($processes | ForEach-Object Name | Sort-Object -Unique)
}

# ── the installer's window ──────────────────────────────────────────────────

Add-Type -Namespace BirdoCi -Name Win -UsingNamespace System.Text, System.Collections.Generic -MemberDefinition @'
delegate bool EnumProc(IntPtr hwnd, IntPtr param);
[DllImport("user32.dll")] static extern bool EnumWindows(EnumProc proc, IntPtr param);
[DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, EnumProc proc, IntPtr param);
[DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
[DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
[DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr hwnd);
[DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr hwnd);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr hwnd, StringBuilder text, int size);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr hwnd, uint msg, IntPtr w, StringBuilder l, uint flags, uint ms, out IntPtr result);
[DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW")] static extern IntPtr SendMessageTimeoutPlain(IntPtr hwnd, uint msg, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr result);
[DllImport("user32.dll")] static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);

public class Control { public IntPtr Handle; public int Id; public string Kind; public string Text; public bool Enabled; public bool Checked; }

static string TextOf(IntPtr h) {
    var text = new StringBuilder(2048);
    IntPtr n;
    // WM_GETTEXT, SMTO_ABORTIFHUNG: also for the controls of another program.
    SendMessageTimeoutW(h, 0x000D, (IntPtr)text.Capacity, text, 2, 1000, out n);
    return text.ToString();
}
static string KindOf(IntPtr h) { var t = new StringBuilder(256); GetClassNameW(h, t, 256); return t.ToString(); }

// The visible dialog windows of a program.
public static List<IntPtr> Dialogs(int pid) {
    var found = new List<IntPtr>();
    EnumWindows((h, p) => {
        uint owner; GetWindowThreadProcessId(h, out owner);
        if (owner == (uint)pid && IsWindowVisible(h) && KindOf(h) == "#32770") found.Add(h);
        return true;
    }, IntPtr.Zero);
    return found;
}
// Its visible controls. BM_GETCHECK only for buttons.
public static List<Control> Controls(IntPtr dialog) {
    var found = new List<Control>();
    EnumChildWindows(dialog, (h, p) => {
        if (IsWindowVisible(h)) {
            var c = new Control { Handle = h, Id = GetDlgCtrlID(h), Kind = KindOf(h), Text = TextOf(h), Enabled = IsWindowEnabled(h) };
            if (c.Kind == "Button") { IntPtr s; SendMessageTimeoutPlain(h, 0x00F0, IntPtr.Zero, IntPtr.Zero, 2, 1000, out s); c.Checked = s == (IntPtr)1; }
            found.Add(c);
        }
        return true;
    }, IntPtr.Zero);
    return found;
}
// Posted, not sent: the page about the old version runs the old uninstaller
// before it answers. BM_CLICK for a choice on a page, WM_COMMAND for the
// buttons of the dialog itself.
public static bool Click(IntPtr control) { return PostMessageW(control, 0x00F5, IntPtr.Zero, IntPtr.Zero); }
public static bool Press(IntPtr dialog, int id, IntPtr control) { return PostMessageW(dialog, 0x0111, (IntPtr)id, control); }
'@

$NEXT = 1    # IDOK: Next, Install, Uninstall, Close and Finish are one button
$CANCEL = 2  # IDCANCEL

function Get-Text($controls) { return (@($controls | Where-Object { $_.Text } | ForEach-Object { $_.Text -replace '\s+', ' ' }) -join ' | ') }

# Goes through the pages of the new installer, and of 1.4.45's uninstaller if
# it is started. One page is answered once. Returns the installer's exit code.
function Invoke-Wizard([string]$choice, [bool]$cancel) {
    Disable-DebugPrivilege
    Step "this version, with its window: $(Split-Path -Leaf $New)"
    $p = Start-Process -FilePath $New -PassThru
    $null = $p.Handle
    $pages = [System.Collections.Generic.List[string]]::new()
    $answered = @{}
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    while (-not $p.WaitForExit(400)) {
        if ([DateTime]::UtcNow -gt $deadline) { Fail "the installer's window was still open after $TimeoutSec s; pages seen: $($pages -join ', ')" }
        $programs = @(@{ Id = $p.Id; Who = 'installer' })
        # Run in place (`_?=`), so it is uninstall.exe itself and no copy.
        foreach ($u in @(Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId = $($p.Id)" -Property ProcessId, Name)) {
            $programs += @{ Id = [int]$u.ProcessId; Who = "program $($u.Name)" }
        }
        foreach ($program in $programs) {
            foreach ($dialog in [BirdoCi.Win]::Dialogs($program.Id)) {
                $c = @([BirdoCi.Win]::Controls($dialog))
                $text = Get-Text $c
                $button = @($c | Where-Object { $_.Id -eq $NEXT -and $_.Kind -eq 'Button' })
                $uninstaller = $program.Who -like 'program uninstall*'
                $page = switch -Regex ($text) {
                    'Welcome to BirdoVPN Setup' { 'welcome'; break }
                    'Do not uninstall' { 'old-version'; break }
                    'Choose Install Location' { 'folder'; break }
                    'Completing BirdoVPN Setup' { 'finish'; break }
                    'Uninstallation Complete|Uninstall was completed' { 'old-gone'; break }
                    'Installation Complete|Setup was completed' { 'installed'; break }
                    default { if ($uninstaller -and $text -match 'Uninstall BirdoVPN|will be uninstalled') { 'old-confirm' } else { $null } }
                }
                if ($null -eq $page) {
                    # A page between two others, the files going in, or a message
                    # that nobody expects. A message has no big Cancel page: it
                    # is told once, and the time limit ends the run.
                    if ($text -and -not $answered.ContainsKey("?$text") -and $text -match 'running|Error|Failed|Unable|Abort') {
                        $answered["?$text"] = $true
                        Write-Host "   $($program.Who) says: $text"
                    }
                    continue
                }
                $id = "$($program.Id)/$page"
                if ($answered.ContainsKey($id)) { continue }
                if ($button.Count -ne 1 -or -not $button[0].Enabled) { continue }
                Write-Host "   page $page ($($program.Who)): $text"
                if ($page -eq 'old-version') {
                    $first = @($c | Where-Object { $_.Text -eq 'Uninstall before installing' })
                    $second = @($c | Where-Object { $_.Text -eq 'Do not uninstall' })
                    if ($first.Count -ne 1 -or $second.Count -ne 1) { Fail 'the page about the old version has not the two choices' }
                    if (-not $first[0].Checked) { Fail "'Uninstall before installing' is not chosen when the page comes" }
                    if ($choice -eq 'keep') {
                        $null = [BirdoCi.Win]::Click($second[0].Handle)
                        Start-Sleep -Milliseconds 500
                        $now = @([BirdoCi.Win]::Controls($dialog) | Where-Object { $_.Text -eq 'Do not uninstall' })
                        if ($now.Count -ne 1 -or -not $now[0].Checked) { Fail "'Do not uninstall' could not be chosen" }
                    }
                }
                if ($page -eq 'folder') {
                    $shown = @($c | Where-Object { $_.Kind -eq 'Edit' } | ForEach-Object { $_.Text.TrimEnd('\') })
                    if ($shown -notcontains $folder) { Fail "the folder page shows '$($shown -join ', ')', expected $folder" }
                }
                if ($page -eq 'old-confirm') {
                    # "Delete the application data" stays as it comes: not chosen.
                    if (@($c | Where-Object { $_.Checked -and $_.Text -match 'data' }).Count -ne 0) { Fail 'the old uninstaller wants to delete the app data by itself' }
                }
                if ($page -eq 'finish') {
                    # The app is started by this script later, not by the installer.
                    foreach ($run in @($c | Where-Object { $_.Text -match 'Run BirdoVPN' -and $_.Checked })) { $null = [BirdoCi.Win]::Click($run.Handle) }
                    Start-Sleep -Milliseconds 500
                    if (@([BirdoCi.Win]::Controls($dialog) | Where-Object { $_.Text -match 'Run BirdoVPN' -and $_.Checked }).Count -ne 0) { Fail "'Run BirdoVPN' could not be switched off" }
                }
                $answered[$id] = $true
                $pages.Add($page)
                if ($page -eq 'old-version' -and $cancel) {
                    $stop = @($c | Where-Object { $_.Id -eq $CANCEL -and $_.Kind -eq 'Button' })
                    if ($stop.Count -ne 1) { Fail 'the page about the old version has no Cancel' }
                    $null = [BirdoCi.Win]::Press($dialog, $CANCEL, $stop[0].Handle)
                } else {
                    $null = [BirdoCi.Win]::Press($dialog, $NEXT, $button[0].Handle)
                }
            }
        }
    }
    $script:evidence.pages = $pages -join ' > '
    Write-Host "   pages: $($pages -join ' > '); exit code $($p.ExitCode)"
    return $p.ExitCode
}

# ── 0. the installers, and a machine without BirdoVPN ───────────────────────

Step "the installers"
if ($NewSha256 -notmatch '^[0-9A-Fa-f]{64}$') { Fail "no SHA-256 for $NewVersion was given" }
$Old = (Resolve-Path -LiteralPath $Old).Path
$New = (Resolve-Path -LiteralPath $New).Path
foreach ($f in @(@($Old, $oldSha256, $oldVersion), @($New, $NewSha256.ToUpperInvariant(), $NewVersion))) {
    $sum = (Get-FileHash -LiteralPath $f[0] -Algorithm SHA256).Hash
    if ($sum -ne $f[1]) { Fail "$($f[0]) has the SHA-256 $sum, expected $($f[1])" }
    $sig = Get-AuthenticodeSignature -LiteralPath $f[0]
    if ("$($sig.Status)" -ne 'Valid') { Fail "$($f[0]) has the signature status $($sig.Status)" }
    Write-Host "   $($f[2])  $sum  signed: $($sig.SignerCertificate.Subject)"
}
$evidence.old_sha256 = $oldSha256
$evidence.new_sha256 = $NewSha256.ToUpperInvariant()

Step 'nothing of BirdoVPN is on this machine'
foreach ($t in @($defaultDir, $folder, $oldRecord, $newRecord, $stateKey, $settingsDir)) {
    if (Test-Path -LiteralPath $t) { Fail "$t exists before the first install" }
}
if (@(Get-Entries).Count -ne 0 -or $null -ne (Get-TaskProgram)) { Show-State 'at the start'; Fail 'BirdoVPN is on this machine already' }

# ── 1. 1.4.45 as its user has it ────────────────────────────────────────────

$arguments = if ($folder -ne $defaultDir) { "/S /D=$folder" } else { '/S' }
$rc = Start-Bounded $Old $arguments "install $oldVersion"
if ($rc -ne 0) { Fail "the installer of $oldVersion exited $rc" }

# Launch at login ON: the task with the same words as 1.4.45 makes it
# (commands/settings.rs), and the setting in the app's own file. The file is
# not signed: the first start after such an upgrade takes it over.
$out = & $schtasks /Create /F /TN $task /TR "`"$exe`"" /SC ONLOGON /RL HIGHEST 2>&1
if ($LASTEXITCODE -ne 0) { Fail "schtasks /Create exited $LASTEXITCODE`: $out" }
$null = New-Item -ItemType Directory -Force -Path $settingsDir
$settings = [ordered]@{
    autostart = $true; start_minimized = $true; killswitch_enabled = $false; notifications_enabled = $false
    auto_connect = $false; preferred_server_id = $null; split_tunneling_enabled = $false; split_tunnel_apps = @()
    custom_dns = $null; local_network_sharing = $false; stealth_mode = $false; lockdown_mode = $false
}
[IO.File]::WriteAllText($settingsFile, ($settings | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))

Show-State "with $oldVersion"
$e = @(Get-Entries)
if ($e.Count -ne 1 -or $e[0].Publisher -cne $oldPublisher -or $e[0].Version -ne $oldVersion) { Fail "$oldVersion is not installed as it should be" }
if ((Get-Record $oldRecord) -ne $folder) { Fail "$oldRecord is '$(Get-Record $oldRecord)', expected $folder" }
if ($null -ne (Get-Record $newRecord)) { Fail "$oldVersion wrote $newRecord" }
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "no $exe" }
if ((Get-TaskProgram) -ne $exe) { Fail "the task starts '$(Get-TaskProgram)', expected $exe" }
$filesBefore = @(Get-Files $folder)
$entryBefore = $e[0] | ConvertTo-Json -Compress
$evidence.before = "1 '$($e[0].Publisher)' $($e[0].Version) in $folder"

# ── 2. the upgrade ──────────────────────────────────────────────────────────

$rc = switch ($Way) {
    'window' { Invoke-Wizard 'uninstall' $false }
    'window-keep' { Invoke-Wizard 'keep' $false }
    'cancel' { Invoke-Wizard 'uninstall' $true }
    { $_ -in 'updater', 'folder-updater' } { Start-Bounded $New '/P /UPDATE' "upgrade to $NewVersion" }
    { $_ -in 'silent', 'folder-silent' } { Start-Bounded $New '/S' "upgrade to $NewVersion" }
}
$rc = @($rc)[-1]
$evidence.exit_code = $rc
Show-State "after the way '$Way'"

# ── 3. a cancel leaves everything as it was ─────────────────────────────────

if ($Way -eq 'cancel') {
    if ($evidence.pages -ne 'welcome > old-version') { Fail "the pages were '$($evidence.pages)', expected the page about the old version last" }
    if ($rc -ne 1) { Fail "the cancelled installer exited $rc, expected 1 (cancelled by the user)" }
    $e = @(Get-Entries)
    if ($e.Count -ne 1 -or ($e[0] | ConvertTo-Json -Compress) -cne $entryBefore) { Fail 'the Apps & features entry is not as it was' }
    if ((Get-Record $oldRecord) -ne $folder) { Fail "$oldRecord is not as it was" }
    if ($null -ne (Get-Record $newRecord)) { Fail "$newRecord is left behind by an install that did not happen" }
    if ($null -ne (Get-Marker)) { Fail 'the marker of an upgrade is left behind by an install that did not happen' }
    if ((Get-TaskProgram) -ne $exe) { Fail 'the launch-at-login task is not as it was' }
    $diff = @(Compare-Object -ReferenceObject $filesBefore -DifferenceObject @(Get-Files $folder))
    if ($diff.Count -ne 0) { $diff | ForEach-Object { Write-Host "   $($_.SideIndicator) $($_.InputObject)" }; Fail "$($diff.Count) files are not as they were" }
    $evidence.after = "unchanged: $($filesBefore.Count) files, entry, record and task of $oldVersion"
}

# ── 4. a finished upgrade ───────────────────────────────────────────────────

else {
    if ($rc -ne 0) { Fail "the installer exited $rc" }
    $wanted = @{
        'window'      = 'welcome > old-version > old-confirm > old-gone > folder > installed > finish'
        'window-keep' = 'welcome > old-version > folder > installed > finish'
    }
    if ($wanted.ContainsKey($Way) -and $evidence.pages -ne $wanted[$Way]) { Fail "the pages were '$($evidence.pages)', expected '$($wanted[$Way])'" }

    Step 'one entry, both records, the same folder'
    $e = @(Get-Entries)
    if ($e.Count -ne 1) { Fail "$($e.Count) Apps & features entries, expected 1" }
    if ($e[0].Publisher -cne $newPublisher -or $e[0].Version -ne $NewVersion -or $e[0].Location -ne $folder) {
        Fail "the entry is '$($e[0].Publisher)' $($e[0].Version) in $($e[0].Location), expected '$newPublisher' $NewVersion in $folder"
    }
    foreach ($r in @($newRecord, $oldRecord)) { if ((Get-Record $r) -ne $folder) { Fail "$r is '$(Get-Record $r)', expected $folder" } }
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "no $exe" }
    $fileVersion = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    if ("$fileVersion" -notmatch "^$([regex]::Escape($NewVersion))(\.0)?$") { Fail "$exe says it is version '$fileVersion', expected $NewVersion" }
    if ($folder -ne $defaultDir -and (Test-Path -LiteralPath $defaultDir)) { Fail "$defaultDir exists: a second copy beside the user's own folder" }
    if ((Get-Marker) -ne 1) { Fail 'the marker of an upgrade from an old version is missing: the first start would not take the settings over' }

    Step 'the launch-at-login task'
    $program = Get-TaskProgram
    if ($Way -eq 'window') {
        # 1.4.45's uninstaller deletes it whatever the reason for the uninstall.
        if ($null -ne $program) { Fail "the task is there although $oldVersion's uninstaller ran: this way does not show what it should" }
        $evidence.task_after_install = 'deleted by the old uninstaller'

        # Nothing of this start may reach a server: no account, no request.
        $webViews = @(Get-WebViewPrograms | Sort-Object -Unique)
        if ($webViews.Count -eq 0) { Fail "no $webViewName on this machine, so the page's connections cannot be blocked" }
        $blocked = @($exe) + $webViews
        Block-Outgoing $blocked
        if (@(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($webViewName)) -ErrorAction SilentlyContinue).Count -ne 0) { Fail 'a WebView2 of another program runs already' }
        Step "the first start of $NewVersion (outgoing connections blocked)"
        Disable-DebugPrivilege
        $app = Start-Process -FilePath $exe -PassThru
        $null = $app.Handle
        $deadline = [DateTime]::UtcNow.AddSeconds(120)
        $seen = @()
        do {
            Start-Sleep -Milliseconds 500
            $program = Get-TaskProgram
            $seen = @($seen + @(Assert-Offline $app.Id $blocked) | Sort-Object -Unique)
            if ($app.HasExited) { Fail "the app ended with exit code $($app.ExitCode)" }
        } while ($null -eq $program -and [DateTime]::UtcNow -lt $deadline)
        # The app first, so that it starts nothing again. The rules stay.
        $left = @(Get-AppProcesses $app.Id | ForEach-Object { [int]$_.ProcessId } | Where-Object { $_ -ne $app.Id })
        Stop-Process -Id $app.Id -Force
        foreach ($id in $left) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
        $evidence.task_after_start = "$program"
        $evidence.blocked = $blocked.Count
        $evidence.programs_of_the_start = $seen -join ', '
    }
    if ($null -eq $program) { Fail "the task '$task' is missing" }
    if ($program -ne $exe) { Fail "the task starts '$program', expected $exe" }
    Write-Host "   '$task' starts $program"
    $evidence.after = "1 '$($e[0].Publisher)' $($e[0].Version) in $folder, both records, task present"
}

$line = $evidence | ConvertTo-Json -Compress
Write-Host "RESULT $line"
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Value "- **$Way**: $($evidence.after)" }
Write-Host "VERDICT: PASS $Way"
exit 0

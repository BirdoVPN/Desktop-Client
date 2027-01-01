# MR-3224: what goes on while an installer waits for a program that has the exe
# open. nsis-msi-era-upgrade.ps1 starts this beside the upgrade with the short
# hold and prints what it saw when the installer left no line about its wait
# (seen once; 682 upgrades on five runners did not show it again).
#
#   . scripts/ci/install-wait-watch.ps1     Get-FileHolder and the functions below
#   pwsh -File install-wait-watch.ps1 -WatchedExe ... -WatchOut ... -WatchStop ...
#                                           the watcher itself, a process of its own
#
# The watcher only reads: Restart Manager's answer for the exe twice a second,
# and the registry value ten times a second. It writes one line per change, with
# the time (UTC): values, program names and process ids; no command line, no
# environment, no path. It ends with the stop file, or by itself after $WatchSec.
#
# The parameters have names of their own: a script that loads this file gets them
# as empty variables.
param(
    [string]$WatchedExe,
    [string]$WatchOut,
    [string]$WatchStop,
    [string]$WatchHive = 'LocalMachine',
    [string]$WatchKey = 'SOFTWARE\BirdoVPN',         # utils/protected_dir.rs STATE_KEY
    [string]$WatchValue = 'LastInstallWait',         # nsis-hooks.nsh BIRDO_INSTALL_WAIT_VALUE
    [int]$WatchSec = 240
)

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

if ($WatchedExe) {
    $ErrorActionPreference = 'Stop'
    # As the installer asks: with the debug privilege Restart Manager may close
    # almost any program (nsis-msi-era-upgrade.ps1, Disable-DebugPrivilege).
    try { [System.Diagnostics.Process]::LeaveDebugMode() } catch { $null = $_ }
    Add-Type -Namespace BirdoCi -Name RegistryKeyTime -MemberDefinition @'
[DllImport("advapi32.dll")]
static extern int RegQueryInfoKeyW(Microsoft.Win32.SafeHandles.SafeRegistryHandle key, IntPtr name, IntPtr nameLength, IntPtr reserved, IntPtr keys, IntPtr keyLength, IntPtr classLength, IntPtr values, IntPtr valueNameLength, IntPtr valueLength, IntPtr security, out long written);
public static string Read(Microsoft.Win32.SafeHandles.SafeRegistryHandle key) {
    long written;
    int rc = RegQueryInfoKeyW(key, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out written);
    return rc == 0 ? System.DateTime.FromFileTimeUtc(written).ToString("HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture) : "unknown (error " + rc + ")";
}
'@
    $writer = New-Object System.IO.StreamWriter($WatchOut, $false)
    $writer.AutoFlush = $true
    $last = @{}
    function Write-Change([string]$what, [string]$value) {
        if ($last.ContainsKey($what) -and $last[$what] -ceq $value) { return }
        $last[$what] = $value
        $writer.WriteLine(('{0:HH:mm:ss.fff} {1}: {2}' -f [DateTime]::UtcNow, $what, $value))
    }
    function Read-Views {
        foreach ($bits in 64, 32) {
            $text = try {
                $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($WatchHive, "Registry$bits")
                $key = $root.OpenSubKey($WatchKey)
                if ($null -eq $key) { 'no key' } else {
                    $value = $key.GetValue($WatchValue)
                    '{0}, key written {1}' -f $(if ($null -eq $value) { 'no value' } else { "'$value'" }), [BirdoCi.RegistryKeyTime]::Read($key.Handle)
                    $key.Dispose()
                }
                $root.Dispose()
            } catch { "not readable ($($_.Exception.GetType().Name))" }
            Write-Change "$WatchValue ($bits-bit view)" $text
        }
    }
    $end = [DateTime]::UtcNow.AddSeconds($WatchSec)
    $askNext = [DateTime]::MinValue
    do {
        $stop = [System.IO.File]::Exists($WatchStop) -or [DateTime]::UtcNow -ge $end # then one last look
        if ($stop -or [DateTime]::UtcNow -ge $askNext) {
            Write-Change 'the exe is open in' (Get-FileHolder $WatchedExe).Text
            $askNext = [DateTime]::UtcNow.AddMilliseconds(500)
        }
        Read-Views
        if (-not $stop) { [System.Threading.Thread]::Sleep(100) }
    } until ($stop)
    $writer.Dispose()
    exit 0
}

$installWatchScript = $PSCommandPath
$script:installWatch = $null
# Returns when the watcher has had its first look. A watcher that does not start
# is said and changes nothing: the checks do not ask it.
function Start-InstallWatch([string]$file, [string]$folder, [string[]]$more = @()) {
    $script:installWatch = $null
    $out = Join-Path $folder 'install-wait-watch.txt'
    $stop = Join-Path $folder 'install-wait-watch.stop'
    try {
        Remove-Item -LiteralPath $out, $stop -Force -ErrorAction SilentlyContinue
        $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList (@(
                '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$installWatchScript`"",
                '-WatchedExe', "`"$file`"", '-WatchOut', "`"$out`"", '-WatchStop', "`"$stop`"") + $more)
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        while (-not ((Test-Path -LiteralPath $out) -and (Get-Item -LiteralPath $out).Length -gt 0)) {
            if ($p.HasExited -or [DateTime]::UtcNow -ge $deadline) { throw 'no first look' }
            Start-Sleep -Milliseconds 100
        }
        $script:installWatch = @{ Process = $p; Out = $out; Stop = $stop }
    } catch { Write-Host "   the watcher (MR-3224) did not start: $($_.Exception.GetType().Name)" }
}
# Ends the watcher, and gives the lines it wrote.
function Stop-InstallWatch {
    $watch = $script:installWatch
    $script:installWatch = $null
    if ($null -eq $watch) { return }
    try {
        Set-Content -LiteralPath $watch.Stop -Value 'stop'
        if (-not $watch.Process.WaitForExit(20000)) { $watch.Process.Kill(); $watch.Process.WaitForExit() }
        Get-Content -LiteralPath $watch.Out
    } catch { Write-Host "   the watcher (MR-3224) did not end well: $($_.Exception.GetType().Name)" }
}

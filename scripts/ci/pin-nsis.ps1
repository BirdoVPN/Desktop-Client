# ============================================================================
# The NSIS toolset the Tauri bundler builds the Windows installer with, pinned
# by SHA-256 here (MR-2359). release.yml (build-windows) and nsis-installer.yml
# run it before `tauri build`, and again with -Verify after it.
#
# WHY: the bundler downloads NSIS itself, into <LOCALAPPDATA>\tauri\NSIS, and
# checks it against SHA-1 values compiled into the CLI. The locked
# @tauri-apps/cli 2.12.6 is built from tauri-bundler 2.10.6
# (crates/tauri-bundler/src/bundle/windows/nsis/mod.rs at tauri-cli-v2.12.6):
#   NSIS_URL               .../binary-releases/releases/download/nsis-3.13/nsis-3.13.zip
#   NSIS_SHA1              DB14F8AF2EA346B786C6AE19343F61AAF5E09B8E
#   NSIS_TAURI_UTILS_URL   .../nsis-tauri-utils/releases/download/nsis_tauri_utils-v0.5.3/nsis_tauri_utils.dll
#   NSIS_TAURI_UTILS_SHA1  75197FEE3C6A814FE035788D1C34EAD39349B860
# This script puts exactly those files in place first, checked against the
# SHA-256 below as well as the bundler's SHA-1, so the bundler finds a valid
# toolset and uses it instead of downloading one. -Verify then proves the
# bundler did not replace it.
#
# These pins hold for @tauri-apps/cli 2.12.6 ONLY. Another CLI may download
# another NSIS, or look for it somewhere else and never touch this one, so
# both modes refuse to run unless node_modules/@tauri-apps/cli/package.json
# says exactly 2.12.6 (review round 1 on #501). A CLI bump (#496) must re-pin here
# in the same PR.
#
#   pin-nsis.ps1            check the CLI, provision <LOCALAPPDATA>\tauri\NSIS,
#                           write the toolset manifest to
#                           $env:RUNNER_TEMP\nsis-toolset.sha256
#   pin-nsis.ps1 -Verify    check the CLI; every file the manifest lists still
#                           hashes the same, the toolset holds no file it does
#                           not list, and <LOCALAPPDATA>\tauri holds nothing but
#                           NSIS (no WiX, no WebView2 installer, no second NSIS)
#   -CliPackageJson <path>  the CLI's package.json (default: the repository's
#                           node_modules, which npm ci fills before this runs)
# Self-test: scripts/ci/pin-nsis.tests.ps1 (nsis-installer.yml runs it).
# ============================================================================
param(
  [switch]$Verify,
  [string]$CliPackageJson = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The CLI these pins are for: tauri-cli-v2.12.6 builds tauri-bundler 2.10.6.
$PinnedCli = '2.12.6'
if (-not $CliPackageJson) {
  $CliPackageJson = Join-Path $PSScriptRoot '..\..\node_modules\@tauri-apps\cli\package.json'
}
$rePin = "Re-pin for the new CLI in the same PR (#496): read NSIS_URL, NSIS_SHA1, NSIS_TAURI_UTILS_URL, " +
  "NSIS_TAURI_UTILS_SHA1, NSIS_REQUIRED_FILES and the makensis.exe it runs from " +
  "crates/tauri-bundler/src/bundle/windows/nsis/mod.rs at the new tauri-cli tag, then update every pin " +
  "in scripts/ci/pin-nsis.ps1, `$PinnedCli and BUILD-INSTRUCTIONS.md together."
if (-not (Test-Path -LiteralPath $CliPackageJson -PathType Leaf)) {
  throw "no @tauri-apps/cli package.json at ${CliPackageJson}: run npm ci first. The NSIS pins are for CLI $PinnedCli."
}
$cliPackage = Get-Content -LiteralPath $CliPackageJson -Raw | ConvertFrom-Json
$cliVersion = if ($cliPackage.PSObject.Properties.Name -contains 'version') { [string]$cliPackage.version } else { '(no version)' }
if ($cliVersion -ne $PinnedCli) {
  throw "@tauri-apps/cli is $cliVersion, but the NSIS pins in scripts/ci/pin-nsis.ps1 are for $PinnedCli (tauri-bundler 2.10.6). $rePin"
}

$NsisZipUrl = 'https://github.com/tauri-apps/binary-releases/releases/download/nsis-3.13/nsis-3.13.zip'
$NsisZipSha256 = 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8'
$NsisZipSha1 = 'db14f8af2ea346b786c6ae19343f61aaf5e09b8e'
$NsisZipRoot = 'nsis-3.13'
$UtilsUrl = 'https://github.com/tauri-apps/nsis-tauri-utils/releases/download/nsis_tauri_utils-v0.5.3/nsis_tauri_utils.dll'
$UtilsSha256 = '5ba143b5db4a87d32d6e7802e033330aae56cbceabe0d1e3ba41948385ad4709'
$UtilsSha1 = '75197fee3c6a814fe035788d1c34ead39349b860'

if (-not $env:LOCALAPPDATA) { throw 'LOCALAPPDATA is not set' }
$tmp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$tools = Join-Path $env:LOCALAPPDATA 'tauri'
$nsis = Join-Path $tools 'NSIS'
$manifest = Join-Path $tmp 'nsis-toolset.sha256'

function Get-Sha([string]$Path, [string]$Algorithm = 'SHA256') {
  (Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash.ToLowerInvariant()
}

# Relative path (forward slashes) and SHA-256 of every file under the toolset.
function Get-Toolset {
  Get-ChildItem -LiteralPath $nsis -Recurse -File -Force |
    Sort-Object FullName |
    ForEach-Object {
      $rel = $_.FullName.Substring($nsis.Length + 1).Replace('\', '/')
      '{0}  {1}' -f (Get-Sha $_.FullName), $rel
    }
}

function Get-Pinned([string]$Url, [string]$Out, [string]$Sha256, [string]$Sha1) {
  for ($i = 1; ; $i++) {
    try { Invoke-WebRequest -Uri $Url -OutFile $Out -UseBasicParsing; break }
    catch { if ($i -ge 3) { throw }; Write-Host "download failed ($_), retry $i of 2"; Start-Sleep -Seconds 5 }
  }
  $got = Get-Sha $Out
  if ($got -ne $Sha256) { throw "$Url hashes to $got, pinned SHA-256 is $Sha256" }
  $got1 = Get-Sha $Out 'SHA1'
  if ($got1 -ne $Sha1) { throw "$Url SHA-1 is $got1, the bundler expects ${Sha1}: the CLI moved, update these pins" }
}

if ($Verify) {
  if (-not (Test-Path -LiteralPath $manifest)) { throw "no manifest at ${manifest}: run pin-nsis.ps1 before the build" }
  if (-not (Test-Path -LiteralPath $nsis)) { throw "$nsis is gone after the build" }
  $want = Get-Content -LiteralPath $manifest
  $have = @(Get-Toolset)
  $diff = Compare-Object -ReferenceObject $want -DifferenceObject $have
  if ($diff) {
    $diff | ForEach-Object { Write-Host ("{0} {1}" -f $_.SideIndicator, $_.InputObject) }
    throw "the bundler changed the pinned NSIS toolset in $nsis (<= pinned, => now): it downloaded its own. Update the pins in scripts/ci/pin-nsis.ps1 for the new CLI."
  }
  # Anything else under the tools directory is a tool the bundler fetched that
  # no pin covers (WiX, a WebView2 bootstrapper or installer, another NSIS).
  $others = @(Get-ChildItem -LiteralPath $tools -Force | Where-Object { $_.Name -ne 'NSIS' } | ForEach-Object { $_.Name })
  if ($others.Count -gt 0) {
    throw "$tools holds more than the pinned NSIS after the build: $($others -join ', '). The bundler fetched a tool no pin covers; pin it in scripts/ci/pin-nsis.ps1 or stop the build fetching it."
  }
  Write-Host "NSIS toolset unchanged by the build: $($have.Count) files match the pinned manifest, and $tools holds nothing else"
  exit 0
}

New-Item -ItemType Directory -Force -Path $tools | Out-Null
if (Test-Path -LiteralPath $nsis) { Remove-Item -LiteralPath $nsis -Recurse -Force }
$extract = Join-Path $tmp 'nsis-pinned'
if (Test-Path -LiteralPath $extract) { Remove-Item -LiteralPath $extract -Recurse -Force }

$zip = Join-Path $tmp 'nsis-3.13.zip'
Get-Pinned $NsisZipUrl $zip $NsisZipSha256 $NsisZipSha1
Expand-Archive -LiteralPath $zip -DestinationPath $extract
Move-Item -LiteralPath (Join-Path $extract $NsisZipRoot) -Destination $nsis

# The bundler puts the plugin here (get_and_extract_nsis) and checks it there.
$plugin = Join-Path $nsis 'Plugins\x86-unicode\additional'
New-Item -ItemType Directory -Force -Path $plugin | Out-Null
Get-Pinned $UtilsUrl (Join-Path $plugin 'nsis_tauri_utils.dll') $UtilsSha256 $UtilsSha1

# The files the bundler requires before it accepts an existing toolset
# (NSIS_REQUIRED_FILES); a missing one would make it delete ours and download.
foreach ($f in @('makensis.exe', 'Bin/makensis.exe', 'NSIS.exe', 'Stubs/lzma-x86-unicode', 'Stubs/lzma_solid-x86-unicode',
    'Plugins/x86-unicode/additional/nsis_tauri_utils.dll', 'Include/MUI2.nsh', 'Include/FileFunc.nsh', 'Include/x64.nsh',
    'Include/nsDialogs.nsh', 'Include/WinMessages.nsh', 'Include/Win/COM.nsh', 'Include/Win/Propkey.nsh',
    'Include/Win/RestartManager.nsh')) {
  if (-not (Test-Path -LiteralPath (Join-Path $nsis $f))) { throw "pinned NSIS lacks $f, which the bundler requires" }
}

Get-Toolset | Set-Content -LiteralPath $manifest -Encoding ascii
Write-Host "Pinned NSIS 3.13 ($NsisZipSha256) + nsis_tauri_utils 0.5.3 ($UtilsSha256) in $nsis"
# tauri-bundler 2.10.6 runs the top-level makensis.exe (nsis/mod.rs:
# Command::new(nsis_toolset_path.join("makensis.exe"))), not Bin\makensis.exe.
Write-Host "makensis.exe (the one the bundler runs): $(Get-Sha (Join-Path $nsis 'makensis.exe'))"
Write-Host "Toolset manifest: $((Get-Content -LiteralPath $manifest).Count) files -> $manifest"

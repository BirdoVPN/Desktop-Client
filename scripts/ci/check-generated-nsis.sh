#!/usr/bin/env bash
# ============================================================================
# Inspects what `tauri build --bundles nsis` GENERATED: the installer, and the
# NSIS script the bundler rendered and handed to makensis
# (.github/workflows/nsis-installer.yml runs this after a real build).
#
# scripts/ci/check-nsis-hook-macros.sh reads the template strings compiled
# into the @tauri-apps/cli binary. This reads the rendered output, which is
# what actually ships:
#   1. exactly one <productName>_<version>_x64-setup.exe was produced;
#   2. installer.nsi !includes the hook file (the same bytes as
#      src-tauri/nsis-hooks.nsh). Without the include every hook is gone and
#      the installer still builds;
#   3. every NSIS_HOOK_* macro the hook file defines is one the generated
#      template invokes. The template wraps each call in !ifmacrodef, so a
#      renamed or misspelt hook is skipped without a word. A definition is
#      read whatever the whitespace after !macro, and with its whole name
#      (NSIS_HOOK_PREINSTALL2 is not NSIS_HOOK_PREINSTALL);
#   4. the hook calls CheckIfAppIsRunning on exactly one line, exactly as the
#      generated template does, in the full-path form
#      "$INSTDIR\${MAINBINARYNAME}.exe". tauri-bundler 2.10.0 (@tauri-apps/cli
#      2.12) turned the macro's first parameter from an executable name into a
#      path for Restart Manager; the hook's bare name still compiled and
#      silently matched nothing (REVIEW-WIN2-008). The line count is what
#      catches a second call the form comparison cannot see, such as one with
#      unquoted arguments;
#   5. the hook starts BirdoVPN after a failed in-app update (MR-3026) on
#      exactly one line, with the very call the generated template makes after a
#      successful one (.onInstSuccess), and in no other way. That call decides
#      with whose rights the app runs; another one must not slip in here;
#   6. the old files that the hook moves aside before the copy (MR-3479,
#      BirdoOurFile) are exactly the files that the generated Install section
#      writes. The old one of a file that the hook does not know can stay, and a
#      silent install still ends with 0: NSIS skips what it cannot write.
#
# NSIS keywords are case-insensitive: `!Macro`, `!INSERTMACRO` and `!Include`
# compile like the lower-case forms. Every keyword is therefore matched in any
# case, and a call written in another case is compared in the template's
# lower-case form. Macro names and arguments still have to match exactly.
#
# Usage, from the repo root after the build:
#   check-generated-nsis.sh [nsis-dir] [hook] [bundle-dir]
# Defaults: src-tauri/target/release/nsis/x64, src-tauri/nsis-hooks.nsh,
# src-tauri/target/release/bundle/nsis. Self-test (run by the same job):
# scripts/ci/check-generated-nsis.tests.sh.
# ============================================================================
set -euo pipefail

nsis_dir=${1:-src-tauri/target/release/nsis/x64}
hook=${2:-src-tauri/nsis-hooks.nsh}
bundle_dir=${3:-src-tauri/target/release/bundle/nsis}

# Literal NSIS text, not shell expansions.
# shellcheck disable=SC2016
want_call='!insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"'
# The keywords in any case. Bracket expressions behave the same in every grep
# and sed (GNU on the runners, BSD on a Mac), unlike grep -i or sed's I flag.
kw_include='![Ii][Nn][Cc][Ll][Uu][Dd][Ee]'
kw_macro='![Mm][Aa][Cc][Rr][Oo]'
kw_insertmacro='![Ii][Nn][Ss][Ee][Rr][Tt][Mm][Aa][Cc][Rr][Oo]'
call_re="$kw_insertmacro"' CheckIfAppIsRunning "[^"]*" "[^"]*"'
# Any call at all, whatever its arguments: call_re only sees the quoted form.
any_call_re="^[[:space:]]*$kw_insertmacro"'[[:space:]]+CheckIfAppIsRunning([[:space:]]|$)'

fail() {
  echo "::error::check-generated-nsis: $*"
  exit 1
}
# The bundler writes its .nsi/.nsh files as UTF-8 with a BOM, and a Windows
# checkout gives the hook CRLF line endings: compare plain text.
plain() { sed -e '1s/^\xEF\xBB\xBF//' -e 's/\r$//' "$1"; }
# An !include path as the .nsi spells it (absolute Windows, or relative to the
# script's own folder) -> a path this shell can open.
resolve() {
  case "$1" in
    [A-Za-z]:[\\/]* | /*)
      if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\n' "$1"; fi
      ;;
    *) printf '%s/%s\n' "$nsis_dir" "${1//\\//}" ;;
  esac
}
lines() { if [ -z "$1" ]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi; }
# A call as the template spells it: the keyword in lower case.
lower_kw() { sed "s/^$kw_insertmacro /!insertmacro /"; }

nsi="$nsis_dir/installer.nsi"
[ -f "$nsi" ] || fail "no generated script at $nsi - did tauri build the nsis bundle?"
[ -f "$hook" ] || fail "hook file missing: $hook"

# -- 1. the installer ---------------------------------------------------------
product=$(node -p "require('./src-tauri/tauri.conf.json').productName")
version=$(node -p "require('./src-tauri/tauri.conf.json').version")
shopt -s nullglob
installers=("$bundle_dir"/*-setup.exe)
shopt -u nullglob
[ "${#installers[@]}" -eq 1 ] || fail "expected one *-setup.exe in $bundle_dir, found ${#installers[@]}"
name=${installers[0]##*/}
[ "$name" = "${product}_${version}_x64-setup.exe" ] ||
  fail "the installer is $name; tauri.conf.json says ${product}_${version}_x64-setup.exe"
size=$(wc -c <"${installers[0]}" | tr -d ' ')
[ "$size" -gt 1000000 ] || fail "$name is only $size bytes"
echo "OK 1/6 installer: $name ($size bytes)"

# -- 2. the hook file is included --------------------------------------------
included=()
while IFS= read -r inc; do
  path=$(resolve "$inc")
  if [ -f "$path" ] && cmp -s "$path" "$hook"; then included+=("$inc"); fi
done < <(plain "$nsi" | sed -n 's/^[[:space:]]*'"$kw_include"' "\([^"]*\)"[[:space:]]*$/\1/p')
[ "${#included[@]}" -eq 1 ] ||
  fail "installer.nsi includes $hook ${#included[@]} times (want 1): bundle.windows.nsis.installerHooks is not reaching the bundler, so no hook is in the installer"
echo "OK 2/6 installer.nsi includes ${included[0]} (the same bytes as $hook)"

# -- 3. every hook the file defines is one the template invokes --------------
defined=$(plain "$hook" | sed -n 's/^[[:space:]]*'"$kw_macro"'[[:space:]]\{1,\}\(NSIS_HOOK_[A-Za-z0-9_]*\).*$/\1/p' | sort -u)
invoked=$(plain "$nsi" | sed -n 's/^[[:space:]]*'"$kw_insertmacro"'[[:space:]]\{1,\}\(NSIS_HOOK_[A-Za-z0-9_]*\)[[:space:]]*$/\1/p' | sort -u)
[ -n "$defined" ] || fail "$hook defines no NSIS_HOOK_* macro"
[ -n "$invoked" ] || fail "installer.nsi invokes no NSIS_HOOK_* macro: the bundler's hook points changed - re-check $hook by hand"
dead=$(comm -23 <(printf '%s\n' "$defined") <(printf '%s\n' "$invoked") | tr '\n' ' ')
[ -z "$dead" ] ||
  fail "hook never invoked: $hook defines [ ${dead}] but the generated template invokes only [ $(tr '\n' ' ' <<<"$invoked")]; !ifmacrodef skips the rest silently"
echo "OK 3/6 hooks defined and invoked: $(tr '\n' ' ' <<<"$defined")"

# -- 4. CheckIfAppIsRunning: the template's form, and the full path ----------
sig=$(cat "$nsis_dir"/*.nsh | tr -d '\r' | grep -oE "$kw_macro"' CheckIfAppIsRunning [A-Za-z_]+ [A-Za-z_]+' | sort -u || true)
template=$(plain "$nsi" | grep -oE "$call_re" | lower_kw | sort -u || true)
ours=$(plain "$hook" | grep -oE "$call_re" | lower_kw | sort -u || true)
call_lines=$(plain "$hook" | grep -cE "$any_call_re" || true)
echo "   generated macro:  ${sig:-<not found>}"
echo "   template calls:   ${template:-<not found>}"
echo "   hook calls:       ${ours:-<not found>} (on $call_lines line(s))"
[ -n "$sig" ] || fail "no CheckIfAppIsRunning macro in the generated $nsis_dir/*.nsh - the hook's call cannot compile against it; re-check by hand"
[ "$call_lines" -eq 1 ] ||
  fail "$hook calls CheckIfAppIsRunning on $call_lines lines (want exactly 1): the form checks below see only calls with quoted arguments, so any other call would ship unchecked"
[ "$(lines "$template")" -eq 1 ] ||
  fail "the generated template calls CheckIfAppIsRunning in $(lines "$template") forms (want 1) - decide by hand which one the hook must use"
[ "$(lines "$ours")" -eq 1 ] || fail "$hook calls CheckIfAppIsRunning in $(lines "$ours") forms (want 1; REVIEW-WIN2-008 depends on it)"
[ "$ours" = "$template" ] ||
  fail "call form mismatch: $hook calls [$ours] but the generated template ($sig) calls [$template]"
[ "$ours" = "$want_call" ] ||
  fail "call form mismatch: $hook calls [$ours]; the uninstall hook must pass the full path [$want_call]"
echo "OK 4/6 the hook calls CheckIfAppIsRunning exactly as the generated template does, with the full path"

# -- 5. the restart after a failed update: the template's own call -----------
# Literal NSIS text, not shell expansions.
# shellcheck disable=SC2016
want_start='nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" "$R0"'
# Every command of the hook that can start a program (NSIS commands and plugin
# calls are case-insensitive), without the runs that only do one job and end:
# the exe's *-and-exit flags, msiexec and schtasks.
starts=$(plain "$hook" | sed 's/^[[:space:]]*//' |
  grep -iE '^(Exec|ExecWait|ExecShell|ExecShellWait|nsExec::[A-Za-z]+|nsis_tauri_utils::RunAsUser)[[:space:]]' |
  grep -vE -- '--(reconcile|remove-leftovers)-and-exit|msiexec\.exe" /x |schtasks /Delete ' || true)
after_success=$(plain "$nsi" | sed -n '/^[[:space:]]*Function \.onInstSuccess[[:space:]]*$/,/^[[:space:]]*FunctionEnd/p' |
  sed 's/^[[:space:]]*//' | grep -F 'RunAsUser' || true)
echo "   after a successful update: ${after_success:-<not found>}"
echo "   after a failed one:        ${starts:-<not found>}"
[ "$after_success" = "$want_start" ] ||
  fail "the generated template no longer restarts the app with [$want_start] after an update - decide by hand how $hook must do it after a failed one"
[ "$starts" = "$want_start" ] ||
  fail "restart mismatch: $hook starts programs with [$starts], expected exactly the template's [$want_start]"
echo "OK 5/6 after a failed update the hook starts BirdoVPN as the template does after a successful one"

# -- 6. the old files that step aside are the files the setup writes ---------
# Literal NSIS text, not shell expansions.
# shellcheck disable=SC2016
{
  writes=$(plain "$nsi" | sed -n '/^[[:space:]]*Section Install[[:space:]]*$/,/^[[:space:]]*SectionEnd/p' |
    sed 's/^[[:space:]]*//' | grep -iE '^(File|WriteUninstaller)[[:space:]]' || true)
  main_src=$(plain "$nsi" | sed -n 's/^[[:space:]]*!define MAINBINARYSRCPATH "\([^"]*\)"[[:space:]]*$/\1/p')
  main_exe=$(plain "$hook" | sed -n 's/^!define BIRDO_MAIN_EXE "\([^"]*\)"[[:space:]]*$/\1/p')
  main_name=${main_src##*[\\/]}
  # The three forms the template has: the exe, a resource, the uninstaller.
  written=$(printf '%s\n' "$writes" | sed -n \
    -e 's/^File "\${MAINBINARYSRCPATH}"[[:space:]]*$/'"$main_name"'/p' \
    -e 's/^File \/a "\/oname=\([^"]*\)" "[^"]*"[[:space:]]*$/\1/p' \
    -e 's/^WriteUninstaller "\$INSTDIR\\\([^"]*\)"[[:space:]]*$/\1/p' | LC_ALL=C sort)
  aside=$(plain "$hook" | sed -n '/^Function BirdoOurFile[[:space:]]*$/,/^FunctionEnd/p' |
    sed -n 's/^[[:space:]]*StrCpy \$0 "\([^"]*\)"[[:space:]]*$/\1/p' |
    sed 's/^\${BIRDO_MAIN_EXE}$/'"$main_exe"'/' | LC_ALL=C sort)
  aside_count=$(plain "$hook" | sed -n 's/^!define BIRDO_OUR_FILES \([0-9]*\)[[:space:]]*$/\1/p')
}
echo "   the setup writes:  $(tr '\n' ' ' <<<"$written")"
echo "   stepping aside:    $(tr '\n' ' ' <<<"$aside") (BIRDO_OUR_FILES ${aside_count:-<not found>})"
[ "$(lines "$writes")" -eq "$(lines "$written")" ] ||
  fail "the generated Install section has $(lines "$writes") File and WriteUninstaller lines, and this check can read $(lines "$written") of them - re-check BirdoOurFile in $hook by hand"
if [ -z "$written" ] || [ "$written" != "$aside" ]; then
  fail "BirdoOurFile in $hook does not name exactly the files the setup writes (both lists above): the old one of a file it leaves out can stay behind a silent install that ends with 0 (MR-3479)"
fi
[ "$(lines "$aside")" = "$aside_count" ] ||
  fail "BIRDO_OUR_FILES in $hook is ${aside_count:-<not found>}, but BirdoOurFile names $(lines "$aside") files"
echo "OK 6/6 the old files that step aside are the files the setup writes"

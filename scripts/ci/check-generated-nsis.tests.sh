#!/usr/bin/env bash
# ============================================================================
# Self-test for scripts/ci/check-generated-nsis.sh, run by nsis-installer.yml
# right after the real check, against COPIES of the script the build just
# generated. A gate that can be edited into a no-op is worse than none, so
# every run proves that the regressions it exists for still fail it:
#
#   pass  the generated script and the repo's hook, unmodified
#   fail  the hook calls CheckIfAppIsRunning with the bare "${MAINBINARYNAME}.exe"
#         (REVIEW-WIN2-008: what tauri-bundler 2.10.0 silently broke)
#   fail  the template calls it in a form the hook does not (the next bundler change)
#   fail  the template AND the hook both use the bare name: they agree, and
#         the hook still does not pass the full path
#   fail  the hook adds a second, unquoted call, which the form comparison
#         cannot see; also when that call spells the keyword !INSERTMACRO
#   pass  the hook's one call spells the keyword !INSERTMACRO (NSIS keywords
#         are case-insensitive: it is the same call)
#   fail  a hook macro is renamed (the template's !ifmacrodef skips it silently),
#         also behind two spaces or a tab after !macro, by a suffix
#         (NSIS_HOOK_PREUNINSTALL2 must not read as NSIS_HOOK_PREUNINSTALL),
#         and behind a mixed-case !Macro
#   fail  the script no longer includes the hook (installerHooks not applied)
#   fail  the hook's restart after a failed update (MR-3026) is not the
#         template's: another command, other arguments, a second start, none,
#         or the template's own call has changed
#   fail  the hook moves other files aside than the setup writes (MR-3479): the
#         generated script writes one more, one fewer, or one in a form the check
#         cannot read; the hook names a wrong one, or counts wrong
#
# Usage, from the repo root after the build:
#   check-generated-nsis.tests.sh [nsis-dir] [hook] [bundle-dir]   (defaults as the check's)
# ============================================================================
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check="$here/check-generated-nsis.sh"
nsis_dir=${1:-src-tauri/target/release/nsis/x64}
hook=${2:-src-tauri/nsis-hooks.nsh}
bundle_dir=${3:-src-tauri/target/release/bundle/nsis}

base=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
if command -v cygpath >/dev/null 2>&1; then base=$(cygpath -u "$base"); fi
work=$(mktemp -d "$base/nsis-check-selftest.XXXXXX")
trap 'rm -rf "$work"' EXIT

failures=0
bad() {
  echo "::error::check-generated-nsis self-test: $*"
  failures=$((failures + 1))
}
# A path the generated script could !include (drive-letter form on Windows).
nsis_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi; }

# fixture <name>: $work/<name>/x64 = a copy of the generated folder whose
# hook !include points at $work/<name>/nsis-hooks.nsh, a copy of the hook.
fixture() {
  local d="$work/$1"
  mkdir -p "$d"
  cp -R "$nsis_dir" "$d/x64"
  cp "$hook" "$d/nsis-hooks.nsh"
  local to n
  to=$(nsis_path "$d/nsis-hooks.nsh")
  n=$(grep -c '^[[:space:]]*!include ".*nsis-hooks\.nsh"' "$d/x64/installer.nsi" || true)
  [ "$n" -eq 1 ] || {
    echo "::error::check-generated-nsis self-test: the generated installer.nsi has $n nsis-hooks.nsh includes - cannot build fixtures"
    exit 1
  }
  sed -i "s|^\([[:space:]]*!include \"\).*nsis-hooks\.nsh\"|\1$to\"|" "$d/x64/installer.nsi"
}

# mutate <file> <sed-expr> <text that must appear afterwards>: a mutation
# that silently fails to apply would turn a must-fail case into a pass.
mutate() {
  sed -i "$2" "$1"
  grep -qF -- "$3" "$1" || {
    echo "::error::check-generated-nsis self-test: mutation '$2' did not apply to $1"
    exit 1
  }
}

# expect <pass|fail> <name> [error text the failure must carry]
expect() {
  local want=$1 name=$2 needle=${3:-} out rc=0
  out=$(bash "$check" "$work/$name/x64" "$work/$name/nsis-hooks.nsh" "$bundle_dir" 2>&1) || rc=$?
  if [ "$want" = pass ]; then
    if [ "$rc" -eq 0 ]; then echo "ok   pass: $name"; else bad "$name should pass, exited $rc:"$'\n'"$out"; fi
  elif [ "$rc" -eq 0 ]; then
    bad "$name should FAIL the check but passed:"$'\n'"$out"
  elif ! grep -qF -- "$needle" <<<"$out"; then
    bad "$name failed, but not with '$needle':"$'\n'"$out"
  else
    echo "ok   fail: $name ($needle)"
  fi
}

# Literal NSIS text in the sed expressions and needles below, not shell expansions.
# shellcheck disable=SC2016
{
  fixture unmodified
  expect pass unmodified

  fixture bare-name-hook
  mutate "$work/bare-name-hook/nsis-hooks.nsh" \
    's/CheckIfAppIsRunning "\$INSTDIR\\\${MAINBINARYNAME}\.exe"/CheckIfAppIsRunning "${MAINBINARYNAME}.exe"/' \
    'CheckIfAppIsRunning "${MAINBINARYNAME}.exe"'
  expect fail bare-name-hook 'call form mismatch'

  fixture template-changed
  mutate "$work/template-changed/x64/installer.nsi" \
    's/CheckIfAppIsRunning "\$INSTDIR\\\${MAINBINARYNAME}\.exe"/CheckIfAppIsRunning "${MAINBINARYNAME}"/' \
    'CheckIfAppIsRunning "${MAINBINARYNAME}"'
  expect fail template-changed 'call form mismatch'

  # The two agree, so only the full-path assertion (want_call) can fail it.
  fixture bare-name-both
  mutate "$work/bare-name-both/nsis-hooks.nsh" \
    's/CheckIfAppIsRunning "\$INSTDIR\\\${MAINBINARYNAME}\.exe"/CheckIfAppIsRunning "${MAINBINARYNAME}.exe"/' \
    'CheckIfAppIsRunning "${MAINBINARYNAME}.exe"'
  mutate "$work/bare-name-both/x64/installer.nsi" \
    's/CheckIfAppIsRunning "\$INSTDIR\\\${MAINBINARYNAME}\.exe"/CheckIfAppIsRunning "${MAINBINARYNAME}.exe"/' \
    'CheckIfAppIsRunning "${MAINBINARYNAME}.exe"'
  expect fail bare-name-both 'must pass the full path'

  # Unquoted arguments: invisible to the quoted-form comparison.
  fixture second-unquoted-call
  mutate "$work/second-unquoted-call/nsis-hooks.nsh" \
    '/^[[:space:]]*!insertmacro CheckIfAppIsRunning "/a\  !insertmacro CheckIfAppIsRunning ${MAINBINARYNAME}.exe "${PRODUCTNAME}"' \
    '!insertmacro CheckIfAppIsRunning ${MAINBINARYNAME}.exe "${PRODUCTNAME}"'
  expect fail second-unquoted-call 'calls CheckIfAppIsRunning on 2 lines'

  # NSIS keywords are case-insensitive: an upper-case second call is a call.
  fixture second-call-upper-case
  mutate "$work/second-call-upper-case/nsis-hooks.nsh" \
    '/^[[:space:]]*!insertmacro CheckIfAppIsRunning "/a\  !INSERTMACRO CheckIfAppIsRunning ${MAINBINARYNAME}.exe "${PRODUCTNAME}"' \
    '!INSERTMACRO CheckIfAppIsRunning ${MAINBINARYNAME}.exe "${PRODUCTNAME}"'
  expect fail second-call-upper-case 'calls CheckIfAppIsRunning on 2 lines'

  # ...and the one call, spelt in upper case, is the template's call.
  fixture upper-case-call
  mutate "$work/upper-case-call/nsis-hooks.nsh" \
    's/!insertmacro CheckIfAppIsRunning "/!INSERTMACRO CheckIfAppIsRunning "/' \
    '!INSERTMACRO CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe"'
  expect pass upper-case-call

  fixture renamed-hook
  mutate "$work/renamed-hook/nsis-hooks.nsh" \
    's/!macro NSIS_HOOK_PREUNINSTALL/!macro NSIS_HOOK_PRE_UNINSTALL/' \
    '!macro NSIS_HOOK_PRE_UNINSTALL'
  expect fail renamed-hook 'hook never invoked'

  # NSIS takes any whitespace after !macro; the check must read it too.
  fixture renamed-hook-two-spaces
  mutate "$work/renamed-hook-two-spaces/nsis-hooks.nsh" \
    's/!macro NSIS_HOOK_PREUNINSTALL/!macro  NSIS_HOOK_PRE_UNINSTALL/' \
    '!macro  NSIS_HOOK_PRE_UNINSTALL'
  expect fail renamed-hook-two-spaces 'hook never invoked'

  fixture renamed-hook-tab
  mutate "$work/renamed-hook-tab/nsis-hooks.nsh" \
    's/!macro NSIS_HOOK_PREUNINSTALL/!macro\tNSIS_HOOK_PRE_UNINSTALL/' \
    $'!macro\tNSIS_HOOK_PRE_UNINSTALL'
  expect fail renamed-hook-tab 'hook never invoked'

  # A name that merely STARTS with a real hook's name is another macro.
  fixture renamed-hook-suffix
  mutate "$work/renamed-hook-suffix/nsis-hooks.nsh" \
    's/!macro NSIS_HOOK_PREUNINSTALL/!macro NSIS_HOOK_PREUNINSTALL2/' \
    '!macro NSIS_HOOK_PREUNINSTALL2'
  expect fail renamed-hook-suffix 'hook never invoked'

  # `!Macro` defines a macro just as `!macro` does.
  fixture renamed-hook-mixed-case
  mutate "$work/renamed-hook-mixed-case/nsis-hooks.nsh" \
    's/!macro NSIS_HOOK_PREUNINSTALL/!Macro NSIS_HOOK_PRE_UNINSTALL/' \
    '!Macro NSIS_HOOK_PRE_UNINSTALL'
  expect fail renamed-hook-mixed-case 'hook never invoked'

  fixture not-included
  sed -i '/^[[:space:]]*!include ".*nsis-hooks\.nsh"/d' "$work/not-included/x64/installer.nsi"
  expect fail not-included 'installerHooks is not reaching the bundler'

  # MR-3026: the restart after a failed update is the template's own call.
  fixture restart-with-exec
  mutate "$work/restart-with-exec/nsis-hooks.nsh" \
    's/nsis_tauri_utils::RunAsUser "\$INSTDIR\\\${MAINBINARYNAME}\.exe" "\$R0"/Exec "$INSTDIR\\${MAINBINARYNAME}.exe"/' \
    'Exec "$INSTDIR\${MAINBINARYNAME}.exe"'
  expect fail restart-with-exec 'restart mismatch'

  fixture restart-other-arguments
  mutate "$work/restart-other-arguments/nsis-hooks.nsh" \
    's/\(nsis_tauri_utils::RunAsUser "\$INSTDIR\\\${MAINBINARYNAME}\.exe"\) "\$R0"/\1 ""/' \
    'RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" ""'
  expect fail restart-other-arguments 'restart mismatch'

  fixture restart-second-start
  mutate "$work/restart-second-start/nsis-hooks.nsh" \
    '/nsis_tauri_utils::RunAsUser "/a\        execshell "" "$INSTDIR\\${MAINBINARYNAME}.exe"' \
    'execshell "" "$INSTDIR\${MAINBINARYNAME}.exe"'
  expect fail restart-second-start 'restart mismatch'

  fixture restart-gone
  sed -i '/nsis_tauri_utils::RunAsUser "/d' "$work/restart-gone/nsis-hooks.nsh"
  expect fail restart-gone 'restart mismatch'

  fixture restart-template-changed
  mutate "$work/restart-template-changed/x64/installer.nsi" \
    's/nsis_tauri_utils::RunAsUser "\$INSTDIR\\\${MAINBINARYNAME}\.exe" "\$R0"/nsis_tauri_utils::RunAsDesktopUser "$INSTDIR\\${MAINBINARYNAME}.exe" "$R0"/' \
    'RunAsDesktopUser "$INSTDIR\${MAINBINARYNAME}.exe" "$R0"'
  expect fail restart-template-changed 'no longer restarts the app'

  # MR-3479: the old files that step aside are exactly the files the setup writes.
  fixture sixth-file
  mutate "$work/sixth-file/x64/installer.nsi" \
    '/^[[:space:]]*File "\${MAINBINARYSRCPATH}"/a\  File /a "/oname=resources\\sixth.dll" "C:\\sixth.dll"' \
    'File /a "/oname=resources\sixth.dll"'
  expect fail sixth-file 'does not name exactly the files the setup writes'

  fixture file-no-longer-written
  sed -i '/^[[:space:]]*File \/a "\/oname=resources\\wintun\.dll"/d' "$work/file-no-longer-written/x64/installer.nsi"
  expect fail file-no-longer-written 'does not name exactly the files the setup writes'

  fixture file-line-of-another-form
  mutate "$work/file-line-of-another-form/x64/installer.nsi" \
    's/File \/a "\/oname=resources\\xray\.exe"/File \/nonfatal \/a "\/oname=resources\\xray.exe"/' \
    'File /nonfatal /a "/oname=resources\xray.exe"'
  expect fail file-line-of-another-form 'this check can read'

  fixture aside-wrong-name
  mutate "$work/aside-wrong-name/nsis-hooks.nsh" \
    's/StrCpy \$0 "resources\\wintun\.dll"/StrCpy $0 "resources\\wintun2.dll"/' \
    'StrCpy $0 "resources\wintun2.dll"'
  expect fail aside-wrong-name 'does not name exactly the files the setup writes'

  fixture aside-count
  mutate "$work/aside-count/nsis-hooks.nsh" \
    's/^!define BIRDO_OUR_FILES 5/!define BIRDO_OUR_FILES 4/' \
    '!define BIRDO_OUR_FILES 4'
  expect fail aside-count 'BIRDO_OUR_FILES in'
}

if [ "$failures" -ne 0 ]; then
  echo "::error::check-generated-nsis self-test: $failures scenario(s) wrong"
  exit 1
fi
echo "OK - check-generated-nsis.sh passes the generated script and fails every regression scenario"

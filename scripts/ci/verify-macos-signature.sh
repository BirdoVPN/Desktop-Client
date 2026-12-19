#!/usr/bin/env bash
# ============================================================================
# Post-bundle gate (macOS): the app INSIDE each finished Mac package must carry
# a complete code signature, one that `codesign --verify --deep --strict`
# accepts.
#
# WHY THIS EXISTS: up to v1.4.56 nothing signed the bundle. The Apple silicon
# app had only the signature the linker puts on every arm64 program, which does
# not cover the bundle around it ("code has no resources but signature
# indicates they must be present"), and the Intel app had none at all. With the
# first, macOS can call a downloaded app damaged and leave the user no way to
# open it. Now tauri.conf.json's bundle.macOS.signingIdentity is "-" (ad hoc):
# the bundler signs the whole bundle, before it makes the .dmg and the updater
# archive from it. This gate looks at the result, not at the setting.
#
# It does not ask Gatekeeper (`spctl`): that refuses every app without an Apple
# Developer ID, and the Mac app has none. It passes for a Developer ID
# signature too.
#
# Usage, on macOS: scripts/ci/verify-macos-signature.sh <artifact> [<artifact>...]
#   *.app         the bundle itself
#   *.app.tar.gz  the updater archive -> the one *.app inside
#   *.dmg         the disk image      -> the one *.app at its root
# Every artifact is checked before the script exits: 1 with a ::error:: line
# per failure, 0 if every signature verifies.
#
# Self-test, on every PR: scripts/ci/verify-macos-signature.tests.sh. That
# release.yml runs this gate on what it publishes is checked by
# scripts/ci/release-macos-required.node-test.mjs.
# ============================================================================
set -euo pipefail

fail_count=0
err() {
  echo "::error::verify-macos-signature: $*"
  fail_count=$((fail_count + 1))
}

if [ "$#" -lt 1 ]; then
  echo "::error::usage: $0 <artifact.app|.app.tar.gz|.dmg> [<artifact>...]"
  exit 2
fi
if ! command -v codesign >/dev/null 2>&1; then
  echo "::error::verify-macos-signature: codesign not available - a signature can only be checked on macOS"
  exit 1
fi

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/macos-signature.XXXXXX")"
mounts=()
cleanup() {
  local m
  for m in "${mounts[@]+"${mounts[@]}"}"; do
    hdiutil detach -quiet "$m" >/dev/null 2>&1 || hdiutil detach -force -quiet "$m" >/dev/null 2>&1 || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

check_app() { # check_app <label> <path of the .app>
  local label="$1" app="$2" out
  # For the log only: who signed, which identifier, how many sealed files.
  codesign --display --verbose=2 "$app" 2>&1 | sed 's/^/  /' || true
  if out="$(codesign --verify --deep --strict --verbose=2 "$app" 2>&1)"; then
    echo "  OK: the signature of $(basename "$app") covers the whole bundle"
  else
    sed 's/^/  /' <<<"$out"
    err "$label: the signature of $(basename "$app") does not verify - macOS can refuse this download as damaged"
  fi
}

# check_folder <label> <folder>: the one .app directly in an unpacked or mounted package.
check_folder() {
  local label="$1" app found=() # bash 3.2 on macOS has no mapfile
  while IFS= read -r app; do
    found+=("$app")
  done < <(find "$2" -mindepth 1 -maxdepth 1 -name '*.app' -type d)
  if [ "${#found[@]}" -ne 1 ]; then
    err "$label: expected exactly one .app, found ${#found[@]}"
    return 0
  fi
  check_app "$label" "${found[0]}"
}

# Bounded retry, as in verify-bundled-xray.sh: hdiutil can answer "Resource
# busy" right after a .dmg is written.
attach() { # attach <.dmg> <mount point>
  local attempt
  for attempt in 1 2 3; do
    if hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$2" "$1" >/dev/null; then return 0; fi
    if [ "$attempt" -lt 3 ]; then
      echo "  hdiutil attach failed (attempt $attempt/3); retrying in $((attempt * 5))s"
      sleep $((attempt * 5))
    fi
  done
  return 1
}

n=0
for artifact in "$@"; do
  n=$((n + 1))
  label="$(basename "$artifact")"
  echo "== $label"
  if [ ! -e "$artifact" ]; then err "$label: not found"; continue; fi
  dest="$work/$n"
  mkdir "$dest"
  case "$artifact" in
    *.app) check_app "$label" "$artifact" ;;
    *.app.tar.gz)
      if ! tar -xzf "$artifact" -C "$dest"; then err "$label: tar could not extract it"; continue; fi
      check_folder "$label" "$dest"
      ;;
    *.dmg)
      if ! attach "$artifact" "$dest"; then err "$label: hdiutil attach failed (3 attempts)"; continue; fi
      mounts+=("$dest")
      check_folder "$label" "$dest"
      ;;
    *) err "$label: unknown artifact kind (expected .app, .app.tar.gz or .dmg)" ;;
  esac
done

if [ "$fail_count" -gt 0 ]; then
  echo "verify-macos-signature: $fail_count failure(s) across $n artifact(s)"
  exit 1
fi
echo "OK: the app in every artifact ($n) has a complete signature that verifies"

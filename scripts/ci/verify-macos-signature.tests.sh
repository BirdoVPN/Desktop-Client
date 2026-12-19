#!/usr/bin/env bash
# ============================================================================
# Self-test for scripts/ci/verify-macos-signature.sh (release.yml's signature
# gate on the Mac packages), run by tests.yml on every PR, on Linux and macOS.
#
# On every OS, with stand-ins for codesign and hdiutil:
#   pass   .app, .app.tar.gz and .dmg whose signature verifies; the gate asks
#          for exactly `codesign --verify --deep --strict` on the app inside
#   fail   the same with a signature that does not verify, in each of the three
#   fail   one bad package among good ones; a package with no .app, or two;
#          a .dmg that cannot be mounted; a missing file; an unknown kind
#   fail   no codesign on the machine; no argument
#
# On macOS also with the real tools. The locked Tauri CLI (`tauri bundle`, the
# bundling half of the release's `tauri build`) packs a small program with THIS
# repo's tauri.conf.json, for both processors, into the same three packages:
#   pass   as configured
#   fail   with signingIdentity taken out: the packages v1.4.56 shipped
#   fail   a file changed, or added, after signing
# A Tauri update or a config change that loses the signature fails here, on the
# PR, and not on release day. Nothing is compiled but a one-line C program, no
# keychain is used, no certificate is needed, and nothing is opened.
#
# Usage, from the repo root (on macOS after `npm ci`; needs cargo and clang):
#   bash scripts/ci/verify-macos-signature.tests.sh
# ============================================================================
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
gate="$here/verify-macos-signature.sh"
die() {
  echo "::error::verify-macos-signature self-test: $*"
  exit 1
}
[ -f "$gate" ] || die "gate script missing: $gate"

base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
if command -v cygpath >/dev/null 2>&1; then base="$(cygpath -u "$base")"; fi
work="$(mktemp -d "$base/macos-signature-selftest.XXXXXX")"
trap 'rm -rf "${work:?}"' EXIT

failures=0
passes=0
gate_path="$PATH"
expect() { # expect <exit-code> <case> <must-mention or ''> -- <gate args...>
  local want="$1" case="$2" mention="$3" out code=0
  shift 4
  out="$(PATH="$gate_path" bash "$gate" "$@" 2>&1)" || code=$?
  if [ "$code" -eq "$want" ] && { [ -z "$mention" ] || grep -qF -- "$mention" <<<"$out"; }; then
    passes=$((passes + 1))
    echo "PASS  $case (exit $code)"
  else
    failures=$((failures + 1))
    echo "FAIL  $case: expected exit $want${mention:+ mentioning \"$mention\"}, got exit $code"
    printf -- '----- output -----\n%s\n------------------\n' "$out"
  fi
}

# --- stand-ins, on every OS ---------------------------------------------------
# An .app is "badly signed" when it holds a file named BAD. A .dmg is a folder
# next to it (<name>.dmg.volume) that the stand-in hdiutil copies into place.
mkdir "$work/bin"
cat >"$work/bin/codesign" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "--display --verbose=2 "*) echo "stand-in" >&2 ;;
  "--verify --deep --strict --verbose=2 "*)
    case "${*: -1}" in *.app) ;; *) echo "not an app" >&2; exit 1 ;; esac
    if [ -e "${*: -1}/Contents/BAD" ]; then echo "stand-in: a sealed resource is missing or invalid" >&2; exit 1; fi ;;
  *) echo "stand-in: codesign called with: $*" >&2; exit 9 ;;
esac
STUB
cat >"$work/bin/hdiutil" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  attach)
    [ "$2 $3 $4 $5" = "-nobrowse -readonly -noautoopen -mountpoint" ] || exit 9
    [ -d "$7.volume" ] || exit 1
    cp -R "$7.volume/." "$6/" ;;
  detach) ;;
  *) exit 9 ;;
esac
STUB
printf '#!/bin/sh\n' >"$work/bin/sleep" # the gate's pauses between two tries to mount
chmod +x "$work/bin/codesign" "$work/bin/hdiutil" "$work/bin/sleep"
for tool in codesign hdiutil sleep; do
  [ "$(PATH="$work/bin:$PATH" command -v "$tool")" = "$work/bin/$tool" ] || die "the stand-in for $tool is not the one that runs"
done
gate_path="$work/bin:$PATH"

make() { # make <name> <app>...: <name>/ with these bundles, and its .app.tar.gz and .dmg
  local name="$1" app
  mkdir "$work/$name"
  : >"$work/$name/README"
  shift
  for app in "$@"; do mkdir -p "$work/$name/$app/Contents/MacOS"; done
  case "$name" in bad*) : >"$work/$name/$1/Contents/BAD" ;; esac
  tar -czf "$work/$name.app.tar.gz" -C "$work/$name" .
  : >"$work/$name.dmg"
  cp -R "$work/$name" "$work/$name.dmg.volume"
}
make good BirdoVPN.app
make bad BirdoVPN.app
make none
make two BirdoVPN.app Other.app

expect 0 'stand-in: three good packages pass' 'OK: the app in every artifact (3)' -- \
  "$work/good/BirdoVPN.app" "$work/good.app.tar.gz" "$work/good.dmg"
for package in bad/BirdoVPN.app bad.app.tar.gz bad.dmg; do
  expect 1 "stand-in: $package with a broken signature fails" 'does not verify' -- "$work/$package"
done
expect 1 'stand-in: one bad package among good ones fails' '1 failure(s) across 3 artifact(s)' -- \
  "$work/good/BirdoVPN.app" "$work/bad.dmg" "$work/good.app.tar.gz"
for kind in app.tar.gz dmg; do
  expect 1 "stand-in: a .$kind without an app fails" 'expected exactly one .app, found 0' -- "$work/none.$kind"
  expect 1 "stand-in: a .$kind with two apps fails" 'expected exactly one .app, found 2' -- "$work/two.$kind"
done
: >"$work/garbage.dmg"
expect 1 'stand-in: a .dmg that cannot be mounted fails' 'hdiutil attach failed (3 attempts)' -- "$work/garbage.dmg"
expect 1 'stand-in: a missing file fails' 'not found' -- "$work/missing.dmg"
expect 1 'stand-in: an unknown kind fails' 'unknown artifact kind' -- "$work/good/README"
expect 2 'no argument is a usage error' 'usage:' --

if ! command -v codesign >/dev/null 2>&1; then
  gate_path="$PATH"
  expect 1 'a machine without codesign fails, it does not pass' 'codesign not available' -- "$work/good/BirdoVPN.app"
fi

# --- the real tools, on macOS -------------------------------------------------
if [ "$(uname -s)" = Darwin ]; then
  gate_path="$PATH"
  tauri="$root/node_modules/.bin/tauri"
  [ -x "$tauri" ] || die "no $tauri - run npm ci first (the locked @tauri-apps/cli packs the fixtures)"
  # Nothing from outside may choose another identity, keychain, key or folder.
  unset APPLE_SIGNING_IDENTITY APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID \
    APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_PATH TAURI_SIGNING_PRIVATE_KEY CARGO_TARGET_DIR TAURI_BUNDLER_DMG_IGNORE_CI
  export CI=true # as on the runner: the .dmg is made without Finder
  "$tauri" signer generate --ci -w "$work/updater.key" -p "" >/dev/null # throwaway, for the updater archive
  [ -s "$work/updater.key" ] || die "tauri signer generate wrote no key"

  # pack <folder> <target> [<config json>]: what `tauri build` does once cargo is done.
  pack() {
    local src="$work/$1/src-tauri" target="$2" arch="${2%%-*}"
    [ "$arch" != aarch64 ] || arch=arm64 # Apple's name for it
    mkdir -p "$src/src" "$src/resources" "$src/target/$target/release"
    cp "$root/src-tauri/tauri.conf.json" "$root/src-tauri/Cargo.toml" "$src/"
    cp -R "$root/src-tauri/icons" "$src/"
    : >"$src/src/lib.rs"
    echo 'fn main() {}' >"$src/src/main.rs"
    echo 'int main(void) { return 0; }' >"$work/main.c"
    clang -arch "$arch" -o "$src/target/$target/release/birdo-vpn-desktop" "$work/main.c"
    cp "$src/target/$target/release/birdo-vpn-desktop" "$src/resources/xray" # a program among the resources, as shipped
    echo 'fixture' >"$src/resources/THIRD-PARTY-NOTICES.txt"
    if ! (cd "$work/$1" && TAURI_SIGNING_PRIVATE_KEY="$work/updater.key" TAURI_SIGNING_PRIVATE_KEY_PASSWORD="" \
      "$tauri" bundle --target "$target" ${3:+--config "$3"}) >"$work/$1.log" 2>&1; then
      cat "$work/$1.log"
      die "tauri bundle failed ($1)"
    fi
    out="$src/target/$target/release/bundle"
    packages=("$out"/macos/*.app "$out"/macos/*.app.tar.gz "$out"/dmg/*.dmg)
    for package in "${packages[@]}"; do [ -e "$package" ] || die "tauri bundle made no $package"; done
  }

  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    pack "signed-$target" "$target"
    expect 0 "$target: the packages pass as this repo configures them" 'OK: the app in every artifact (3)' -- "${packages[@]}"
    case "$target" in
      aarch64-*) said='code has no resources but signature indicates they must be present' ;;
      *) said='code object is not signed at all' ;;
    esac
    pack "unsigned-$target" "$target" '{"bundle":{"macOS":{"signingIdentity":null}}}'
    expect 1 "$target: without signingIdentity, as v1.4.56, every package fails" '3 failure(s) across 3 artifact(s)' -- "${packages[@]}"
    expect 1 "$target: and the .dmg with what codesign said about v1.4.56" "$said" -- "${packages[2]}"
  done

  for change in changed added; do
    cp -R "$work/signed-aarch64-apple-darwin/src-tauri/target/aarch64-apple-darwin/release/bundle/macos" "$work/$change"
    case "$change" in
      changed) printf 'x' >>"$work/$change/BirdoVPN.app/Contents/Resources/resources/xray" ;;
      added) echo 'x' >"$work/$change/BirdoVPN.app/Contents/Resources/resources/late.txt" ;;
    esac
    rm "$work/$change"/*.tar.gz*
    hdiutil create -quiet -fs HFS+ -volname "$change" -srcfolder "$work/$change" -format UDZO "$work/$change.dmg"
    expect 1 "a file $change after signing fails" 'a sealed resource is missing or invalid' -- "$work/$change.dmg"
  done
else
  echo "SKIP  the packages of the Tauri bundler (macOS only; the macOS leg runs them)"
fi

echo "verify-macos-signature self-test: $passes passed, $failures failed"
[ "$failures" -eq 0 ] || die "$failures scenario(s) failed"

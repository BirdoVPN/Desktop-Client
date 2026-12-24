#!/usr/bin/env bash
# ============================================================================
# Self-test for scripts/ci/reproducible.sh (MR-2359). Every refusal is proven
# to still refuse, because a checksum list with a silent gap reads as a pass:
#
#   env        SOURCE_DATE_EPOCH is HEAD's committer time; both remaps are
#              there, the checkout one last; --shell output evals to the same
#              values; outside a checkout it fails; an unknown option fails
#   sums       exact sha256sum lines, sorted, named <label>/<file>; the lines
#              verify with sha256sum -c; a missing file, a directory, a bad
#              label, no inputs and two inputs with one name all fail
#   sums .deb  (where dpkg-deb exists) every installed file and control file
#              is listed, the .deb container is not; the order of the lines in
#              md5sums does not count, their content does; a symlink in the
#              package fails
#   buildinfo  writes the [label] header and the epoch; a bad label fails;
#              on Windows the makensis.exe hash is the top-level one the
#              bundler runs; on Linux the dpkg versions of gcc, binutils,
#              libc6-dev and pkg-config and the cc version line are recorded
# ============================================================================
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tool="$here/reproducible.sh"
[ -f "$tool" ] || { echo "::error::script missing: $tool"; exit 1; }

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/reproducible-selftest.XXXXXX")"
trap 'rm -rf "$work"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

expect_fail() { # expect_fail <description> <command...>
  local desc="$1"
  shift
  if "$@" >"$work/out.txt" 2>&1; then bad "$desc (exit 0)"; else ok "$desc"; fi
}

# ── env ─────────────────────────────────────────────────────────────────────
repo="$work/repo with space"
mkdir -p "$repo"
git -C "$repo" init -q
git -C "$repo" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m one
GIT_COMMITTER_DATE='@1700000000 +0000' git -C "$repo" -c user.name=t -c user.email=t@example.invalid \
  commit -q --allow-empty -m two
root=$(git -C "$repo" rev-parse --show-toplevel)
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) root=$(cygpath -w "$root") ;; esac
fake_home="$work/cargo home"
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) fake_home_native=$(cygpath -w "$fake_home") ;; *) fake_home_native="$fake_home" ;; esac

out=$(cd "$repo" && CARGO_HOME="$fake_home" RUSTFLAGS= bash "$tool" env)
epoch=$(sed -n 's/^SOURCE_DATE_EPOCH=//p' <<<"$out")
flags=$(sed -n 's/^CARGO_ENCODED_RUSTFLAGS=//p' <<<"$out")
if [ "$epoch" = 1700000000 ]; then ok "env: SOURCE_DATE_EPOCH is HEAD's committer time"; else bad "env: SOURCE_DATE_EPOCH '$epoch'"; fi
IFS=$'\037' read -r -a parts <<<"$flags"
if [ "${parts[0]:-}" = "--remap-path-prefix=$fake_home_native=/cargo" ]; then ok "env: CARGO_HOME remapped to /cargo"; else bad "env: first flag '${parts[0]:-}'"; fi
if [ "${parts[1]:-}" = "--remap-path-prefix=$root=/birdo" ]; then ok "env: checkout remapped to /birdo, after CARGO_HOME"; else bad "env: second flag '${parts[1]:-}'"; fi
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) want=3 ;;
  *) want=2 ;;
esac
if [ "${#parts[@]}" -eq "$want" ]; then ok "env: $want flag(s) on $(uname -s)"; else bad "env: ${#parts[@]} flags, want $want"; fi
if [ "$(wc -l <<<"$out" | tr -d ' ')" -eq 2 ]; then ok "env: exactly two GITHUB_ENV lines"; else bad "env: $(wc -l <<<"$out") lines"; fi

shell_out=$(cd "$repo" && CARGO_HOME="$fake_home" RUSTFLAGS= bash "$tool" env --shell)
(
  unset SOURCE_DATE_EPOCH CARGO_ENCODED_RUSTFLAGS
  eval "$shell_out"
  [ "$SOURCE_DATE_EPOCH" = "$epoch" ] && [ "$CARGO_ENCODED_RUSTFLAGS" = "$flags" ]
) && ok "env --shell: evals to the same values" || bad "env --shell: differs from env"

warn=$(cd "$repo" && CARGO_HOME="$fake_home" RUSTFLAGS="-Copt-level=0" bash "$tool" env 2>&1 >/dev/null)
case "$warn" in *"RUSTFLAGS is set"*) ok "env: a set RUSTFLAGS is reported" ;; *) bad "env: no RUSTFLAGS warning" ;; esac

mkdir -p "$work/not-a-repo"
expect_fail "env: outside a git checkout" bash -c "cd '$work/not-a-repo' && GIT_CEILING_DIRECTORIES='$work' bash '$tool' env"
expect_fail "env: unknown option" bash -c "cd '$repo' && bash '$tool' env --bogus"

# ── sums ────────────────────────────────────────────────────────────────────
mkdir -p "$work/a" "$work/b"
printf 'binary one\n' >"$work/a/birdo-vpn-desktop"
printf 'xray bytes\n' >"$work/b/xray"
bash "$tool" sums linux-amd64 "$work/sums.txt" "$work/b/xray" "$work/a/birdo-vpn-desktop" >/dev/null
{
  printf '%s  %s\n' "$(sha256_of "$work/a/birdo-vpn-desktop")" "linux-amd64/birdo-vpn-desktop"
  printf '%s  %s\n' "$(sha256_of "$work/b/xray")" "linux-amd64/xray"
} >"$work/want.txt"
if cmp -s "$work/sums.txt" "$work/want.txt"; then ok "sums: exact lines, sorted by name"; else bad "sums: got $(cat "$work/sums.txt")"; fi
mkdir -p "$work/check/linux-amd64"
cp "$work/a/birdo-vpn-desktop" "$work/b/xray" "$work/check/linux-amd64/"
if (cd "$work/check" && { sha256sum -c "$work/sums.txt" 2>/dev/null || shasum -a 256 -c "$work/sums.txt"; } >/dev/null); then
  ok "sums: the file verifies with sha256sum -c"
else
  bad "sums: sha256sum -c rejects it"
fi

expect_fail "sums: missing file" bash "$tool" sums linux-amd64 "$work/x.txt" "$work/nope"
expect_fail "sums: a directory" bash "$tool" sums linux-amd64 "$work/x.txt" "$work/a"
expect_fail "sums: label with a slash" bash "$tool" sums "linux/amd64" "$work/x.txt" "$work/b/xray"
expect_fail "sums: label with a space" bash "$tool" sums "linux amd64" "$work/x.txt" "$work/b/xray"
expect_fail "sums: no inputs" bash "$tool" sums linux-amd64 "$work/x.txt"
mkdir -p "$work/c"
printf 'other\n' >"$work/c/xray"
expect_fail "sums: two inputs with one name" bash "$tool" sums linux-amd64 "$work/x.txt" "$work/b/xray" "$work/c/xray"
expect_fail "usage: unknown subcommand" bash "$tool" frobnicate

# ── sums over a .deb ────────────────────────────────────────────────────────
if command -v dpkg-deb >/dev/null 2>&1; then
  pkg="$work/pkg"
  mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/usr/lib/BirdoVPN/resources"
  printf 'Package: birdo-test\nVersion: 1.0\nArchitecture: amd64\nMaintainer: t <t@example.invalid>\nDescription: t\n' >"$pkg/DEBIAN/control"
  printf '#!/bin/sh\nexit 0\n' >"$pkg/DEBIAN/postrm"
  chmod 0755 "$pkg/DEBIAN/postrm"
  printf 'app\n' >"$pkg/usr/bin/birdo-vpn-desktop"
  printf 'xray\n' >"$pkg/usr/lib/BirdoVPN/resources/xray"
  dpkg-deb --root-owner-group --build "$pkg" "$work/birdo.deb" >/dev/null
  bash "$tool" sums linux-amd64 "$work/deb-sums.txt" "$work/birdo.deb" >/dev/null
  names=$(cut -c67- "$work/deb-sums.txt" | tr '\n' ' ')
  want_names="linux-amd64/deb/control/control linux-amd64/deb/control/postrm linux-amd64/deb/data/usr/bin/birdo-vpn-desktop linux-amd64/deb/data/usr/lib/BirdoVPN/resources/xray "
  if [ "$names" = "$want_names" ]; then ok ".deb: every payload and control file, not the container"; else bad ".deb: names '$names'"; fi
  if grep -qxF "$(sha256_of "$pkg/usr/bin/birdo-vpn-desktop")  linux-amd64/deb/data/usr/bin/birdo-vpn-desktop" "$work/deb-sums.txt"; then
    ok ".deb: a payload line hashes the installed bytes"
  else
    bad ".deb: payload hash wrong"
  fi
  md5sums_line() { # md5sums_line <line>...: the listed line of a package with these lines in md5sums
    printf '%s\n' "$@" >"$pkg/DEBIAN/md5sums"
    dpkg-deb --root-owner-group --build "$pkg" "$work/birdo-md5.deb" >/dev/null
    bash "$tool" sums linux-amd64 "$work/md5.txt" "$work/birdo-md5.deb" >/dev/null
    grep '  linux-amd64/deb/control/md5sums$' "$work/md5.txt" || true
  }
  m1="11111111111111111111111111111111  usr/bin/birdo-vpn-desktop"
  m2="22222222222222222222222222222222  usr/lib/BirdoVPN/resources/xray"
  m3="33333333333333333333333333333333  usr/lib/BirdoVPN/resources/xray"
  one=$(md5sums_line "$m1" "$m2")
  if [ -n "$one" ] && [ "$(md5sums_line "$m2" "$m1")" = "$one" ]; then
    ok ".deb: md5sums in another order gives the same line"
  else
    bad ".deb: the order of md5sums changes its line"
  fi
  if [ "$(md5sums_line "$m1" "$m3")" != "$one" ]; then ok ".deb: another md5 gives another line"; else bad ".deb: another md5 in md5sums is not noticed"; fi
  rm "$pkg/DEBIAN/md5sums"
  ln -s birdo-vpn-desktop "$pkg/usr/bin/birdo"
  dpkg-deb --root-owner-group --build "$pkg" "$work/birdo-link.deb" >/dev/null
  expect_fail ".deb: a symlink in the package" bash "$tool" sums linux-amd64 "$work/x.txt" "$work/birdo-link.deb"
else
  echo "skip .deb cases: no dpkg-deb on this machine (linux-packages.yml runs them)"
fi

# ── buildinfo ───────────────────────────────────────────────────────────────
(cd "$repo" && SOURCE_DATE_EPOCH=1700000000 CARGO_ENCODED_RUSTFLAGS="a"$'\037'"b" bash "$tool" buildinfo linux-amd64 "$work/bi.txt" >/dev/null)
if [ "$(head -1 "$work/bi.txt")" = "[linux-amd64]" ] && grep -qxF 'source_date_epoch=1700000000' "$work/bi.txt" &&
  grep -qxF 'cargo_encoded_rustflags=a b' "$work/bi.txt"; then
  ok "buildinfo: header, epoch and flags"
else
  bad "buildinfo: $(head -5 "$work/bi.txt" | tr '\n' '|')"
fi
expect_fail "buildinfo: bad label" bash "$tool" buildinfo "a b" "$work/bi2.txt"
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*)
    # The makensis.exe tauri-bundler 2.10.6 runs is the top-level one, not Bin\.
    lad="$work/lad"
    mkdir -p "$lad/tauri/NSIS/Bin"
    printf 'top-level' >"$lad/tauri/NSIS/makensis.exe"
    printf 'bin' >"$lad/tauri/NSIS/Bin/makensis.exe"
    (cd "$repo" && LOCALAPPDATA="$(cygpath -w "$lad")" bash "$tool" buildinfo windows-x64 "$work/biw.txt" >/dev/null)
    if grep -qxF "nsis_makensis_sha256=$(sha256_of "$lad/tauri/NSIS/makensis.exe")" "$work/biw.txt"; then
      ok "buildinfo (Windows): nsis_makensis_sha256 is the top-level makensis.exe the bundler runs"
    else
      bad "buildinfo (Windows): $(grep '^nsis_makensis' "$work/biw.txt" || echo 'no nsis_makensis_sha256 line')"
    fi
    ;;
  Darwin) ;;
  *)
    # The C toolchain the cc crate builds ring and the vendored libdbus with
    # (rustc's path remapping does not reach it): its Debian versions.
    for p in gcc binutils libc6-dev pkg-config; do
      want=$(dpkg-query -W -f '${Version}' "$p" 2>/dev/null) || want=unknown
      if grep -qxF "dpkg_$p=${want:-unknown}" "$work/bi.txt"; then
        ok "buildinfo (Linux): dpkg_$p=${want:-unknown}"
      else
        bad "buildinfo (Linux): $(grep "^dpkg_$p=" "$work/bi.txt" || echo "no dpkg_$p line")"
      fi
    done
    if grep -q '^cc=.' "$work/bi.txt"; then ok "buildinfo (Linux): cc --version recorded"; else bad "buildinfo (Linux): no cc line"; fi
    ;;
esac

echo "reproducible.sh self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]

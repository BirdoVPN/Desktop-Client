#!/usr/bin/env bash
# ============================================================================
# Reproducible-build helpers (MR-2359). ONE copy of the build environment and
# of the unsigned-payload checksums, used by release.yml, linux-packages.yml,
# nsis-installer.yml and by a third party following BUILD-INSTRUCTIONS.md, so
# CI and a rebuild compute both the same way.
#
#   reproducible.sh env [--shell]
#       The environment every release build sets, as NAME=VALUE lines for
#       $GITHUB_ENV, or with --shell as `export` lines for eval:
#         SOURCE_DATE_EPOCH        committer time of HEAD (a tag build: the
#                                  tagged commit), for every tool that
#                                  honours it.
#         CARGO_ENCODED_RUSTFLAGS  --remap-path-prefix <checkout>=/birdo and
#                                  <CARGO_HOME>=/cargo, so the paths rustc
#                                  embeds (panic locations, registry sources)
#                                  do not depend on where the tree or the
#                                  cargo home is. On Windows also
#                                  -Clink-arg=/Brepro: the MSVC linker writes
#                                  a content hash instead of the link time
#                                  into the PE header.
#       Run it from inside the checkout. CARGO_ENCODED_RUSTFLAGS wins over
#       RUSTFLAGS, so a RUSTFLAGS already set is reported and ignored.
#
#   reproducible.sh sums <label> <out-file> <path>...
#       SHA-256 of unsigned build outputs, in `sha256sum` format, one line per
#       file, sorted, each named <label>/<file name>. A .deb contributes every
#       file it installs (<label>/deb/data/<path>) and its control files
#       (<label>/deb/control/<name>), not the .deb itself: its ar/tar headers
#       are the bundler's, and the claim is about the payload. The control
#       file md5sums is hashed with its lines sorted by path: the bundler
#       writes them in an order that differs between machines. Refuses an
#       .exe or .dll that carries an Authenticode signature (Windows), a
#       symlink or special file inside a .deb, and a name with a newline:
#       none can be stated in this format, and a silent gap is worse than a
#       failed step.
#
#   reproducible.sh buildinfo <label> <out-file>
#       The runner image and toolchain a build ran on (BUILDINFO.txt): what a
#       GitHub-hosted runner cannot pin, recorded instead. Never fails the
#       build over a field it cannot read; it writes "unknown".
#
# Self-test: scripts/ci/reproducible.tests.sh
# ============================================================================
set -euo pipefail

die() {
  echo "reproducible.sh: $*" >&2
  exit 1
}

is_windows() {
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) return 0 ;;
    *) return 1 ;;
  esac
}

# A path as the native toolchain spells it: on Windows, D:\a\x\y, never /d/a/x/y.
native_path() {
  if is_windows; then cygpath -w "$1"; else printf '%s\n' "$1"; fi
}

sha() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

cmd_env() {
  local shell_mode=0 root epoch cargo_home flags sep
  case "${1:-}" in
    "") ;;
    --shell) shell_mode=1 ;;
    *) die "env: unknown option '$1' (use --shell or nothing)" ;;
  esac
  root=$(git rev-parse --show-toplevel 2>/dev/null) || die "env: run it inside the git checkout"
  epoch=$(git log -1 --format=%ct HEAD) || die "env: cannot read the HEAD commit time"
  [[ $epoch =~ ^[0-9]+$ ]] || die "env: HEAD commit time '$epoch' is not a number"
  cargo_home="${CARGO_HOME:-$HOME/.cargo}"
  root=$(native_path "$root")
  cargo_home=$(native_path "$cargo_home")
  case "$root$cargo_home" in
    *=*) die "env: a remapped path contains '=' (rustc cannot take it): $root / $cargo_home" ;;
  esac
  sep=$'\037' # CARGO_ENCODED_RUSTFLAGS separator: paths may hold spaces
  # rustc applies the LAST matching --remap-path-prefix, so the checkout
  # (the narrower path if CARGO_HOME were ever inside it) comes last.
  flags="--remap-path-prefix=$cargo_home=/cargo${sep}--remap-path-prefix=$root=/birdo"
  if is_windows; then
    flags+="${sep}-Clink-arg=/Brepro"
  fi
  if [ -n "${RUSTFLAGS:-}" ]; then
    echo "reproducible.sh: RUSTFLAGS is set and will be IGNORED (CARGO_ENCODED_RUSTFLAGS wins)" >&2
  fi
  if [ "$shell_mode" -eq 1 ]; then
    printf 'export SOURCE_DATE_EPOCH=%q\n' "$epoch"
    printf 'export CARGO_ENCODED_RUSTFLAGS=%q\n' "$flags"
  else
    printf 'SOURCE_DATE_EPOCH=%s\n' "$epoch"
    printf 'CARGO_ENCODED_RUSTFLAGS=%s\n' "$flags"
  fi
}

check_label() {
  [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "label '$1' must be letters, digits, '.', '_' or '-'"
}

# line <file> <name>: one sha256sum-format line.
line() {
  case "$2" in
    *$'\n'*) die "a file name holds a newline: cannot be listed" ;;
  esac
  printf '%s  %s\n' "$(sha "$1")" "$2"
}

require_unsigned_pe() {
  local f="$1" status
  is_windows || return 0
  case "$f" in
    *.exe | *.dll | *.EXE | *.DLL) ;;
    *) return 0 ;;
  esac
  status=$(powershell.exe -NoProfile -NonInteractive -Command \
    "(Get-AuthenticodeSignature -LiteralPath '$(native_path "$f" | sed "s/'/''/g")').Status" | tr -d '\r')
  [ "$status" = "NotSigned" ] || die "$f is not an unsigned PE (Authenticode status: $status)"
}

# deb_lines <label> <deb> <workdir>
deb_lines() {
  local label="$1" deb="$2" work="$3" part f
  command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is needed to list $deb"
  mkdir -p "$work/data" "$work/control"
  dpkg-deb -x "$deb" "$work/data"
  dpkg-deb -e "$deb" "$work/control"
  # Same files, other machine: the same lines in another order (MR-2359).
  if [ -f "$work/control/md5sums" ] && [ ! -L "$work/control/md5sums" ]; then
    LC_ALL=C sort -k2 -o "$work/control/md5sums" "$work/control/md5sums"
  fi
  for part in data control; do
    while IFS= read -r -d '' f; do
      f="${f#./}"
      if [ -L "$work/$part/$f" ] || [ ! -f "$work/$part/$f" ]; then
        die "$deb: $part/$f is a symlink or special file; this format lists regular files only"
      fi
      line "$work/$part/$f" "$label/deb/$part/$f"
    done < <(cd "$work/$part" && find . \( -type f -o -type l -o -type p -o -type s -o -type b -o -type c \) -print0)
  done
}

cmd_sums() {
  [ "$#" -ge 3 ] || die "usage: sums <label> <out-file> <path>..."
  local label="$1" out="$2" work p n=0
  shift 2
  check_label "$label"
  work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/reproducible-sums.XXXXXX")
  # shellcheck disable=SC2064 # expand now: $work is local
  trap "rm -rf '$work'" EXIT
  for p in "$@"; do
    [ -f "$p" ] && [ ! -L "$p" ] || die "not a regular file: $p"
    case "$p" in
      *.deb)
        n=$((n + 1))
        deb_lines "$label" "$p" "$work/deb$n"
        ;;
      *)
        require_unsigned_pe "$p"
        line "$p" "$label/$(basename "$p")"
        ;;
    esac
  done >"$work/lines"
  [ -s "$work/lines" ] || die "no file listed"
  if [ "$(cut -c67- "$work/lines" | LC_ALL=C sort | uniq -d | wc -l)" -ne 0 ]; then
    die "two inputs give the same name: $(cut -c67- "$work/lines" | LC_ALL=C sort | uniq -d | head -3 | tr '\n' ' ')"
  fi
  LC_ALL=C sort -k2 "$work/lines" >"$out"
  echo "reproducible.sh: $(wc -l <"$out" | tr -d ' ') unsigned-payload checksum(s) for $label -> $out"
}

# field <name> <command...>: "name=value", or "name=unknown" if the command fails.
field() {
  local name="$1" value
  shift
  value=$("$@" 2>/dev/null | tr '\r\n' '  ' | sed 's/[[:space:]]*$//') || value=""
  printf '%s=%s\n' "$name" "${value:-unknown}"
}

tauri_cli_version() {
  node -p "require('./node_modules/@tauri-apps/cli/package.json').version"
}

windows_sdk() {
  ls -1 "/c/Program Files (x86)/Windows Kits/10/Lib" | grep -E '^[0-9]+[.]' | sort -V | tail -1
}

msvc() {
  "/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" -latest -products '*' \
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property catalog_productDisplayVersion
}

# The makensis.exe tauri-bundler 2.10.6 runs: the top-level one
# (Command::new(nsis_toolset_path.join("makensis.exe"))), not Bin/makensis.exe.
nsis_makensis() {
  sha "$(cygpath -u "$LOCALAPPDATA")/tauri/NSIS/makensis.exe"
}

cmd_buildinfo() {
  [ "$#" -eq 2 ] || die "usage: buildinfo <label> <out-file>"
  local label="$1" out="$2"
  check_label "$label"
  {
    printf '[%s]\n' "$label"
    printf 'runner_image=%s %s\n' "${ImageOS:-unknown}" "${ImageVersion:-unknown}"
    field os uname -srm
    printf 'commit=%s\n' "$(git rev-parse HEAD 2>/dev/null || echo unknown)"
    printf 'source_date_epoch=%s\n' "${SOURCE_DATE_EPOCH:-unset}"
    printf 'cargo_encoded_rustflags=%s\n' "$(printf '%s' "${CARGO_ENCODED_RUSTFLAGS:-unset}" | tr '\037' ' ')"
    field rustc rustc -V
    field rustc_host sh -c "rustc -vV | sed -n 's/^host: //p'"
    field llvm sh -c "rustc -vV | sed -n 's/^LLVM version: //p'"
    field cargo cargo -V
    field node node -v
    field npm npm -v
    field tauri_cli tauri_cli_version
    if is_windows; then
      field msvc msvc
      field windows_sdk windows_sdk
      field nsis_makensis_sha256 nsis_makensis
    elif [ "$(uname -s)" = Darwin ]; then
      field macos sw_vers -productVersion
      field xcode xcodebuild -version
      field macos_sdk xcrun --show-sdk-version
    else
      field glibc sh -c "dpkg-query -W -f '\${Version}' libc6"
      field ld sh -c "ld --version | head -1"
      # The C toolchain the cc crate builds ring and the vendored libdbus
      # with; rustc's --remap-path-prefix does not reach it.
      field cc sh -c "cc --version | head -1"
      local p
      for p in gcc binutils libc6-dev pkg-config; do
        field "dpkg_$p" sh -c "dpkg-query -W -f '\${Version}' $p"
      done
      # Written by .github/actions/linux-deps (pinned: "true"); override with
      # LINUX_DEPS_RECORD.
      local record="${LINUX_DEPS_RECORD:-${RUNNER_TEMP:+$RUNNER_TEMP/linux-deps-installed.txt}}"
      if [ -n "$record" ] && [ -s "$record" ]; then
        printf 'apt_installed=%s\n' "$(tr '\n' ' ' <"$record" | sed 's/[[:space:]]*$//')"
      else
        printf 'apt_installed=unknown\n'
      fi
    fi
    printf '\n'
  } >"$out"
  echo "reproducible.sh: build info for $label -> $out"
}

case "${1:-}" in
  env)
    shift
    cmd_env "$@"
    ;;
  sums)
    shift
    cmd_sums "$@"
    ;;
  buildinfo)
    shift
    cmd_buildinfo "$@"
    ;;
  *) die "usage: reproducible.sh env [--shell] | sums <label> <out-file> <path>... | buildinfo <label> <out-file>" ;;
esac

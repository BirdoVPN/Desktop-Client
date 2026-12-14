#!/usr/bin/env bash
# ============================================================================
# Self-test for scripts/ci/apt-archive-cache.sh (the Linux test jobs' .deb
# archive cache, MR-2347). apt installs a cached archive on its size alone, so
# the stage step's hash check is the whole of the trust; prove it refuses
# what it must, with fake archives in temp directories (no apt, no root):
#
#   stage    an archive matching the plan        -> staged, byte-identical
#            same size, different bytes           -> refused (the case apt's
#                                                    own size check accepts)
#            a symlink to a matching archive      -> refused
#            planned but not in the cache         -> left for apt
#            in the cache but not in the plan     -> ignored
#            no restored directory / no plan      -> stages nothing, exit 0
#   parse    the SHA256 print-uris line           -> plan line
#            MD5Sum / SHA512 / no hash            -> exit 1 (never trusted)
#            a file name with a slash or ..       -> exit 1
#            no lines at all                      -> exit 1
#   collect  every planned archive present        -> complete=true
#            one missing or altered               -> complete=false
#   packages the list read from linux-deps        -> plan refuses a bad name
#
# and, with a stub in place of sudo, the apt-get calls of plan and of linux-deps
# itself, pinned and unpinned (MR-2955):
#   update   leaves out the runner's Microsoft source, and only that one, also in
#            a file that names both hosts; stops if no Ubuntu source is left
#            pinned also leaves out the Translation and cnf indexes
#            runs in one place, apt-update.sh
#            a failure fails linux-deps, and turns plan's cache off
#   install  the same packages pinned and unpinned
# ============================================================================
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cache_sh="$here/apt-archive-cache.sh"
[ -f "$cache_sh" ] || { echo "::error::script missing: $cache_sh"; exit 1; }

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/apt-cache-selftest.XXXXXX")"
trap 'rm -rf "$work"' EXIT

fail=0
check() { # check <description> <command...>
  local d="$1"
  shift
  if "$@"; then
    echo "ok    $d"
  else
    echo "::error::apt-archive-cache self-test: $d"
    fail=1
  fi
}
sha() { sha256sum "$1" | cut -d' ' -f1; }

restored="$work/restored"
dest="$work/archives"
mkdir -p "$restored" "$dest"
printf 'good archive bytes\n' >"$restored/good_1.0_amd64.deb"
printf 'what the index says\n' >"$work/expected-bad"
printf 'what the cache says\n' >"$restored/bad_2%3a1.0_amd64.deb" # same length, other bytes
printf 'linked archive\n' >"$work/link-target"
ln -s "$work/link-target" "$restored/link_1.0_amd64.deb"
printf 'not planned\n' >"$restored/extra_1.0_amd64.deb"

plan="$work/plan.txt"
{
  echo "good_1.0_amd64.deb 19 $(sha "$restored/good_1.0_amd64.deb")"
  echo "bad_2%3a1.0_amd64.deb 20 $(sha "$work/expected-bad")"
  echo "link_1.0_amd64.deb 15 $(sha "$work/link-target")"
  echo "absent_1.0_amd64.deb 7 $(printf 'absent\n' | sha256sum | cut -d' ' -f1)"
} >"$plan"

run() { APT_PLAN="$plan" APT_ARCHIVES="$dest" RUNNER_TEMP="$work" GITHUB_OUTPUT="$work/output" bash "$cache_sh" "$@"; }

# -- stage ---------------------------------------------------------------------
log=$(run stage "$restored")
echo "$log"
check "the matching archive is staged" test -f "$dest/good_1.0_amd64.deb"
check "the staged archive is byte-identical" cmp -s "$restored/good_1.0_amd64.deb" "$dest/good_1.0_amd64.deb"
check "same size, other bytes: refused" test ! -e "$dest/bad_2%3a1.0_amd64.deb"
check "a symlink: refused" test ! -e "$dest/link_1.0_amd64.deb"
check "an archive the plan does not name: ignored" test ! -e "$dest/extra_1.0_amd64.deb"
check "no verification copy left behind" test -z "$(find "$dest" -name '.birdo-verify.*')"
check "the summary counts 1 staged, 1 rejected, 2 not in the cache" grep -qF "1 verified and staged, 1 rejected, 2 not in the cache" <<<"$log"
check "no restored directory: exit 0, nothing staged" run stage "$work/does-not-exist"
check "no plan: exit 0, nothing staged" env APT_PLAN="$work/no-plan" APT_ARCHIVES="$dest" RUNNER_TEMP="$work" bash "$cache_sh" stage "$restored"

# -- parse ---------------------------------------------------------------------
h=$(printf 'x' | sha256sum | cut -d' ' -f1)
good_line="'http://azure.archive.ubuntu.com/ubuntu/pool/main/p/patchelf/patchelf_0.18.0-1.1build1_amd64.deb' patchelf_0.18.0-1.1build1_amd64.deb 104544 SHA256:$h"
parsed=$(run parse <<<"$good_line")
check "parse: a SHA256 line becomes a plan line" test "$parsed" = "patchelf_0.18.0-1.1build1_amd64.deb 104544 $h"
check "parse: an epoch's %3a is kept" run parse <<<"'http://x/pool/a_1%3a2.0_amd64.deb' a_1%3a2.0_amd64.deb 5 SHA256:$h"
refuse() { ! run parse <<<"$1" >/dev/null 2>&1; }
check "parse: MD5Sum refused" refuse "'http://x/a.deb' a_1_amd64.deb 5 MD5Sum:0123456789abcdef0123456789abcdef"
check "parse: SHA512 refused" refuse "'http://x/a.deb' a_1_amd64.deb 5 SHA512:$h$h"
check "parse: no hash refused" refuse "'http://x/a.deb' a_1_amd64.deb 5 "
check "parse: a path refused" refuse "'http://x/a.deb' ../a_1_amd64.deb 5 SHA256:$h"
check "parse: a leading dot refused" refuse "'http://x/a.deb' .._amd64.deb 5 SHA256:$h"
check "parse: one bad line fails the whole parse" refuse "$good_line"$'\n'"'http://x/b.deb' b_1_amd64.deb 5 MD5Sum:0123456789abcdef0123456789abcdef"
check "parse: no lines refused" refuse ""

# -- collect -------------------------------------------------------------------
cplan="$work/collect-plan.txt"
held="$work/held"
mkdir -p "$held"
printf 'one\n' >"$held/one_1_amd64.deb"
printf 'two\n' >"$held/two_1_amd64.deb"
{
  echo "one_1_amd64.deb 4 $(sha "$held/one_1_amd64.deb")"
  echo "two_1_amd64.deb 4 $(sha "$held/two_1_amd64.deb")"
} >"$cplan"
collect() { APT_PLAN="$cplan" APT_ARCHIVES="$held" RUNNER_TEMP="$work" GITHUB_OUTPUT="$work/collect-output" bash "$cache_sh" collect "$work/out"; }
: >"$work/collect-output"
collect >/dev/null
check "collect: all present -> complete=true" grep -qxF "complete=true" "$work/collect-output"
check "collect: the archives are in the cache directory" cmp -s "$held/two_1_amd64.deb" "$work/out/two_1_amd64.deb"
printf 'TWO\n' >"$held/two_1_amd64.deb"
: >"$work/collect-output"
collect >/dev/null
check "collect: an altered archive -> complete=false" grep -qxF "complete=false" "$work/collect-output"
check "collect: the altered archive is not kept" test ! -e "$work/out/two_1_amd64.deb"
rm -f "$held/two_1_amd64.deb"
: >"$work/collect-output"
collect >/dev/null
check "collect: a missing archive -> complete=false" grep -qxF "complete=false" "$work/collect-output"

# -- plan: the package list --------------------------------------------------------
# plan reads linux-deps' list before it touches apt; a name that is not a
# package name turns the cache off (key empty) instead of reaching apt-get.
fake_deps="$work/linux-deps.yml"
printf '%s\n' '      run: |' '        sudo apt-get -o Acquire::Retries=3 install -y \' '          libgtk-3-dev \' '          "$(evil)"' >"$fake_deps"
: >"$work/plan-output"
APT_PLAN="$work/p.txt" RUNNER_TEMP="$work" GITHUB_OUTPUT="$work/plan-output" LINUX_DEPS="$fake_deps" bash "$cache_sh" plan >/dev/null
check "plan: a bad package name -> key empty, exit 0" grep -qxF "key=" "$work/plan-output"
: >"$work/plan-output"
APT_PLAN="$work/p.txt" RUNNER_TEMP="$work" GITHUB_OUTPUT="$work/plan-output" LINUX_DEPS="$work/missing.yml" bash "$cache_sh" plan >/dev/null 2>&1
check "plan: no linux-deps list -> key empty, exit 0" grep -qxF "key=" "$work/plan-output"
# The real file, through the script's own reader: its list must parse, or
# every test job would silently run uncached.
mapfile -t real < <(LINUX_DEPS="$here/../../.github/actions/linux-deps/action.yml" RUNNER_TEMP="$work" bash "$cache_sh" packages)
bad_names=0
for p in "${real[@]}"; do [[ $p =~ ^[a-z0-9][a-z0-9.+-]*$ ]] || bad_names=1; done
check "the real linux-deps list parses (${#real[@]} packages: ${real[*]})" test "${#real[@]}" -ge 5 -a "$bad_names" -eq 0

# -- the apt-get calls themselves (MR-2955) ------------------------------------------
# Run linux-deps' install step and `plan` as the runner does, with a sudo that
# only records: its arguments, and the sources.list.d an update would read. An
# update then exits with UPDATE_RC, if that is set.
# $noble stands in for /etc/apt of an ubuntu-24.04 runner with a pinned
# linux-deps. (The one line of apt-update.sh that names /etc/apt is changed to
# read the directory from TEST_ETC.)
deps="$here/../../.github/actions/linux-deps"
ms='https://packages.microsoft.com/ubuntu/24.04/prod'
noble="$work/etc-noble"
mkdir -p "$noble/sources.list.d" "$work/deps" "$work/stub"
echo '# Ubuntu sources have moved to /etc/apt/sources.list.d/ubuntu.sources' >"$noble/sources.list"
echo "deb [arch=amd64,arm64,armhf signed-by=/usr/share/keyrings/microsoft-prod.gpg] $ms noble main" >"$noble/sources.list.d/microsoft-prod.list"
printf '%s\n' 'Types: deb' 'URIs: mirror+file:/etc/apt/apt-mirrors.txt' 'Suites: noble' 'Components: main universe' >"$noble/sources.list.d/ubuntu.sources"
echo 'deb https://snapshot.ubuntu.com/ubuntu/20261130T000000Z jammy main universe' >"$noble/sources.list.d/birdo-snapshot.list"
cp -r "$noble" "$work/noble-before"
cp "$deps/action.yml" "$work/deps/"
if [ -f "$deps/apt-update.sh" ]; then
  sed 's#^etc=/etc/apt$#etc=$TEST_ETC#' "$deps/apt-update.sh" >"$work/deps/apt-update.sh"
  check "apt-update: the test stands in for /etc/apt" grep -qxF 'etc=$TEST_ETC' "$work/deps/apt-update.sh"
fi

awk '
  /^    - name: / { step = index($0, "    - name: apt-get install (") == 1; run = 0 }
  step && /^      run: \|$/ { run = 1; next }
  run { sub(/^        /, ""); print }
' "$deps/action.yml" >"$work/install-step.sh"
check "linux-deps: the install step's script is cut out (one install)" test "$(grep -cE '^sudo apt-get .*install -y ' "$work/install-step.sh")" = 1

cat >"$work/stub/sudo" <<'STUB'
#!/usr/bin/env bash
args="$*"
if [ "${*: -1}" = update ]; then
  parts="$TEST_ETC/sources.list.d"
  for a in "$@"; do case "$a" in Dir::Etc::sourceparts=*) parts="${a#*=}" ;; esac; done
  cp -r "$parts" "$STUB_LOG.sources"
  args="${args//" -o Dir::Etc::sourceparts=$parts"/}"
fi
echo "$args" >>"$STUB_LOG"
[ "${*: -1}" != update ] || exit "${UPDATE_RC:-0}"
STUB
# plan's own `apt-get --print-uris` needs no root. It fails here, so plan stops
# right after its update (and turns the cache off, exit 0).
printf '%s\n' '#!/usr/bin/env bash' 'exit 1' >"$work/stub/apt-get"
chmod +x "$work/stub/sudo" "$work/stub/apt-get"
stubbed() { # stubbed <name> <etc> <command...>: run with the stubs; calls go to calls-<name>, output to out-<name>
  local name="$1" etc="$2"
  shift 2
  STUB_LOG="$work/calls-$name" TEST_ETC="$etc" RUNNER_TEMP="$work" PATH="$work/stub:$PATH" "$@" >"$work/out-$name" || echo "exit $?" >>"$work/calls-$name"
}
if [ "$(PATH="$work/stub:$PATH" command -v sudo)" = "$work/stub/sudo" ]; then
  for pinned in true false; do
    stubbed "pinned-$pinned" "$noble" env PINNED="$pinned" UPDATE="$work/deps/apt-update.sh" bash --noprofile --norc -eo pipefail "$work/install-step.sh"
    check "linux-deps pinned=$pinned: one update, then one install, no failure" \
      test "$(sed -nE 's/^apt-get .* (update|install) ?.*/\1/p; /^exit/p' "$work/calls-pinned-$pinned" | tr '\n' ' ')" = "update install "
  done
  stubbed plan "$noble" env APT_PLAN="$work/p.txt" GITHUB_OUTPUT="$work/plan-output" LINUX_DEPS="$work/deps/action.yml" bash "$cache_sh" plan
  check "plan: one update, no failure" test "$(sed -nE 's/^apt-get .* (update)$/\1/p; /^exit/p' "$work/calls-plan" | tr '\n' ' ')" = "update "

  # A failed update (apt exits 100) fails linux-deps before it installs anything.
  # plan goes on without the cache, and says why.
  for pinned in true false; do
    stubbed "failing-$pinned" "$noble" env UPDATE_RC=100 PINNED="$pinned" UPDATE="$work/deps/apt-update.sh" bash --noprofile --norc -eo pipefail "$work/install-step.sh"
    check "linux-deps pinned=$pinned: a failed update fails the step, nothing is installed" \
      test "$(sed -nE 's/^apt-get .* (update|install) ?.*/\1/p; /^exit/p' "$work/calls-failing-$pinned" | tr '\n' ' ')" = "update exit 100 "
  done
  stubbed failing-plan "$noble" env UPDATE_RC=100 APT_PLAN="$work/p.txt" GITHUB_OUTPUT="$work/plan-output" LINUX_DEPS="$work/deps/action.yml" bash "$cache_sh" plan
  check "plan: a failed update is named, exit 0" \
    test "$(grep '^::warning::' "$work/out-failing-plan")$(grep '^exit' "$work/calls-failing-plan")" = "::warning::apt-archive-cache: apt-get update failed - installing without the cache"

  for who in pinned-true pinned-false plan; do
    check "$who: update does not read the Microsoft source" test ! -e "$work/calls-$who.sources/microsoft-prod.list"
    check "$who: update reads every other source, unchanged" \
      test "$(cd "$work/calls-$who.sources" && sha256sum birdo-snapshot.list ubuntu.sources 2>&1)" = "$(cd "$noble/sources.list.d" && sha256sum birdo-snapshot.list ubuntu.sources)"
  done
  check "the runner's own source files are as they were" diff -r "$work/noble-before" "$noble"

  retries='apt-get -o Acquire::Retries=3'
  check "linux-deps pinned: update leaves out the Translation and cnf indexes" \
    grep -qxF "$retries -o Acquire::Languages=none -o Acquire::IndexTargets::deb::CNF::DefaultEnabled=false update" "$work/calls-pinned-true"
  check "linux-deps unpinned: update has no option of its own" grep -qxF "$retries update" "$work/calls-pinned-false"
  check "plan: the update linux-deps unpinned runs" grep -qxF "$retries update" "$work/calls-plan"
  check "linux-deps: pinned and unpinned install the same packages (pinned adds --allow-downgrades only)" \
    test "$(sed -n 's/ --allow-downgrades install / install /p' "$work/calls-pinned-true")" = "$(grep ' install ' "$work/calls-pinned-false")"

  # apt-update.sh alone: the host is matched exactly, per entry, in both formats.
  update() { stubbed "$1" "$work/etc-$1" bash "$work/deps/apt-update.sh"; }
  mkdir -p "$work/etc-both/sources.list.d" "$work/want-both"
  printf '%s\n' \
    "# $ms" \
    "deb $ms noble main" \
    "deb http://archive.ubuntu.com/ubuntu noble main # not $ms" \
    'deb https://packages.microsoft.com noble main' \
    'deb https://packages.microsoft.com.example.org/ubuntu noble main' >"$work/etc-both/sources.list.d/both.list"
  printf '%s\n' \
    "# $ms" \
    "deb http://archive.ubuntu.com/ubuntu noble main # not $ms" \
    'deb https://packages.microsoft.com.example.org/ubuntu noble main' >"$work/want-both/both.list"
  printf '%s\n' \
    'Types: deb' "URIs: $ms" 'Suites: noble' '' \
    "# not $ms" 'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu' 'Suites: noble' '' \
    'Types: deb' "uris: $ms http://security.ubuntu.com/ubuntu" 'Suites: noble-security' '' \
    'Types: deb' 'URIs:' " $ms" ' http://archive.ubuntu.com/ubuntu' 'Suites: noble-updates' >"$work/etc-both/sources.list.d/both.sources"
  printf '%s\n' \
    '' \
    "# not $ms" 'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu' 'Suites: noble' '' \
    'Types: deb' 'uris: http://security.ubuntu.com/ubuntu' 'Suites: noble-security' '' \
    'Types: deb' 'URIs:' ' http://archive.ubuntu.com/ubuntu' 'Suites: noble-updates' >"$work/want-both/both.sources"
  update both
  check "apt-update: files that name both hosts lose the Microsoft entries only" diff -r "$work/want-both" "$work/calls-both.sources"

  # ubuntu-22.04: Ubuntu's source is in sources.list, so an empty copy is right.
  mkdir -p "$work/etc-jammy/sources.list.d"
  echo 'deb mirror+file:/etc/apt/apt-mirrors.txt jammy main universe' >"$work/etc-jammy/sources.list"
  echo "deb $ms jammy main" >"$work/etc-jammy/sources.list.d/microsoft-prod.list"
  update jammy
  check "apt-update: Ubuntu in sources.list only: update runs" grep -qxF "$retries update" "$work/calls-jammy"
  check "apt-update: ... and reads nothing from sources.list.d" test -z "$(command ls -A "$work/calls-jammy.sources")"

  # No Ubuntu source left: stop, whatever else is there.
  for who in only-microsoft look-alike; do mkdir -p "$work/etc-$who/sources.list.d"; done
  echo '# deb http://archive.ubuntu.com/ubuntu noble main' >"$work/etc-only-microsoft/sources.list"
  echo "deb $ms noble main" >"$work/etc-only-microsoft/sources.list.d/a.list"
  printf '%s\n' 'Types: deb' "URIs: $ms" 'Suites: noble' >"$work/etc-only-microsoft/sources.list.d/b.sources"
  printf '%s\n' 'deb https://ubuntu.com.example.org/ubuntu noble main' 'deb https://notubuntu.com/ubuntu noble main' >"$work/etc-look-alike/sources.list.d/a.list"
  for who in only-microsoft look-alike; do
    update "$who"
    check "apt-update: no Ubuntu source left ($who): exit 1, apt-get not run" test "$(cat "$work/calls-$who")" = "exit 1"
    check "apt-update: no Ubuntu source left ($who): says so" grep -qF '::error::apt-update.sh: no Ubuntu package source is left' "$work/out-$who"
  done
  check "no temporary source directory is left behind" test -z "$(find "$work" -maxdepth 1 -name 'apt-sources.*')"
else
  check "the stub stands in for sudo" false
fi
# A second place that updates would read the Microsoft source again.
updates=$(cd "$here/../.." && grep -rnE --include='*.yml' --include='*.yaml' --include='*.sh' --exclude='*.tests.sh' '^[^#]*sudo apt(-get)? (.* )?update([^a-z-]|$)' .github scripts | cut -d: -f1)
check "apt-update.sh is the one place that runs apt-get update (found: ${updates//$'\n'/ })" test "$updates" = .github/actions/linux-deps/apt-update.sh

if [ "$fail" -ne 0 ]; then
  echo "::error::apt-archive-cache.tests.sh: at least one case failed - see above"
  exit 1
fi
echo "apt-archive-cache self-test: all cases passed"

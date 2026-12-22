#!/usr/bin/env bash
# Tests for scripts/ci/check-deny-ignore-expiry.sh against fixture deny.toml files.
#
# Run: bash scripts/ci/check-deny-ignore-expiry.tests.sh   (needs bash, sed, mktemp)
#
# What must bite:
#   1  time-boxed ignore, one minute before its expiry      -> exit 0, "ok"
#   2  the expiry minute itself                              -> exit 1, EXPIRED names the id
#   3  a day after                                           -> exit 1
#   4  ignores without the marker (plain id, id + reason)    -> not checked, exit 0
#   5  marker not followed by YYYY-MM-DDTHH:MMZ              -> exit 1, MALFORMED
#   6  marker on a line with no id/name (split reason)       -> exit 1, MALFORMED
#   7  an expired stamp in a COMMENT                         -> ignored, exit 0
#   8  CRLF file (a Windows checkout)                        -> same verdicts as LF
#   9  bans skip with name = and the marker                  -> checked like an ignore
#  10  two entries, one expired                              -> exit 1, only that one EXPIRED
#  11  unreadable file / bad clock value                     -> exit 2
#  12  the repo's own deny.toml                              -> no malformed marker,
#      and every advisory it accepts carries one: a date that stands only in a
#      comment ("Review-by: ...") is read by nothing
#  13  the marker as the first word, `Expires ...`           -> checked like `expires`
# Then two mutation checks, each proving a case observes its gate rather than
# just an exit code: (a) with `>=` weakened to `>`, case 2 must see exit 0;
# (b) with the comment skip deleted, case 7 must see exit 1.

set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/check-deny-ignore-expiry.sh"
REPO_DENY="$HERE/../../src-tauri/deny.toml"
FAIL=0
PASS=0
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

ok()   { PASS=$((PASS + 1)); printf '  ok   %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$*"; }
assert_eq() { if [[ "$1" == "$2" ]]; then ok "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
assert_has() { if grep -qF -- "$2" <<<"$1"; then ok "$3"; else fail "$3 (missing '$2')"; fi; }
assert_lacks() { if grep -qF -- "$2" <<<"$1"; then fail "$3 (unexpected '$2')"; else ok "$3"; fi; }

run() { # NOW FILE [SCRIPT] ; sets RC and OUT
  local script="${3:-$SCRIPT}"
  OUT="$(DENY_EXPIRY_NOW="$1" bash "$script" "$2" 2>&1)"
  RC=$?
}

ENTRY='  { id = "RUSTSEC-2026-0649", reason = "MR-2964: fix under the 7-day rule; expires 2026-12-14T03:08Z, remove then" },'
mk() { # NAME LINE...
  local f="$T/$1"
  shift
  { printf '[advisories]\nignore = [\n'; printf '%s\n' "$@"; printf ']\n'; } >"$f"
  printf '%s' "$f"
}

echo "1-3 boundary"
F="$(mk one.toml "$ENTRY")"
run 2026-12-14T03:07Z "$F"
assert_eq "$RC" 0 "1 one minute before: exit 0"
assert_has "$OUT" "ok        $F:3: RUSTSEC-2026-0649 expires 2026-12-14T03:08Z" "1 reports the entry as ok"
assert_has "$OUT" "1 time-boxed, 0 expired, 0 malformed" "1 summary"
run 2026-12-14T03:08Z "$F"
assert_eq "$RC" 1 "2 at the expiry minute: exit 1"
assert_has "$OUT" "EXPIRED   $F:3: RUSTSEC-2026-0649 expired 2026-12-14T03:08Z" "2 names the expired id"
run 2026-12-15T03:08Z "$F"
assert_eq "$RC" 1 "3 a day after: exit 1"

echo "4 unmarked entries"
F="$(mk plain.toml '  "RUSTSEC-2025-0134",' '  { id = "RUSTSEC-2025-0001", reason = "no time box here" },')"
run 2099-01-01T00:00Z "$F"
assert_eq "$RC" 0 "4 unmarked ignores are not checked"
assert_has "$OUT" "0 time-boxed, 0 expired, 0 malformed" "4 summary"

echo "5-6 malformed markers"
F="$(mk bad.toml '  { id = "RUSTSEC-2026-0650", reason = "expires 2026-12-14 03:08Z" },')"
run 2026-01-01T00:00Z "$F"
assert_eq "$RC" 1 "5 stamp with a space instead of T: exit 1"
assert_has "$OUT" "MALFORMED $F:3: RUSTSEC-2026-0650" "5 names the malformed entry"
F="$(mk split.toml '  { id = "RUSTSEC-2026-0659", reason = """held,' '  expires 2026-12-14T03:08Z""" },')"
run 2026-01-01T00:00Z "$F"
assert_eq "$RC" 1 "6 marker split from its id: exit 1"
assert_has "$OUT" "MALFORMED $F:4: 'expires' on a line with no id/name" "6 says why"

echo "7 comments"
F="$(mk comment.toml '  # this ignore expires 2000-01-01T00:00Z (prose, not an entry)' '  "RUSTSEC-2025-0134",')"
COMMENT_F="$F"
run 2026-12-14T03:08Z "$F"
assert_eq "$RC" 0 "7 an expired stamp in a comment is ignored"

echo "8 CRLF"
sed 's/$/\r/' "$T/one.toml" >"$T/crlf.toml"
run 2026-12-14T03:07Z "$T/crlf.toml"
assert_eq "$RC" 0 "8 CRLF before expiry: exit 0"
assert_has "$OUT" "RUSTSEC-2026-0649 expires 2026-12-14T03:08Z" "8 CRLF parses the stamp"
run 2026-12-14T03:08Z "$T/crlf.toml"
assert_eq "$RC" 1 "8 CRLF at expiry: exit 1"

echo "9 bans skip"
F="$T/bans.toml"
printf '[bans]\nskip = [\n  { name = "syn", version = "=2.0.117", reason = "hold; expires 2026-12-15T22:29Z" },\n]\n' >"$F"
run 2026-12-15T22:29Z "$F"
assert_eq "$RC" 1 "9 a time-boxed bans skip expires too"
assert_has "$OUT" "EXPIRED   $F:3: syn expired 2026-12-15T22:29Z" "9 names the crate"

echo "10 mixed"
F="$(mk mixed.toml "$ENTRY" '  { id = "RUSTSEC-2026-0700", reason = "expires 2027-01-01T00:00Z" },')"
run 2026-12-20T00:00Z "$F"
assert_eq "$RC" 1 "10 one expired of two: exit 1"
assert_has "$OUT" "EXPIRED   $F:3: RUSTSEC-2026-0649" "10 the expired one is EXPIRED"
assert_has "$OUT" "ok        $F:4: RUSTSEC-2026-0700 expires 2027-01-01T00:00Z" "10 the other is ok"
assert_has "$OUT" "2 time-boxed, 1 expired, 0 malformed" "10 summary"

echo "11 usage errors"
run 2026-01-01T00:00Z "$T/does-not-exist.toml"
assert_eq "$RC" 2 "11 unreadable file: exit 2"
run 2026-12-14 "$T/one.toml"
assert_eq "$RC" 2 "11 bad clock value: exit 2"

echo "12 the repo's deny.toml"
run 2000-01-01T00:00Z "$REPO_DENY"
assert_eq "$RC" 0 "12 no malformed marker (nothing is expired in the year 2000)"
assert_lacks "$OUT" "MALFORMED" "12 no MALFORMED line"
ACCEPTED="$(grep -v '^[[:space:]]*#' "$REPO_DENY" | grep -oE '"RUSTSEC-[0-9]{4}-[0-9]{4}"' | tr -d '"' | sort -u)"
DATED="$(grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4} expires ' <<<"$OUT" | cut -d' ' -f1 | sort -u)"
assert_eq "$DATED" "$ACCEPTED" "12 every accepted advisory carries an expiry"

echo "13 a capital letter"
F="$(mk capital.toml '  { id = "RUSTSEC-2026-0649", reason = "Expires 2026-12-14T03:08Z (held)" },')"
run 2026-12-14T03:07Z "$F"
assert_eq "$RC" 0 "13 one minute before: exit 0"
assert_has "$OUT" "1 time-boxed, 0 expired, 0 malformed" "13 the entry is counted"
run 2026-12-14T03:08Z "$F"
assert_eq "$RC" 1 "13 at the expiry minute: exit 1"

echo "mutation checks"
MUT_A="$T/mut-a.sh"
sed 's/10#\$now_n >= 10#\$until_n/10#$now_n > 10#$until_n/' "$SCRIPT" >"$MUT_A"
if cmp -s "$SCRIPT" "$MUT_A"; then
  fail "(a) mutant A did not change the script"
else
  run 2026-12-14T03:08Z "$T/one.toml" "$MUT_A"
  assert_eq "$RC" 0 "(a) with > instead of >=, the expiry minute passes: case 2 observes the boundary"
fi
MUT_B="$T/mut-b.sh"
grep -v '\^\[\[:space:\]\]\*#' "$SCRIPT" >"$MUT_B"
if cmp -s "$SCRIPT" "$MUT_B"; then
  fail "(b) mutant B did not change the script"
else
  run 2026-12-14T03:08Z "$COMMENT_F" "$MUT_B"
  assert_eq "$RC" 1 "(b) without the comment skip, case 7's comment trips the check: case 7 observes the skip"
fi

echo
echo "passed $PASS, failed $FAIL"
[[ "$FAIL" -eq 0 ]]

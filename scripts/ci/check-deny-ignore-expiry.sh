#!/usr/bin/env bash
# Fail once a time-boxed cargo-deny exception in deny.toml has expired.
#
# An advisory ignore (or a bans skip) may carry `expires YYYY-MM-DDTHH:MMZ`
# (UTC) in its `reason`, on the same line as its `id` (or `name`). From that
# minute on this script exits 1 and names the entry, so a temporary hold
# cannot outlive its reason with CI green. Taken from the node-agent repo
# (MR-2964); this copy also reads `Expires`, as earlier entries here spelled it.
#
# Entries without the marker are not checked. A marker on a line with no
# `id`/`name`, or not in exactly that shape, also fails: a typo must not turn
# a time-boxed exception into a permanent one. Comment lines are skipped.
#
# Run:   bash scripts/ci/check-deny-ignore-expiry.sh src-tauri/deny.toml
# Tests: bash scripts/ci/check-deny-ignore-expiry.tests.sh
# DENY_EXPIRY_NOW=YYYY-MM-DDTHH:MMZ replaces the clock (the tests use it).
# Exit: 0 nothing expired, 1 expired or malformed marker, 2 usage error.

set -euo pipefail

file="${1:-deny.toml}"
if [[ ! -r "$file" ]]; then
  echo "check-deny-ignore-expiry: cannot read $file" >&2
  exit 2
fi

stamp='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z'
now="${DENY_EXPIRY_NOW:-$(date -u +%Y-%m-%dT%H:%MZ)}"
if [[ ! "$now" =~ ^${stamp}$ ]]; then
  echo "check-deny-ignore-expiry: clock value is not YYYY-MM-DDTHH:MMZ: $now" >&2
  exit 2
fi
# Same fixed-width shape on both sides, so the digits compare as integers.
now_n="${now//[!0-9]/}"

re_label='(id|name)[[:space:]]*=[[:space:]]*"([^"]+)"'
re_expires="[Ee]xpires[[:space:]]+(${stamp})"

timeboxed=0
expired=0
malformed=0
lineno=0
while IFS= read -r line || [[ -n "$line" ]]; do
  lineno=$((lineno + 1))
  line="${line%$'\r'}"
  [[ "$line" =~ ^[[:space:]]*# ]] && continue
  [[ "$line" == *[Ee]xpires* ]] || continue
  if [[ "$line" =~ $re_label ]]; then
    label="${BASH_REMATCH[2]}"
  else
    echo "MALFORMED $file:$lineno: 'expires' on a line with no id/name"
    malformed=$((malformed + 1))
    continue
  fi
  if [[ ! "$line" =~ $re_expires ]]; then
    echo "MALFORMED $file:$lineno: $label: 'expires' is not followed by YYYY-MM-DDTHH:MMZ"
    malformed=$((malformed + 1))
    continue
  fi
  until="${BASH_REMATCH[1]}"
  timeboxed=$((timeboxed + 1))
  until_n="${until//[!0-9]/}"
  if ((10#$now_n >= 10#$until_n)); then
    echo "EXPIRED   $file:$lineno: $label expired $until (now $now): remove the exception and take the fix"
    expired=$((expired + 1))
  else
    echo "ok        $file:$lineno: $label expires $until"
  fi
done <"$file"

echo "check-deny-ignore-expiry: $timeboxed time-boxed, $expired expired, $malformed malformed (now $now)"
if ((expired > 0 || malformed > 0)); then
  exit 1
fi

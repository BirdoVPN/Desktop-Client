#!/usr/bin/env bash
# apt-get update for this repository's Linux jobs: the runner's own sources,
# without the Microsoft one.
#
#   apt-update.sh [apt-get option...]
#
# WHY: GitHub's ubuntu images list packages.microsoft.com as an apt source. No
# job here installs anything from it, but a source that answers 403 fails the
# whole update: on 2026-12-14 that stopped a compile check (MR-2955).
#
# HOW: Dir::Etc::sourceparts points this one call at a temporary copy of
# sources.list.d without that host's entries. Everything else stays: on
# ubuntu-24.04 Ubuntu's own source is in that directory, and so is the snapshot
# source of a pinned linux-deps. Nothing under /etc/apt changes, because a
# self-hosted runner would keep that. If no Ubuntu source is left to read, it
# stops before apt runs.
#
# Callers: action.yml next to this file, and scripts/ci/apt-archive-cache.sh
# plan. Self-test: scripts/ci/apt-archive-cache.tests.sh
set -euo pipefail

etc=/etc/apt

# without_microsoft <list|sources> <file>: the file without the entries of
# exactly packages.microsoft.com. A .list entry is one line. A .sources entry is
# a stanza; one with other URIs too keeps those.
without_microsoft() {
  awk -v format="$1" '
    BEGIN { ms = "https?://packages[.]microsoft[.]com(:[0-9]+)?(/[^ \t]*)?([ \t]+|$)" }
    function end_stanza() {
      if (!uris || left) printf "%s", stanza
      stanza = ""; uris = left = in_uris = 0
    }
    format == "list" { entry = $0; sub(/#.*/, "", entry); if (entry !~ ms) print; next }
    /^[ \t]*$/ { end_stanza(); print; next }
    /^#/ { stanza = stanza $0 "\n"; next }
    /^[^ \t]/ { in_uris = tolower($0) ~ /^uris[ \t]*:/ }
    in_uris {
      uris = 1
      gsub(ms, "")
      value = $0; sub(/^[^ \t:]+[ \t]*:/, "", value)
      if (value ~ /[^ \t]/) left = 1
      else if ($0 ~ /^[ \t]*$/) next
    }
    { stanza = stanza $0 "\n" }
    END { end_stanza() }
  ' "$2"
}

active() { grep -hE '^[[:space:]]*[^#[:space:]]' "$@" || [ $? -eq 1 ]; } # the lines that are not blank or a comment

kept="$(mktemp -d "${RUNNER_TEMP:-/tmp}/apt-sources.XXXXXX")"
trap 'rm -rf "$kept"' EXIT
for f in "$etc"/sources.list.d/*.list "$etc"/sources.list.d/*.sources; do
  [ -f "$f" ] || continue # no such file: the pattern itself
  copy="$kept/${f##*/}"
  without_microsoft "${f##*.}" "$f" >"$copy"
  cmp -s "$f" "$copy" || echo "packages.microsoft.com left out of this update: $f"
  [ -n "$(active "$copy")" ] || rm -f "$copy"
done

# What this update will read: sources.list and the copy. An Ubuntu source is a
# host under ubuntu.com, or the mirror list GitHub's images put in its place.
read_by_update=()
for f in "$etc/sources.list" "$kept"/*; do
  if [ -f "$f" ]; then read_by_update+=("$f"); fi
done
ubuntu='(https?://([a-z0-9-]+\.)*ubuntu\.com(:[0-9]+)?|mirror\+file:/[^[:space:]]*)(/|[[:space:]]|$)'
if [ "${#read_by_update[@]}" -eq 0 ] || ! grep -qE "$ubuntu" <<<"$(active "${read_by_update[@]}")"; then
  echo "::error::apt-update.sh: no Ubuntu package source is left without packages.microsoft.com - not running apt-get update"
  exit 1
fi

# Mirror hiccups are the one flaky part: let apt retry each download (bounded)
# instead of failing the job.
sudo apt-get -o Acquire::Retries=3 -o Dir::Etc::sourceparts="$kept" "$@" update

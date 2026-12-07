#!/bin/sh
# Check that the two secondary lockfiles agree with the workspace's.
#
# `fuzz/` and `apps/web-viewer/` are separate Cargo workspaces with their own
# `Cargo.lock`, and both pull in workspace crates by path (rmd-protocol, and for
# fuzz rmd-session / rmd-rendezvous and everything under them). Both 0.10.0 and
# 0.10.1 shipped with these locks behind the workspace (stale rmd path entries,
# an older rtci) and broke `--locked` builds after the release. Two checks:
#
#  1. Every shared crate — the rtci engine crates (`rtci*`) and the rmd path
#     crates — has the same version(s) in the secondary lock as in `Cargo.lock`.
#  2. The secondary lock is current for its manifest: `cargo update --workspace`
#     (which re-resolves only the workspace's own entries — path versions,
#     dependency edges — and moves nothing else) must leave it unchanged.
#
#   sh deploy/release/check-lock-drift.sh
#
# Fix a failure with, for each lock it names:
#   cargo update --workspace --manifest-path <dir>/Cargo.toml
#   cargo update --manifest-path <dir>/Cargo.toml -p <crate> --precise <version>
# Needs cargo (and network access to the crates.io index for check 2; no crate is
# compiled or downloaded). Leaves the lockfiles as it found them.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

# "name version" for every shared crate in a lockfile: rtci* from any source,
# rmd-* only as a path crate (no `source` line).
shared() {
  awk '
    function emit() {
      if (name ~ /^rtci/ || (name ~ /^rmd-/ && !src)) print name, ver
    }
    /^\[\[package\]\]/ { if (name != "") emit(); name = ""; ver = ""; src = 0; next }
    /^name = /    { name = $3; gsub(/"/, "", name) }
    /^version = / { ver = $3; gsub(/"/, "", ver) }
    /^source = /  { src = 1 }
    END { if (name != "") emit() }
  ' "$1" | sort -u
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
shared Cargo.lock > "$tmp/workspace"

fail=0
for dir in fuzz apps/web-viewer; do
  lock="$dir/Cargo.lock"
  if [ ! -f "$lock" ]; then
    echo "MISSING $lock" >&2
    fail=1
    continue
  fi

  # 1. Shared crates at the workspace's versions. Only crates present in both
  #    locks are compared (rmd-fuzz / rmd-web-viewer are their own).
  shared "$lock" > "$tmp/other"
  for name in $(cut -d' ' -f1 "$tmp/other" | sort -u); do
    grep -q "^$name " "$tmp/workspace" || continue
    ours=$(grep "^$name " "$tmp/workspace" | cut -d' ' -f2 | tr '\n' ' ')
    theirs=$(grep "^$name " "$tmp/other" | cut -d' ' -f2 | tr '\n' ' ')
    if [ "$ours" != "$theirs" ]; then
      echo "DRIFT   $lock: $name $theirs(workspace Cargo.lock: $ours)" >&2
      fail=1
    fi
  done

  # 2. Current for its manifest.
  cp "$lock" "$tmp/before"
  if ! cargo update --workspace --quiet --manifest-path "$dir/Cargo.toml"; then
    echo "ERROR   cargo update --workspace failed for $dir" >&2
    fail=1
  elif ! cmp -s "$lock" "$tmp/before"; then
    echo "STALE   $lock does not match $dir/Cargo.toml; the update would change:" >&2
    diff "$tmp/before" "$lock" >&2 || true
    fail=1
  fi
  cp "$tmp/before" "$lock"
done

if [ "$fail" -ne 0 ]; then
  echo "lockfile drift: update the lock(s) named above (see the header of $0)" >&2
  exit 1
fi
echo "fuzz/Cargo.lock and apps/web-viewer/Cargo.lock agree with the workspace"

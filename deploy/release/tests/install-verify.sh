#!/bin/sh
# Regression tests for install.sh's download verification (security review M2):
# a release without a signature is refused, a bad signature is refused, a
# signature whose trusted comment names another file is refused, a downgrade is
# refused, and RMD_ALLOW_UNSIGNED=1 accepts only a matching same-origin checksum.
#
# Runs against a FAKE release directory served over file:// (RMD_RELEASE_BASE),
# with fake `rmd`/`rmdd` binaries that only print their version, into a temp
# prefix. Needs curl; the signature cases need `minisign` (skipped otherwise,
# with a note). Usage: sh deploy/release/tests/install-verify.sh
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
INSTALL="$HERE/../install.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass() { printf 'ok   - %s\n' "$*"; }
fail() { printf 'FAIL - %s\n' "$*" >&2; exit 1; }

OS="$(uname -s)"; MACH="$(uname -m)"
case "$OS" in Linux) PLAT=linux ;; Darwin) PLAT=macos ;; *) echo "unsupported OS for this test: $OS"; exit 0 ;; esac
case "$MACH" in x86_64|amd64) ARCH=x86_64 ;; arm64|aarch64) ARCH=arm64 ;; *) echo "unsupported arch: $MACH"; exit 0 ;; esac
SLUG="$PLAT-$ARCH"
VER=9.9.9
TARBALL="rmd-$VER-$SLUG.tar.gz"

# --- a fake release ----------------------------------------------------------
REL="$T/release"; mkdir -p "$REL"
STAGE="$T/stage/rmd-$VER-$SLUG/bin"; mkdir -p "$STAGE"
for b in rmdd rmd; do
  printf '#!/bin/sh\necho "%s %s"\n' "$b" "$VER" > "$STAGE/$b"; chmod 0755 "$STAGE/$b"
done
( cd "$T/stage" && tar -czf "$REL/$TARBALL" "rmd-$VER-$SLUG" )
if command -v sha256sum >/dev/null 2>&1; then SUM="$(sha256sum "$REL/$TARBALL" | awk '{print $1}')"
else SUM="$(shasum -a 256 "$REL/$TARBALL" | awk '{print $1}')"; fi

# Run install.sh (a copy with the given pinned public key) against the fake
# release; prints its output; returns its exit status. The installer runs as
# /bin/sh by absolute path with a clean environment; the caller may override PATH.
run_install() { # pubkey-line [env...]
  pub="$1"; shift
  sed "s|^MINISIGN_PUB=.*|MINISIGN_PUB=\"$pub\"|" "$INSTALL" > "$T/install.sh"
  env -i PATH="$PATH" HOME="$T/home" RMD_RELEASE_BASE="file://$REL" RMD_VERSION="$VER" \
    RMD_PREFIX="$T/prefix" RMD_NO_PATH=1 RMD_SERVICE=0 RMD_NO_INPUT_SETUP=1 RMD_MODE=prebuilt \
    "$@" /bin/sh "$T/install.sh" >"$T/out" 2>&1
}
reset_prefix() { rm -rf "$T/prefix" "$T/home"; mkdir -p "$T/prefix/bin" "$T/home"; }
expect_fail() { # label grep-pattern
  if [ "$RC" = 0 ]; then fail "$1 (install succeeded; output: $(cat "$T/out"))"; fi
  grep -qi -- "$2" "$T/out" || fail "$1 (wrong reason; output: $(cat "$T/out"))"
  pass "$1"
}

DUMMY_PUB="RWQnk2aLGipco6JBuLuYSY8TCxq9PCnKfwJqXyWRWEGrsW71VOB47bxl"

# A PATH WITHOUT minisign / rsign (they may be installed on this machine, and
# are in CI), but WITH everything else the installer needs (sh, curl, tar, awk,
# sed, grep, sort, install, …): one directory of symlinks to every executable on
# the real PATH except the verifiers. So the "no verifier" cases are what a
# typical user machine sees, and the installer still runs.
TOOLS="$T/tools"; mkdir -p "$TOOLS"
printf '%s' "$PATH" | tr ':' '\n' | while read -r d; do
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    [ -x "$f" ] && [ ! -d "$f" ] || continue
    n="$(basename "$f")"
    # No verifiers, and no previously installed rmd/rmdd of this machine either.
    case "$n" in minisign|rsign|rmd|rmdd) continue ;; esac
    [ -e "$TOOLS/$n" ] || ln -s "$f" "$TOOLS/$n" 2>/dev/null || true
  done
done
NOTOOLS="$TOOLS"
[ -x "$TOOLS/curl" ] && [ -x "$TOOLS/tar" ] || fail "test setup: curl/tar not linked into the verifier-free PATH"
[ ! -e "$TOOLS/minisign" ] && [ ! -e "$TOOLS/rsign" ] || fail "test setup: a verifier leaked into the verifier-free PATH"

# 1. No verifier, no override: refused (even with a checksum present).
reset_prefix
printf '%s  %s\n' "$SUM" "$TARBALL" > "$REL/SHA256SUMS-$SLUG"
RC=0; run_install "$DUMMY_PUB" PATH="$NOTOOLS" || RC=$?
expect_fail "no verifier installed -> refused" "no signature verifier"

# 2. RMD_ALLOW_UNSIGNED=1 with a matching same-origin checksum: installs.
reset_prefix
RC=0; run_install "$DUMMY_PUB" PATH="$NOTOOLS" RMD_ALLOW_UNSIGNED=1 || RC=$?
[ "$RC" = 0 ] || fail "ALLOW_UNSIGNED + good checksum (output: $(cat "$T/out"))"
[ -x "$T/prefix/bin/rmdd" ] && [ -x "$T/prefix/bin/rmd" ] || fail "binaries installed"
grep -q "integrity only" "$T/out" || fail "warns that the checksum is integrity only"
pass "RMD_ALLOW_UNSIGNED=1 with a matching checksum installs (and says so)"

# 3. RMD_ALLOW_UNSIGNED=1 with a wrong checksum: refused.
reset_prefix
printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "$TARBALL" > "$REL/SHA256SUMS-$SLUG"
RC=0; run_install "$DUMMY_PUB" PATH="$NOTOOLS" RMD_ALLOW_UNSIGNED=1 || RC=$?
expect_fail "ALLOW_UNSIGNED + wrong checksum -> refused" "CHECKSUM MISMATCH"
printf '%s  %s\n' "$SUM" "$TARBALL" > "$REL/SHA256SUMS-$SLUG"

# 4. RMD_ALLOW_UNSIGNED=1 without any checksum: refused.
reset_prefix
rm -f "$REL/SHA256SUMS-$SLUG"
RC=0; run_install "$DUMMY_PUB" PATH="$NOTOOLS" RMD_ALLOW_UNSIGNED=1 || RC=$?
expect_fail "ALLOW_UNSIGNED without a checksum -> refused" "without any verification"
printf '%s  %s\n' "$SUM" "$TARBALL" > "$REL/SHA256SUMS-$SLUG"

# 5. Downgrade: an installed newer version is not replaced without RMD_FORCE.
reset_prefix
printf '#!/bin/sh\necho "rmdd 9.9.10"\n' > "$T/prefix/bin/rmdd"; chmod 0755 "$T/prefix/bin/rmdd"
RC=0; run_install "$DUMMY_PUB" PATH="$NOTOOLS" RMD_ALLOW_UNSIGNED=1 || RC=$?
expect_fail "downgrade 9.9.10 -> 9.9.9 -> refused" "DOWNGRADE"
RC=0; run_install "$DUMMY_PUB" PATH="$NOTOOLS" RMD_ALLOW_UNSIGNED=1 RMD_FORCE=1 || RC=$?
[ "$RC" = 0 ] || fail "downgrade with RMD_FORCE=1 proceeds (output: $(cat "$T/out"))"
pass "downgrade proceeds only with RMD_FORCE=1"

# --- signature cases (minisign) ----------------------------------------------
if ! command -v minisign >/dev/null 2>&1; then
  echo "note - minisign not installed: signature cases skipped"
  exit 0
fi
# The signature cases: the same tool PATH plus minisign (still no rmd/rmdd).
SIGTOOLS="$T/tools-sig"; mkdir -p "$SIGTOOLS"
for f in "$TOOLS"/*; do ln -s "$(readlink "$f" || printf '%s' "$f")" "$SIGTOOLS/$(basename "$f")" 2>/dev/null || true; done
ln -s "$(command -v minisign)" "$SIGTOOLS/minisign"
KEYS="$T/keys"; mkdir -p "$KEYS"
# A password-less test key pair.
minisign -G -W -p "$KEYS/pub" -s "$KEYS/sec" >/dev/null 2>&1 || fail "minisign -G"
PUB="$(tail -n1 "$KEYS/pub")"

# 6. Missing .minisig with a verifier present: refused.
reset_prefix
rm -f "$REL/$TARBALL.minisig"
RC=0; run_install "$PUB" PATH="$SIGTOOLS" || RC=$?
expect_fail "verifier present but no .minisig -> refused" "no signature"

# 7. Garbage signature: refused.
reset_prefix
printf 'untrusted comment: nope\nAAAA\ntrusted comment: nope\nBBBB\n' > "$REL/$TARBALL.minisig"
RC=0; run_install "$PUB" PATH="$SIGTOOLS" || RC=$?
expect_fail "garbage .minisig -> refused" "VERIFICATION FAILED"

# 8. Valid signature under ANOTHER key: refused.
reset_prefix
minisign -G -W -p "$KEYS/pub2" -s "$KEYS/sec2" >/dev/null 2>&1
minisign -S -W -s "$KEYS/sec2" -m "$REL/$TARBALL" -x "$REL/$TARBALL.minisig" -t "$TARBALL" -c "test" >/dev/null 2>&1
RC=0; run_install "$PUB" PATH="$SIGTOOLS" || RC=$?
expect_fail "signature by another key -> refused" "VERIFICATION FAILED"

# 9. Valid signature whose trusted comment names another version: refused.
reset_prefix
minisign -S -W -s "$KEYS/sec" -m "$REL/$TARBALL" -x "$REL/$TARBALL.minisig" -t "rmd-9.9.8-$SLUG.tar.gz" -c "test" >/dev/null 2>&1
RC=0; run_install "$PUB" PATH="$SIGTOOLS" || RC=$?
expect_fail "trusted comment names another artifact -> refused" "trusted comment"

# 10. Valid signature with the right trusted comment: installs.
reset_prefix
minisign -S -W -s "$KEYS/sec" -m "$REL/$TARBALL" -x "$REL/$TARBALL.minisig" -t "$TARBALL" -c "test" >/dev/null 2>&1
RC=0; run_install "$PUB" PATH="$SIGTOOLS" || RC=$?
[ "$RC" = 0 ] || fail "valid signature installs (output: $(cat "$T/out"))"
grep -q "trusted comment names $TARBALL" "$T/out" || fail "reports the trusted comment check"
[ -x "$T/prefix/bin/rmdd" ] || fail "binaries installed"
pass "valid signature with the right trusted comment installs"

echo "all install verification cases passed"

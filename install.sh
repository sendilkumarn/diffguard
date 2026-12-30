#!/bin/sh
# Installs diffguard from a GitHub release.
#
# The irony of `curl … | sh` installing the tool that asks about `curl … | sh`
# is not lost on us. Two things follow from it, and both are the point:
#
#   1. Every download is checked against SHA256SUMS from the same release, and
#      the install stops if it does not match. Read this script before running
#      it, as you would want an agent to.
#   2. You can skip it entirely. The releases page has the same tarballs, and
#      `cargo install diffguard-cli` builds from source.
#
# Usage:
#   ./install.sh                 latest release into ~/.local/bin
#   ./install.sh --version 0.4.0 a particular version
#   ./install.sh --dir /usr/local/bin
#   DIFFGUARD_VERSION=0.4.0 DIFFGUARD_DIR=~/bin ./install.sh

set -eu

REPO="sendilkumarn/diffguard"
version="${DIFFGUARD_VERSION:-latest}"
dir="${DIFFGUARD_DIR:-$HOME/.local/bin}"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --dir) dir="${2:?--dir needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required but not installed."; }

need curl
need tar

case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) die "unsupported processor $(uname -m)." ;;
esac

case "$(uname -s)" in
  Linux) target="$arch-unknown-linux-musl" ;;
  Darwin) target="$arch-apple-darwin" ;;
  *) die "unsupported operating system $(uname -s). On Windows, use install.ps1, scoop, or winget." ;;
esac

if [ "$version" = latest ]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/v${version#v}"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

tarball="diffguard-$target.tar.gz"
echo "Downloading $tarball"
curl -fsSL --proto '=https' --tlsv1.2 "$base/$tarball" -o "$tmp/$tarball" \
  || die "could not download $base/$tarball. Check that this version has a build for $target."
curl -fsSL --proto '=https' --tlsv1.2 "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" \
  || die "could not download the checksums. Refusing to install an unverified binary."

# The sums file names every target; check this one, and insist that it was
# actually there to check. A missing line must never read as a pass.
# The release writes `sha256sum ./*.tar.gz`, so each line reads "<hash>  ./<file>".
expected="$(awk -v f="./$tarball" '$2 == f {print $1}' "$tmp/SHA256SUMS")"
[ -n "$expected" ] || die "SHA256SUMS has no entry for $tarball. Refusing to install."

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$tarball" | cut -d' ' -f1)"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$tmp/$tarball" | cut -d' ' -f1)"
else
  die "neither sha256sum nor shasum is installed, so the download cannot be verified."
fi

if [ "$actual" != "$expected" ]; then
  die "checksum mismatch for $tarball.
  expected $expected
  actual   $actual
Nothing was installed. Report this: https://github.com/$REPO/security"
fi
echo "Checksum ok."

tar -xzf "$tmp/$tarball" -C "$tmp"
[ -f "$tmp/diffguard-$target/diffguard" ] || die "the tarball did not hold the program."

mkdir -p "$dir"
# Replaced in one step, so a half-written program can never be what the hook
# tries to run: diffguard blocks every action it cannot check.
mv "$tmp/diffguard-$target/diffguard" "$tmp/diffguard.new"
chmod 755 "$tmp/diffguard.new"
mv "$tmp/diffguard.new" "$dir/diffguard"

echo "Installed $("$dir/diffguard" --version) to $dir/diffguard"

case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo
     echo "$dir is not on your PATH. Add it:"
     echo "  export PATH=\"$dir:\$PATH\"" ;;
esac

cat <<EOF

Next:
  diffguard scan     see what it would have flagged in past sessions
  diffguard init     turn it on for new sessions
  diffguard doctor   check that it really blocks

If you installed over a copy that Claude Code already points at, run
\`diffguard doctor\` to confirm the path it has is still the right one.
EOF

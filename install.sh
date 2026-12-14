#!/bin/sh
# Install the Rollover release binary for Linux x86-64 or AArch64.
#
#   curl -fsSL https://raw.githubusercontent.com/jainprateek0603/Rollover/main/install.sh | sh
#
# Environment:
#   ROLLOVER_VERSION      version to install, e.g. 1.0.0 (default: the latest release)
#   ROLLOVER_INSTALL_DIR  destination directory (default: $HOME/.local/bin)
#   ROLLOVER_BASE_URL     releases base URL, for mirrors and testing
#                         (default: https://github.com/jainprateek0603/Rollover/releases)
#
# The script downloads the release tarball and SHA256SUMS from GitHub, verifies the
# tarball's SHA-256 and installs the `rollover` binary. It never uses sudo: pick a
# writable ROLLOVER_INSTALL_DIR, or run it as root, to install system-wide.

set -eu

REPO="jainprateek0603/Rollover"
BASE_URL="${ROLLOVER_BASE_URL:-https://github.com/$REPO/releases}"

say() { printf 'rollover-install: %s\n' "$*"; }
die() { printf 'rollover-install: error: %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

download() { # url dest
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        die "curl or wget is required"
    fi
}

latest_version() {
    # The /releases/latest page redirects to /releases/tag/v<version>.
    if command -v curl >/dev/null 2>&1; then
        url=$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$BASE_URL/latest") \
            || die "could not reach $BASE_URL/latest; set ROLLOVER_VERSION"
    elif command -v wget >/dev/null 2>&1; then
        url=$(wget -q -S --spider "$BASE_URL/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')
    else
        die "curl or wget is required"
    fi
    v=${url##*/tag/v}
    if [ -z "$v" ] || [ "$v" = "$url" ]; then
        die "could not determine the latest release (got '$url'); set ROLLOVER_VERSION"
    fi
    printf '%s\n' "$v"
}

sha256() { # file
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        die "sha256sum or shasum is required to verify the download"
    fi
}

need uname
need tar
need mktemp
need awk

os=$(uname -s)
[ "$os" = "Linux" ] || die "unsupported operating system: $os (release binaries exist for Linux only; build from source with cargo)"

case $(uname -m) in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "unsupported architecture: $(uname -m) (release binaries exist for x86_64 and aarch64; build from source with cargo)" ;;
esac

target="$arch-unknown-linux-musl"
version=${ROLLOVER_VERSION:-}
[ -n "$version" ] || version=$(latest_version)
version=${version#v}
name="rollover-$version-$target"
dest=${ROLLOVER_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

say "installing rollover $version ($target)"
download "$BASE_URL/download/v$version/$name.tar.gz" "$tmp/$name.tar.gz" ||
    die "download failed: $BASE_URL/download/v$version/$name.tar.gz"
download "$BASE_URL/download/v$version/SHA256SUMS" "$tmp/SHA256SUMS" ||
    die "download failed: $BASE_URL/download/v$version/SHA256SUMS"

expected=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || die "$name.tar.gz is not listed in SHA256SUMS"
actual=$(sha256 "$tmp/$name.tar.gz")
[ "$actual" = "$expected" ] || die "checksum mismatch for $name.tar.gz: expected $expected, got $actual; nothing installed"
say "checksum OK ($actual)"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
[ -f "$tmp/$name/rollover" ] || die "rollover binary missing from $name.tar.gz"

mkdir -p "$dest" || die "cannot create $dest"
[ -w "$dest" ] || die "$dest is not writable; set ROLLOVER_INSTALL_DIR to a writable directory"
cp "$tmp/$name/rollover" "$dest/rollover.tmp.$$"
chmod 755 "$dest/rollover.tmp.$$"
mv -f "$dest/rollover.tmp.$$" "$dest/rollover"

say "installed $dest/rollover"
"$dest/rollover" --version

case ":${PATH:-}:" in
    *":$dest:"*) ;;
    *) say "note: $dest is not on your PATH; add it, e.g. export PATH=\"$dest:\$PATH\"" ;;
esac

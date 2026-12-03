#!/bin/sh
# Installs the pinned gitleaks CLI into ~/.cargo/bin from its release tarball,
# checked against the sha256 below. Does nothing when this version is installed.
set -eu

VERSION="8.30.1"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) target=linux_x64 sha256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
    Linux-aarch64) target=linux_arm64 sha256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
    Darwin-arm64) target=darwin_arm64 sha256=b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
    Darwin-x86_64) target=darwin_x64 sha256=dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709 ;;
    *) echo "no pinned gitleaks build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

gitleaks version 2>/dev/null | grep -qxF "$VERSION" && exit 0

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL --retry 4 -o "$tmp/gitleaks.tar.gz" \
    "https://github.com/gitleaks/gitleaks/releases/download/v$VERSION/gitleaks_${VERSION}_${target}.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
    echo "$sha256  $tmp/gitleaks.tar.gz" | sha256sum -c -
elif command -v shasum >/dev/null 2>&1; then
    echo "$sha256  $tmp/gitleaks.tar.gz" | shasum -a 256 -c -
else
    echo "no sha256sum or shasum available to verify the gitleaks tarball" >&2
    exit 1
fi
tar xzf "$tmp/gitleaks.tar.gz" -C "$tmp"
mkdir -p "$HOME/.cargo/bin"
install -m 755 "$tmp/gitleaks" "$HOME/.cargo/bin/"
"$HOME/.cargo/bin/gitleaks" version | grep -qxF "$VERSION" || { echo "installed gitleaks is not $VERSION" >&2; exit 1; }

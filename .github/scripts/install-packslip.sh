#!/usr/bin/env bash
# Install the packslip CLI (https://packslip.dev), pinned by version and SHA-256.
# The digests are the ones in packslip's own signed release bundle for this version.
# Usage: .github/scripts/install-packslip.sh DIR   (DIR is added to GITHUB_PATH in CI)
set -euo pipefail
VERSION=1.12.0
dest=${1:?directory to install packslip into}
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) asset=linux-x64 sha=d5ed40ec245c5032785b69b942417365678384a29212cedc61a7d96a3d1c928c ;;
  Linux/aarch64) asset=linux-arm64 sha=49bf05a3f28afaae8d61c3bb60feef6f471fed0050df4945bbde2ad89ed3664a ;;
  *) echo "no pinned packslip build for $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "$dest"
curl -fsSL -o "$dest/packslip" \
  "https://github.com/jdx/packslip/releases/download/v${VERSION}/packslip-v${VERSION}-${asset}"
echo "$sha  $dest/packslip" | sha256sum -c -
chmod +x "$dest/packslip"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$dest" >> "$GITHUB_PATH"; fi
"$dest/packslip" version

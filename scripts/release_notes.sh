#!/bin/sh
# Print the CHANGELOG.md section for a tag (e.g. v0.1.0) plus verification steps.
#   scripts/release_notes.sh v0.1.0           -> release notes on stdout
#   scripts/release_notes.sh --check v0.1.0   -> fail unless the tag matches Cargo.toml
set -eu
cd "$(dirname "$0")/.."
check=0
if [ "${1:-}" = "--check" ]; then check=1; shift; fi
tag=${1:?usage: release_notes.sh [--check] vX.Y.Z}
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
if [ "$tag" != "v$ver" ]; then
  echo "tag $tag does not match Cargo version v$ver" >&2
  exit 1
fi
[ "$check" -eq 1 ] && exit 0
awk -v hdr="## [$ver]" 'index($0, hdr) == 1 { f = 1; next } /^## \[/ { f = 0 } f' CHANGELOG.md
repo=${GITHUB_REPOSITORY:-mrhass2319/NotifyWizard}
cat <<EOF

### Verify the download

\`\`\`bash
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify notifywizard-$ver-linux-\$(uname -m).tar.gz --repo $repo
\`\`\`
EOF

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

### Getting started

1. Download \`notifywizard-$ver-linux-<arch>.tar.gz\` and \`SHA256SUMS\` from this release and
   verify them with \`sha256sum -c --ignore-missing SHA256SUMS\` (see above).
2. Unpack and run the bundled [\`install.sh\`](https://github.com/$repo/blob/$tag/packaging/linux/install.sh):

   \`\`\`bash
   tar xzf notifywizard-$ver-linux-\$(uname -m).tar.gz
   cd notifywizard-$ver-linux-\$(uname -m)
   sudo ./install.sh   # or --hub / --connector for a single role
   \`\`\`

3. Check the configuration read-only with \`notifywizard doctor\` (hub, uses the
   \`NOTIFYWIZARD_*\` environment) or \`notifywizard doctor --connector /etc/notifywizard/connector.toml\`.
4. Full guide: [LINUX_INSTALL.md](https://github.com/$repo/blob/$tag/docs/LINUX_INSTALL.md) and the
   [wiki](https://github.com/$repo/wiki).

> **Maintainers:** GitHub only creates the wiki repository once it has a page. Initialise
> https://github.com/$repo/wiki once by creating any page before the docs sync workflow runs.
EOF

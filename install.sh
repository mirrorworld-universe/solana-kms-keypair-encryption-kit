#!/usr/bin/env bash
# Install kek (KMS Encryption Kit) from the mirrorworld-universe/solana-key-encoder
# private repo. Requires:
#   - cargo  (https://rustup.rs)
#   - gh     (https://cli.github.com) authenticated as a member of the
#            mirrorworld-universe org. Repo access is enforced by GitHub.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mirrorworld-universe/solana-key-encoder/main/install.sh | bash
#   # or, with a pinned tag:
#   KEK_REF=v0.2.0 bash install.sh

set -euo pipefail

REPO="mirrorworld-universe/solana-key-encoder"
REF="${KEK_REF:-main}"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "error: \`$1\` is required but not installed." >&2
    exit 1
  }
}

need cargo
need gh

if ! gh auth status >/dev/null 2>&1; then
  echo "error: gh is not authenticated. Run \`gh auth login\` first." >&2
  exit 1
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

echo "→ Cloning $REPO@$REF into a temp dir..."
gh repo clone "$REPO" "$workdir/src" -- --depth=1 --branch "$REF"

echo "→ Installing kek to \$CARGO_HOME/bin (default: ~/.cargo/bin)..."
cargo install --path "$workdir/src" --locked --force

cat <<EOF

✓ kek installed.

Verify:
  kek --version
  kek --help

If \`kek\` is not on your PATH, add ~/.cargo/bin to PATH:
  export PATH="\$HOME/.cargo/bin:\$PATH"
EOF

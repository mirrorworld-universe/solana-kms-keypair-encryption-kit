#!/usr/bin/env bash
# Install kek (KMS Encryption Kit) from
# mirrorworld-universe/solana-kms-keypair-encryption-kit.
#
# Requires:
#   - cargo  (https://rustup.rs)
#
# If the repository is private, you must also have a GitHub credential
# helper (gh, an SSH key, or a git credential helper) configured for a
# mirrorworld-universe org member. Cargo will reuse whatever git auth is
# already configured for the current shell.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mirrorworld-universe/solana-kms-keypair-encryption-kit/main/install.sh | bash
#   # pin to a release:
#   KEK_REF=v0.2.0 bash install.sh

set -euo pipefail

REPO_URL="https://github.com/mirrorworld-universe/solana-kms-keypair-encryption-kit.git"
REF="${KEK_REF:-main}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: \`cargo\` is required. Install Rust from https://rustup.rs" >&2
  exit 1
fi

echo "→ Installing kek from $REPO_URL @ $REF..."

if [[ "$REF" =~ ^v[0-9] ]]; then
  cargo install --git "$REPO_URL" --tag "$REF" --locked --force
else
  cargo install --git "$REPO_URL" --branch "$REF" --locked --force
fi

cat <<EOF

✓ kek installed.

Verify:
  kek --version
  kek --help

If \`kek\` is not on your PATH, add ~/.cargo/bin to PATH:
  export PATH="\$HOME/.cargo/bin:\$PATH"
EOF

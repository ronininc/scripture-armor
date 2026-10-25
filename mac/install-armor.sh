#!/bin/bash
# Scripture Armor — Mac install (run AFTER the breach scan verdict).
# Assumes this repository is cloned at ~/scripture-armor.
# Creates the identity at ~/.scripture-armor if none exists and prints
# the public identity block + pairing SAS material. Starts nothing,
# installs nothing system-wide.
set -e
cd "$HOME/scripture-armor"
NODE_OK="$(node -e 'const [a]=process.versions.node.split(".").map(Number); console.log(a>=24?"yes":"no")' 2>/dev/null || echo no)"
if [ "$NODE_OK" != "yes" ]; then
  echo "Scripture Armor v4 needs Node >= 24 (ML-KEM-768 / ML-DSA-65 in the standard library)."
  echo "This Mac reports: $(node -v 2>/dev/null || echo 'no node on PATH')"
  echo "Install Node 24 (e.g. from nodejs.org or: brew install node@24) and re-run this script."
  exit 1
fi
echo "node: $(node -v) — OK"
if [ -f "$HOME/.scripture-armor/identity.json" ]; then
  echo "identity already exists at ~/.scripture-armor — loading it (PQ migration is automatic if it predates v4):"
else
  echo "creating identity at ~/.scripture-armor:"
fi
node armor.mjs identity
echo ""
echo "Install complete. Your public identity block is printed above by the identity command."
echo "Daemon (when you want it running):  node ~/scripture-armor/vaultd.mjs"

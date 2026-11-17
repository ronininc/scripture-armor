#!/bin/bash
# Integration smoke for the constant-time owner-token gate in a REAL vaultd (temp HOME, test
# identity, short /tmp path because macOS limits unix socket paths to 104 bytes — the long
# $TMPDIR path is why test/run-tests.mjs's daemon checks fail with EINVAL on this Mac).
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
BASE=/tmp; [ -d /tmp/claude-502 ] && BASE=/tmp/claude-502
T=$(mktemp -d "$BASE/sa.XXXX"); export HOME=$T
ID=$(node product-paths.mjs --home "$T" --field identityDir)
node armor.mjs identity --label smoke --identity-dir "$ID" >/dev/null 2>&1
node --disable-sigusr1 vaultd.mjs serve --identity-dir "$ID" --socket "$ID/vaultd.sock" > "$T/serve.log" 2>&1 & PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S "$ID/owner/vaultd.sock.owner" ] && break; sleep 0.5; done
echo "real token (CLI):  $(node vaultd.mjs estate-status --identity-dir "$ID" --socket "$ID/vaultd.sock" 2>&1 | head -1 | cut -c1-40)…"
for tok in "" "short" "$(printf '0%.0s' $(seq 48))" "$(cat "$ID/owner/vaultd.sock.owner.token")x"; do
  printf 'token %-10s -> ' "len=${#tok}"
  node -e 'const s=require("net").connect(process.argv[1]);s.on("connect",()=>s.write(JSON.stringify({cmd:"estate-status",owner_token:process.argv[2]})+"\n"));s.on("data",d=>{console.log(String(d).trim().slice(0,90));s.end()});' "$ID/owner/vaultd.sock.owner" "$tok"
done
kill $PID; wait $PID 2>/dev/null; rm -rf "$T"

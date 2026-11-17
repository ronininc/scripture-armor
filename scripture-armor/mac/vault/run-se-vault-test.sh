#!/bin/bash
# Build and run the Secure Enclave se-hybrid-v1 test (unsigned; linker ad-hoc signature only).
# Keys: created in-test with [.privateKeyUsage] only (no prompts); blobs only in a mktemp dir that
# is removed at the end. No Keychain writes. Records output to vault/evidence/.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$ROOT/vault/evidence"; mkdir -p "$EVID"
P="$(sysctl -n kern.memorystatus_vm_pressure_level)"
if [ "$P" -ge 4 ]; then echo "memory pressure level $P: not building now" >&2; exit 75; fi
if command -v ollama >/dev/null && [ "$(ollama ps 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')" != "0" ]; then echo "an ollama model is loaded: not compiling" >&2; exit 75; fi
BUILD="$(mktemp -d)"; WORKROOT="$(mktemp -d)"; WORK="$WORKROOT/se-vault-test"
# always remove the SE key blobs, also when a phase fails
trap '[ -x "$BUILD/se-vault-test" ] && "$BUILD/se-vault-test" cleanup "$WORK" >/dev/null 2>&1; rm -rf "$WORKROOT" "$BUILD"' EXIT
swiftc -j1 -Onone -parse-as-library -module-name SEVaultTest "$HERE/SEHybridWrap.swift" "$HERE/SEVaultTestMain.swift" -o "$BUILD/se-vault-test"
swiftc -j1 -Onone -parse-as-library -module-name SEForeignReader "$HERE/SEHybridWrap.swift" "$HERE/SEForeignReaderMain.swift" -o "$BUILD/se-foreign-reader"
OUT="$EVID/se-vault-test-output.txt"
{
  echo "# se-vault-test run $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# $(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion)); $(sysctl -n machdep.cpu.brand_string); $(swiftc --version 2>&1 | head -1)"
  echo "# node $(node --version) openssl $(node -p process.versions.openssl)"
  echo "# binary signature: $(codesign -dv "$BUILD/se-vault-test" 2>&1 | grep -E '^CodeDirectory|^Signature' | tr '\n' ' ')"
  echo "## phase1 (process A)"
  "$BUILD/se-vault-test" phase1 "$WORK" "$EVID"
  echo "## node: wrap a TEST VK to the SE public keys (vault/combiner.mjs)"
  node "$ROOT/vault/test/se-interop-make-wrap.mjs" "$WORK"
  echo "## phase2 (process B, restart)"
  "$BUILD/se-vault-test" phase2 "$WORK" "$EVID" || echo "phase2 exit $?"
  echo "## foreign binary (different code hash, same user) handed the blobs (review M4 / threat D)"
  echo "# foreign binary: $(codesign -dv "$BUILD/se-foreign-reader" 2>&1 | grep -E '^CodeDirectory' ) cdhash differs: $(codesign -dvvv "$BUILD/se-foreign-reader" 2>&1 | grep -c "$(codesign -dvvv "$BUILD/se-vault-test" 2>&1 | grep CDHash= | cut -d= -f2)" | sed 's/^0$/yes/;s/^1$/NO/')"
  "$BUILD/se-foreign-reader" "$WORK"
  echo "## cleanup"
  "$BUILD/se-vault-test" cleanup "$WORK"
  echo "## node: KAT cross-check against the Node reference"
  node --test "$ROOT/vault/test/combiner.test.mjs" 2>&1 | grep -E '^(✔|✖|﹣)|ℹ (tests|pass|fail|skipped)'
  echo "## leftover blob check: $(ls "$WORKROOT" 2>/dev/null | wc -l | tr -d ' ') entries under the temp root"
} 2>&1 | tee "$OUT"

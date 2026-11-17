#!/bin/bash
# Security review 2026-11-17 — packaged-product run (HEAVY: takes the shared heavy.lock for its whole duration).
# Builds an UNSIGNED isolated test app from the CANDIDATE commit (default e58c3f8) in a detached scratch worktree,
# runs the security harnesses against the PACKAGED tree with the BUNDLED node, checks Ghidra does not write into the
# app, then deletes the app + worktree and releases the lock. Never signs, installs or touches /Applications.
#   usage: pkg-run.sh <scratchpad> <evidence-dir> <review-worktree> [commit]
set -u
S="$1"; E="$2"; REVIEW="$3"; COMMIT="${4:-e58c3f8}"
LOCK="$S/heavy.lock"; PK="$S/sec-pkg"; WT="$S/sec-build-wt"; L="$E/pkg"
mkdir -p "$L"
until mkdir "$LOCK" 2>/dev/null; do sleep 20; done; echo security > "$LOCK/owner"
cleanup() {
  chmod -R u+w "$PK" 2>/dev/null; rm -rf "$PK" "$S/sec-pkg-home" "$S/sec-pkg-tree"
  git -C "$REVIEW" worktree remove --force "$WT" >/dev/null 2>&1; rm -rf "$WT"
  echo "cleanup done $(date -u +%FT%TZ); free: $(df -h / | tail -1 | awk '{print $4}')" >> "$L/run.log"
  rm -rf "$LOCK"
}
trap cleanup EXIT
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$L/run.log"; }
log "lock acquired; pressure=$(sysctl -n kern.memorystatus_vm_pressure_level) free=$(df -h / | tail -1 | awk '{print $4}')"
P=$(sysctl -n kern.memorystatus_vm_pressure_level); if [ "$P" -ge 4 ]; then log "ABORT: memory pressure $P"; exit 75; fi
# runtimes are APFS clones (SCRIPTURE_CLONE_RUNTIMES=1): real new data is ~0.3 GB; re-checked after the build
FREEK=$(df -k / | tail -1 | awk '{print $4}'); if [ "$FREEK" -lt 5900000 ]; then log "ABORT: only ${FREEK} KiB free"; exit 75; fi

rm -rf "$WT"; git -C "$REVIEW" worktree add --detach "$WT" "$COMMIT" >> "$L/run.log" 2>&1 || { log "ABORT: worktree"; exit 1; }
log "building unsigned test app from $(git -C "$WT" rev-parse HEAD)"
mkdir -p "$PK"
( cd "$WT/scripture-armor" && SCRIPTURE_NO_SIGN=1 SCRIPTURE_CLONE_RUNTIMES=1 SCRIPTURE_GHIDRA_HOME=/opt/homebrew/Cellar/ghidra/12.2/libexec \
  SCRIPTURE_JDK_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home SCRIPTURE_NODE_BIN=/opt/homebrew/bin/node \
  SCRIPTURE_ALLOW_NONPORTABLE_NODE=1 nice -n 10 sh mac/build-native-app.sh "$PK/Scripture Armor.app" ) > "$L/build.log" 2>&1
BUILD_RC=$?; log "build exit=$BUILD_RC size=$(du -sh "$PK/Scripture Armor.app" 2>/dev/null | cut -f1) free=$(df -h / | tail -1 | awk '{print $4}')"
[ $BUILD_RC -eq 0 ] || exit 1
FREEK=$(df -k / | tail -1 | awk '{print $4}'); if [ "$FREEK" -lt 5242880 ]; then log "ABORT after build: ${FREEK} KiB free (< 5 GB); deleting the app"; exit 75; fi
APP="$PK/Scripture Armor.app"; A="$APP/Contents/Resources/armor"; NODE="$A/runtime/node/bin/node"
log "bundled node: $("$NODE" -p 'process.version+" openssl "+process.versions.openssl')"
codesign -dv "$APP" > "$L/codesign.txt" 2>&1; echo "codesign exit $?" >> "$L/codesign.txt"

# 1. contents inventory of the security-relevant modules + bundle integrity
"$NODE" -e '
const fs=require("fs"),path=require("path"),crypto=require("crypto");const A=process.argv[1];
const b=JSON.parse(fs.readFileSync(path.join(A,"BUNDLE.json")));let ok=0,bad=[],links=0;
for(const f of b.files){const p=path.join(A,f.path);let st;try{st=fs.lstatSync(p)}catch{bad.push("missing "+f.path);continue}
 if(st.isSymbolicLink()){links++;continue} const h=crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex"); h===f.sha256?ok++:bad.push(f.path)}
const has=(r)=>fs.existsSync(path.join(A,r));
const mods=["vault/vault.mjs","vault/primitives.mjs","vault/combiner.mjs","vault/checkpoint.mjs","vault/recovery-words.mjs","vault/airlock-profiles.mjs","vault/firewall-owner.mjs","airlock.mjs","armor.mjs","refit-net.mjs","dock-proof.mjs","output-seal.mjs","entitlement-client.mjs","firewall/trust.mjs","firewall/signing.mjs","firewall/device-key-custody.mjs","lb-exec-boundary.mjs","lb-trust-anchor.mjs","credential-vault.mjs"];
const leaks=[];const walk=(d)=>{for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory()){if(!/tools$|runtime$/.test(p))walk(p)}else if(e.isFile()&&/\.(mjs|json|js|pem|key|sh)$/.test(e.name)){const t=fs.readFileSync(p,"utf8");if(/BEGIN (EC |OPENSSH |)PRIVATE KEY/.test(t)||/"seal_priv"\s*:\s*"[A-Za-z0-9_-]{20,}/.test(t))leaks.push(path.relative(A,p))}}};walk(A);
const tests=[];const walk2=(d)=>{for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory()){if(e.name==="test"||e.name==="evidence")tests.push(path.relative(A,p));if(!/tools$|runtime$/.test(p))walk2(p)}}};walk2(A);
console.log(JSON.stringify({version:b.version,files:b.files.length,hashOk:ok,symlinksRecorded:links,mismatches:bad.slice(0,20),mismatchCount:bad.length,modules:Object.fromEntries(mods.map(m=>[m,has(m)])),privateKeyMaterialFiles:leaks,testOrEvidenceDirs:tests},null,1));
' "$A" > "$L/bundle-inventory.json" 2>&1
log "inventory: $(grep -E '"hashOk"|"mismatchCount"' "$L/bundle-inventory.json" | tr -d '\n ')"

# 2. official vectors through the BUNDLED node's OpenSSL
"$NODE" "$REVIEW/scripture-armor/test/security/vectors.mjs" "$S/secvec" --json "$L/vectors-bundled-node.json" > "$L/vectors-bundled-node.log" 2>&1; log "vectors (bundled node): $(tail -1 "$L/vectors-bundled-node.log")"

# 3. a test tree = the PACKAGED armor dir (symlinked, read-only use) + this review's test/security + the mock issuer
T="$S/sec-pkg-tree"; rm -rf "$T"; mkdir -p "$T/test" "$T/firewall/test"
for e in "$A"/*; do n=$(basename "$e"); [ "$n" = firewall ] || ln -s "$e" "$T/$n"; done
for e in "$A"/firewall/*; do ln -s "$e" "$T/firewall/$(basename "$e")"; done
cp "$WT/scripture-armor/firewall/test/mock-issuer.mjs" "$T/firewall/test/"   # TEST-ONLY issuer, not shipped
cp -R "$REVIEW/scripture-armor/test/security" "$T/test/security"
mkdir -p "$S/sec-tmp"
( cd "$T" && TMPDIR="$S/sec-tmp/" nice -n 10 "$NODE" --test --test-reporter=spec test/security/armor-level.test.mjs ) > "$L/armor-level-packaged.log" 2>&1; log "armor-level (packaged): $(grep -E '^ℹ (pass|fail)' "$L/armor-level-packaged.log" | tr '\n' ' ')"
( cd "$T" && TMPDIR="$S/sec-tmp/" nice -n 10 "$NODE" test/security/vault-e2e.mjs "$L/vault-e2e-packaged.json" ) > "$L/vault-e2e-packaged.log" 2>&1; log "vault-e2e (packaged): $(tail -1 "$L/vault-e2e-packaged.log")"
( cd "$T" && nice -n 10 "$NODE" test/security/airlock-e2e.mjs "$L/airlock-e2e-packaged.json" ) > "$L/airlock-e2e-packaged.log" 2>&1; log "airlock-e2e (packaged): $(tail -1 "$L/airlock-e2e-packaged.log")"
( cd "$T" && nice -n 10 "$NODE" test/security/lb-leak.mjs "$L/lb-leak-packaged.json" "$E" ) > "$L/lb-leak-packaged.log" 2>&1; log "lb-leak (packaged): $(tail -1 "$L/lb-leak-packaged.log")"

# 4. dashboard replay (separate attacker process) with the bundled node
"$NODE" "$E/../../repro/dashboard-replay-3proc.mjs" "$A" "packaged unsigned test app from $COMMIT (bundled node)" > "$L/dashboard-replay-3proc-packaged.json" 2>&1; log "dashboard replay: $(grep '"allPass"' "$L/dashboard-replay-3proc-packaged.json")"

# 5. packaged LB / firewall / vault surfaces on a fresh identity
H="$S/sec-pkg-home"; rm -rf "$H"; mkdir -p "$H/Library/Application Support" "$H/id" "$H/fw"
{ echo "== lb access (fresh identity)"; HOME="$H" "$NODE" "$A/lb-host.mjs" access --identity-dir "$H/id"; echo "exit=$?"
  echo "== firewall status (fresh profile)"; HOME="$H" "$NODE" "$A/firewall/status-cli.mjs" "$H/fw"; echo "exit=$?"
  echo "== vault migrate status (no vault)"; HOME="$H" "$NODE" "$A/vault/migrate-cli.mjs" identity status --vault-dir "$H/v" --checkpoint "$H/cp.json" --identity-dir "$H/id"; echo "exit=$?"
} > "$L/packaged-surfaces.txt" 2>&1

# 6. Ghidra integrity: snapshot the app tree, real scan with a fresh HOME (has Library/Application Support), compare
snap() { ( cd "$APP" && find . \( -type f -o -type l \) -print0 | sort -z | xargs -0 shasum -a 256 2>/dev/null ) ; }
snap > "$L/app-tree-before.sha256"; find "$APP" -type d | sort > "$L/app-dirs-before.txt"
printf '#include <stdio.h>\nint main(void){puts("security review fixture");return 0;}\n' > "$H/fx.c"; clang -O0 -o "$H/fixture-bin" "$H/fx.c" 2>>"$L/run.log"
( cd "$H" && HOME="$H" TMPDIR="$H/" nice -n 10 "$NODE" "$A/scan.mjs" "$H/fixture-bin" --identity-dir "$H/id" ) > "$L/ghidra-scan.txt" 2>&1; echo "scan exit=$?" >> "$L/ghidra-scan.txt"
snap > "$L/app-tree-after.sha256"; find "$APP" -type d | sort > "$L/app-dirs-after.txt"
{ echo "tree files before: $(wc -l < "$L/app-tree-before.sha256") after: $(wc -l < "$L/app-tree-after.sha256")"
  if cmp -s "$L/app-tree-before.sha256" "$L/app-tree-after.sha256" && cmp -s "$L/app-dirs-before.txt" "$L/app-dirs-after.txt"; then echo "APP TREE BYTE-IDENTICAL BEFORE/AFTER REAL SCAN"; else echo "APP TREE CHANGED"; diff "$L/app-tree-before.sha256" "$L/app-tree-after.sha256" | head -20; diff "$L/app-dirs-before.txt" "$L/app-dirs-after.txt" | head; fi
  echo "lock files in app: $(find "$APP" -name '*.lock*' | wc -l | tr -d ' ')  in per-user copy: $(find "$H/Library/Application Support" -name '*.lock*' 2>/dev/null | wc -l | tr -d ' ')"
  echo "scan record head: $(grep -m1 -o '"verdict":"[a-z]*"' "$L/ghidra-scan.txt")  ghidra used: $(grep -c -i ghidra "$L/ghidra-scan.txt")"
} > "$L/ghidra-integrity.txt"
rm -f "$L/app-tree-before.sha256" "$L/app-tree-after.sha256"   # large; the verdict above is the evidence
log "ghidra integrity: $(head -2 "$L/ghidra-integrity.txt" | tail -1)"
log "done"

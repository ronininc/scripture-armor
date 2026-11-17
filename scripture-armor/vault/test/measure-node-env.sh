#!/bin/bash
# Records the Node/OpenSSL facts the vault design relies on (review M1: [MEASURED] must be recorded).
# Local only; starts two short-lived node processes and signals ONLY those (SIGUSR1 inspector check).
set -u
echo "# measured $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(sw_vers -productName 2>/dev/null) $(sw_vers -productVersion 2>/dev/null) $(sysctl -n machdep.cpu.brand_string 2>/dev/null) mem=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1073741824 ))GiB"
echo "node=$(node --version) openssl=$(node -p process.versions.openssl) path=$(command -v node)"
node -e '
const c=require("crypto");
const has=(f)=>{try{f();return true}catch(e){return "no: "+e.message}};
console.log("ml-kem-768:", has(()=>c.encapsulate(c.generateKeyPairSync("ml-kem-768").publicKey)));
console.log("ml-dsa-65:", has(()=>c.sign(null,Buffer.from("x"),c.generateKeyPairSync("ml-dsa-65").privateKey)));
console.log("x25519/ed25519/chacha20-poly1305/aes-256-gcm:", ["x25519","ed25519"].every(t=>c.generateKeyPairSync(t)) && c.getCiphers().includes("chacha20-poly1305") && c.getCiphers().includes("aes-256-gcm"));
console.log("hkdfSync info=1024 B:", has(()=>c.hkdfSync("sha256",Buffer.alloc(32),Buffer.alloc(0),Buffer.alloc(1024),32)));
console.log("hkdfSync info=1025 B:", has(()=>c.hkdfSync("sha256",Buffer.alloc(32),Buffer.alloc(0),Buffer.alloc(1025),32)));
for (const [name,m,t] of [["interactive (256 MiB, t=3, p=1)",262144,3],["test (8 MiB, t=1, p=1)",8192,1]]) {
  const t0=process.hrtime.bigint(); c.argon2Sync("argon2id",{message:Buffer.from("x"),nonce:Buffer.alloc(16),parallelism:1,tagLength:32,memory:m,passes:t});
  console.log("argon2id "+name+": "+Number((process.hrtime.bigint()-t0)/1000000n)+" ms");
}'
for flag in "" "--disable-sigusr1"; do
  ERR=$(mktemp)
  node $flag -e 'setTimeout(()=>{}, 2500)' 2>"$ERR" & PID=$!
  sleep 0.7; kill -USR1 $PID 2>/dev/null; sleep 0.8
  if kill -0 $PID 2>/dev/null; then ALIVE=alive; kill $PID; else ALIVE=exited; fi
  wait $PID 2>/dev/null; RC=$?
  echo "SIGUSR1 to node ${flag:-(no flag)}: process $ALIVE (rc=$RC); inspector started: $(grep -q 'Debugger listening' "$ERR" && echo YES || echo no)"
  rm -f "$ERR"
done

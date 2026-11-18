#!/usr/bin/env node
// card-manifest.mjs — assemble and sign a Scripture Armor card (layout v2). Build side: run by the owner (or a test) with
// a developer Node, never from the card.
//
//   node card/card-manifest.mjs keygen   --out DIR                       TEST Ed25519 key pair (labelled TEST KEY — NOT PRODUCTION)
//   node card/card-manifest.mjs assemble --out <card>/ScriptureArmor --key PRIV.pem [--label L] [--card-id ID]
//                                        [--package darwin-arm64=FILE[,build=TEXT][,minTier=N]]... [--no-copy]
//   node card/card-manifest.mjs sign     --card <card>/ScriptureArmor --key PRIV.pem      re-sign manifest.json as it stands
//   node card/card-manifest.mjs verify   --card <card>/ScriptureArmor --pub PUB.pem       independent Node-side check
//
// The manifest is deliberately line-oriented JSON: one top-level field, one package, one card file per line, values never
// containing '"' or '\'. The POSIX entry script (card/start) reads it with sed ONLY after the Ed25519 signature over
// the exact bytes verified against the key pinned in the entry script — so the format is a parsing convenience on top of
// an authenticated file, not a trust decision. The signing key's public half is stamped into `start` (never read from
// the manifest). Which key signs a production card is the owner's decision; this tool labels a key TEST unless told
// otherwise and refuses to assemble with a label that does not say what the key is.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const TEST_LABEL = 'TEST KEY — NOT PRODUCTION';
export const SCHEMA = 'scripture-armor.card-manifest/2';
export const KAT_MSG = 'scripture-armor card verifier self-test v1';
const SUPPORT = ['start', 'start.cmd', 'START-HERE.txt', 'SESSION-TRACES.txt', 'host-capabilities.mjs'];

// What is NOT on the card, and why — signed into every manifest so the entry points can explain it exactly.
const RUNTIME_GATE = 'the Node runtime it needs is not admitted: Armor\'s supply-chain gate quarantined the only Node 26.4.0 distribution it has examined (darwin-arm64: 298 findings awaiting an owner-signed acknowledgement; bin/node unscanned after a 900 s Ghidra timeout on an 8 GB host), and the other distributions have not been examined';
const ADMIT = (dist) => `1) the official ${dist} with SHASUMS256.txt and its signature, OpenPGP-verified against the Node release keys; 2) Armor's gate scan to a releasable result (bin/node needs a host that can finish Ghidra analysis, or an owner policy for partial scans); 3) an owner-signed acknowledgement of every finding (no owner acknowledgement key exists yet); 4) a build for this platform; 5) this manifest re-signed`;
export const PLATFORM_MATRIX = [
  { id: 'darwin-arm64', os: 'darwin', arch: 'arm64', status: 'not-built', reason: 'no package was supplied when this card was assembled', needs: 'the darwin-arm64 DMG, then re-assemble' },
  { id: 'darwin-x64', os: 'darwin', arch: 'x64', status: 'not-built', reason: `no Intel (x64) Mac package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.4.0-darwin-x64.tar.gz')}; built and tested on an Intel Mac` },
  { id: 'linux-x64', os: 'linux', arch: 'x64', status: 'not-built', reason: `no Linux package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.4.0-linux-x64.tar.xz')}; plus a Linux launch path in this entry script (package kind tar: not written)` },
  { id: 'linux-arm64', os: 'linux', arch: 'arm64', status: 'not-built', reason: `no Linux package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.4.0-linux-arm64.tar.xz')}; plus a Linux launch path in this entry script (package kind tar: not written)` },
  { id: 'windows-x64', os: 'windows', arch: 'x64', status: 'not-built', reason: `no Windows package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.4.0-win-x64.zip')}; plus a Windows session launcher (start.cmd only explains today) and a session runtime dir for named pipes` },
  { id: 'windows-arm64', os: 'windows', arch: 'arm64', status: 'not-built', reason: `no Windows package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.4.0-win-arm64.zip')}; plus a Windows session launcher` },
  { id: 'android-arm64', os: 'android', arch: 'arm64', status: 'not-built', reason: 'Android does not run programs from removable storage; Armor on Android needs a companion app, which is not built', needs: 'a companion app installed by the owner (Play or side-load), which reads the card through the Storage Access Framework after the owner grants the folder' },
  { id: 'ios-arm64', os: 'ios', arch: 'arm64', status: 'not-built', reason: 'iOS and iPadOS never execute code from external storage; Armor there needs a companion App Store or TestFlight app, which is not built', needs: 'a companion app installed by the owner, which opens the card through the Files app document picker; it could read session evidence, never run the desktop packages' },
];
export const COMPONENTS = [
  { id: 'component:littlebrother-toolkit:darwin-arm64', os: 'darwin', arch: 'arm64', status: 'quarantined-not-shipped', reason: 'all 18 native toolkit tools and their runtimes are quarantined by the supply-chain gate', needs: 'owner review and a signed acknowledgement per tool, then a toolkit build; Little Brother refuses without it and without an entitlement' },
];

const parseArgs = (argv) => { const o = { _: [], package: [] }; for (let i = 0; i < argv.length; i++) { const a = argv[i]; if (a.startsWith('--')) { const k = a.slice(2); const v = argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') ? argv[++i] : true; if (k === 'package') o.package.push(v); else o[k] = v; } else o._.push(a); } return o; };
const sha256File = (f) => { const h = crypto.createHash('sha256'); const fd = fs.openSync(f, 'r'); const b = Buffer.alloc(1 << 22); try { let n; while ((n = fs.readSync(fd, b, 0, b.length, null))) h.update(b.subarray(0, n)); } finally { fs.closeSync(fd); } return h.digest('hex'); };
export const fingerprint = (pub) => `sha256:${crypto.createHash('sha256').update((pub instanceof crypto.KeyObject ? pub : crypto.createPublicKey(pub)).export({ type: 'spki', format: 'der' })).digest('hex')}`;
const safe = (v, what) => { const s = String(v); if (/["\\\n\r\0]/.test(s)) throw new Error(`manifest value for ${what} contains a forbidden character`); return s; };
const line = (obj) => `{${Object.entries(obj).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => `"${k}":"${safe(v, k)}"`).join(',')}}`;

export function keygen(outDir, label = TEST_LABEL) {
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const priv = path.join(outDir, 'card-signing-TEST.key.pem'), pub = path.join(outDir, 'card-signing-TEST.pub.pem');
  fs.writeFileSync(priv, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(pub, `${label}\n${publicKey.export({ type: 'spki', format: 'pem' })}`);
  return { priv, pub, fingerprint: fingerprint(publicKey), label };
}

/** Inspect a darwin package image read-only: features, host library needs, version. */
export function inspectDmg(file) {
  const mp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-inspect-'));
  execFileSync('hdiutil', ['attach', '-readonly', '-nobrowse', '-noautoopen', '-mountpoint', mp, file], { stdio: 'ignore' });
  try {
    const armor = path.join(mp, 'Scripture Armor.app', 'Contents', 'Resources', 'armor');
    const bundle = JSON.parse(fs.readFileSync(path.join(armor, 'BUNDLE.json'), 'utf8'));
    const features = [];
    if (fs.readFileSync(path.join(armor, 'daemon-transport.mjs'), 'utf8').includes('ARMOR_RUNTIME_DIR')) features.push('session-runtime-dir');
    if (fs.existsSync(path.join(armor, 'tools', 'ghidra'))) features.push('ghidra');
    if (fs.existsSync(path.join(armor, 'armor-tools.mjs'))) features.push('tool-calls');
    const node = bundle.runtime?.node ?? {};
    return { version: bundle.version, features, hostLibs: node.portable === false ? (node.externalLibraries ?? []) : [], portable: node.portable !== false };
  } finally { execFileSync('hdiutil', ['detach', '-quiet', mp]); fs.rmSync(mp, { recursive: true, force: true }); }
}

function stampStart(src, dst, privPem, label) {
  const priv = crypto.createPrivateKey(privPem), pub = crypto.createPublicKey(priv);
  const pem = pub.export({ type: 'spki', format: 'pem' }).trim();
  const kat = crypto.sign(null, Buffer.from(KAT_MSG), priv).toString('base64');
  let s = fs.readFileSync(src, 'utf8');
  for (const [k, v] of [['@@KEY_LABEL@@', label], ['@@KEY_FPR@@', fingerprint(pub)], ['@@KEY_PEM@@', pem], ['@@KAT_SIG@@', kat]]) {
    if (/'/.test(v)) throw new Error('stamp value contains a quote'); if (!s.includes(k)) throw new Error(`entry template lacks ${k}`); s = s.replace(k, v);
  }
  fs.writeFileSync(dst, s, { mode: 0o755 });
}

export function writeManifest(cardDir, { cardId, label, privPem, packages, created = new Date().toISOString() }) {
  const pub = crypto.createPublicKey(crypto.createPrivateKey(privPem));
  const byId = new Map(PLATFORM_MATRIX.map((p) => [p.id, { ...p }]));
  for (const p of packages) byId.set(p.id, p);
  const files = SUPPORT.filter((f) => fs.existsSync(path.join(cardDir, f))).map((f) => ({ file: f, sha256: sha256File(path.join(cardDir, f)), size: String(fs.statSync(path.join(cardDir, f)).size) }));
  const rows = [...byId.values(), ...COMPONENTS].map((p) => line({ id: p.id, os: p.os, arch: p.arch, status: p.status, kind: p.kind, path: p.path, sha256: p.sha256, size: p.size, minTier: p.minTier,
    version: p.version, build: p.build, features: p.features, hostLibs: p.hostLibs, reason: p.reason, needs: p.needs }));
  const text = [
    '{',
    `  "schema":"${SCHEMA}",`,
    `  "cardId":"${safe(cardId, 'cardId')}",`,
    `  "created":"${created}",`,
    `  "signingKeyLabel":"${safe(label, 'label')}",`,
    `  "signingKeyFingerprint":"${fingerprint(pub)}",`,
    `  "statusValues":"verified = present, sha256 and size signed here; quarantined-not-shipped = held by the supply-chain gate, not on this card; not-built = does not exist yet (see reason and needs)",`,
    '  "packages":[',
    rows.map((r) => `    ${r}`).join(',\n') + ',',
    '    {"end":"packages"}',
    '  ],',
    '  "files":[',
    files.map((f) => `    ${line(f)}`).join(',\n') + (files.length ? ',' : ''),
    '    {"end":"files"}',
    '  ]',
    '}',
    '',
  ].join('\n');
  JSON.parse(text); // must stay valid JSON
  fs.writeFileSync(path.join(cardDir, 'manifest.json'), text);
  signManifest(cardDir, privPem);
  return text;
}
export function signManifest(cardDir, privPem) {
  const sig = crypto.sign(null, fs.readFileSync(path.join(cardDir, 'manifest.json')), crypto.createPrivateKey(privPem));
  fs.writeFileSync(path.join(cardDir, 'manifest.sig'), sig);
}
export function verifyManifest(cardDir, pubPem) {
  const pem = String(pubPem).slice(String(pubPem).indexOf('-----BEGIN'));
  return crypto.verify(null, fs.readFileSync(path.join(cardDir, 'manifest.json')), crypto.createPublicKey(pem), fs.readFileSync(path.join(cardDir, 'manifest.sig')));
}

export function assemble({ out, keyFile, label = TEST_LABEL, cardId = `card-${crypto.randomBytes(8).toString('hex')}`, packages = [], copy = true, inspect = inspectDmg }) {
  if (!/TEST KEY|PRODUCTION KEY/.test(label)) throw new Error('refusing: the key label must say TEST KEY or PRODUCTION KEY');
  const privPem = fs.readFileSync(keyFile, 'utf8');
  fs.mkdirSync(path.join(out, 'portable'), { recursive: true });
  stampStart(path.join(HERE, 'start'), path.join(out, 'start'), privPem, label);
  for (const f of ['start.cmd', 'START-HERE.txt', 'SESSION-TRACES.txt', 'host-capabilities.mjs']) fs.copyFileSync(path.join(HERE, f), path.join(out, f));
  // The version-1 loader stays on the card (a Mac with the v1 instructions keeps working); SHA256SUMS below feeds it.
  fs.copyFileSync(path.join(HERE, '..', 'mac', 'card', 'armor-card.sh'), path.join(out, 'armor')); fs.chmodSync(path.join(out, 'armor'), 0o755);
  fs.copyFileSync(path.join(HERE, '..', 'mac', 'card', 'README-CARD.txt'), path.join(out, 'README-v1.txt'));
  const pk = [], sums = [];
  for (const spec of packages) {
    const [head, ...opts] = String(spec).split(','); const [id, file] = head.split('=');
    const o = Object.fromEntries(opts.map((x) => x.split('=')));
    const base = PLATFORM_MATRIX.find((p) => p.id === id); if (!base) throw new Error(`unknown platform id ${id}`);
    if (!/\.dmg$/.test(file) || base.os !== 'darwin') throw new Error(`only darwin .dmg packages can be assembled by this version (got ${id}=${file})`);
    const rel = `platform/${id}/${path.basename(file)}`, dest = path.join(out, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    if (copy) fs.copyFileSync(file, dest); else if (!fs.existsSync(dest)) throw new Error(`--no-copy but ${rel} is not on the card`);
    const info = inspect(dest);
    const sha = sha256File(dest);
    pk.push({ id, os: base.os, arch: base.arch, status: 'verified', kind: 'dmg', path: rel, sha256: sha, size: String(fs.statSync(dest).size), minTier: String(o.minTier ?? 1),
      version: info.version, build: o.build ?? (info.portable ? 'build' : 'TEST build, non-portable runtime'), features: info.features.join(','), hostLibs: info.hostLibs.join(':') });
    sums.push(`${sha}  ${id}/${path.basename(file)}`);
  }
  if (sums.length) fs.writeFileSync(path.join(out, 'platform', 'SHA256SUMS'), `${sums.join('\n')}\n`);
  writeManifest(out, { cardId, label, privPem, packages: pk });
  return { cardId, packages: pk };
}

async function main() {
  const o = parseArgs(process.argv.slice(2)); const cmd = o._[0];
  if (cmd === 'keygen') { const k = keygen(path.resolve(o.out ?? '.'), o.label ?? TEST_LABEL); console.log(JSON.stringify(k, null, 2)); return 0; }
  if (cmd === 'assemble') { const r = assemble({ out: path.resolve(o.out), keyFile: o.key, label: o.label ?? TEST_LABEL, cardId: o['card-id'], packages: o.package, copy: o['no-copy'] !== true }); console.log(JSON.stringify(r, null, 2)); return 0; }
  if (cmd === 'sign') { signManifest(path.resolve(o.card), fs.readFileSync(o.key, 'utf8')); return 0; }
  if (cmd === 'verify') { const ok = verifyManifest(path.resolve(o.card), fs.readFileSync(o.pub, 'utf8')); console.log(ok ? 'manifest signature verified' : 'manifest signature INVALID'); return ok ? 0 : 1; }
  console.error('usage: card-manifest.mjs keygen|assemble|sign|verify (see the header)'); return 2;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main();

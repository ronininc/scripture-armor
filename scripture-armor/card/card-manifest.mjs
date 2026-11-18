#!/usr/bin/env node
// card-manifest.mjs — assemble and sign a Scripture Armor card (layout v2). Build side: run by the owner (or a test) with
// a developer Node, never from the card.
//
//   node card/card-manifest.mjs keygen   --out DIR                       TEST Ed25519 key pair (labelled TEST KEY — NOT PRODUCTION)
//   node card/card-manifest.mjs assemble --out <card>/ScriptureArmor --key PRIV.pem [--label L] [--card-id ID]
//                                        [--package darwin-arm64=FILE[,build=TEXT][,minTier=N]]... [--no-copy]
//                                        [--runtime node:darwin-arm64=OFFICIAL-ARCHIVE]... [--runtime python:linux-x64=ARCHIVE]...
//   node card/card-manifest.mjs runtimes [--inventory FILE]            print the runtime matrix the gate state gives today
//
// Runtimes (2026-11-17): runtimes/<node|python>/<os>-<arch>/ carry the gate-ADMITTED official Node and CPython for each
// desktop OS/arch, so a session never needs host Node, host Python or Homebrew. Each runtime gets one signed manifest
// line (status admitted / quarantined-awaiting-ack / not-built, with the exact reason and what is needed) and a
// FILES.sha256 list whose own sha256 is in that line. Only an ADMITTED runtime is ever copied onto a card, and only
// from the exact archive bytes the gate scanned (sha256 = the inventory's origin sha256), extracted in the gate sandbox.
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
import { packagingAdmission, readGateState, readOwnerKey, extractInSandbox, findingsToAcknowledge, INVENTORY_FILE } from '../lb-supply-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const TEST_LABEL = 'TEST KEY — NOT PRODUCTION';
export const SCHEMA = 'scripture-armor.card-manifest/2';
export const KAT_MSG = 'scripture-armor card verifier self-test v1';
const SUPPORT = ['start', 'start.cmd', 'START-HERE.txt', 'SESSION-TRACES.txt', 'LIMITS.txt', 'f4-notice.json', 'HOST-TIER.txt', 'host-capabilities.mjs'];

// What is NOT on the card, and why — signed into every manifest so the entry points can explain it exactly.
const RUNTIME_GATE = 'the Node runtime it needs is not admitted: Armor\'s supply-chain gate examined the official Node 26.13.1 for darwin-arm64, darwin-x64, linux-x64, linux-arm64 and win-x64 (provenance verified: SHASUMS256 + release-key OpenPGP) and QUARANTINED every one (56-57 findings each awaiting an owner-signed acknowledgement; bin/node not Ghidra-analysed on an 8 GB host, static partial only)';
const ADMIT = (dist) => `1) the official ${dist}, provenance verified (done 2026-11-18 except win-arm64); 2) Armor's gate scan to a releasable result (bin/node needs a host that can finish Ghidra analysis, or an owner policy for partial scans); 3) an owner-signed acknowledgement of every finding (no owner acknowledgement key exists yet); 4) a build for this platform; 5) this manifest re-signed`;
export const PLATFORM_MATRIX = [
  { id: 'darwin-arm64', os: 'darwin', arch: 'arm64', status: 'not-built', reason: 'no package was supplied when this card was assembled', needs: 'the darwin-arm64 DMG, then re-assemble' },
  { id: 'darwin-x64', os: 'darwin', arch: 'x64', status: 'not-built', reason: `no Intel (x64) Mac package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.13.1-darwin-x64.tar.gz')}; built and tested on an Intel Mac` },
  { id: 'linux-x64', os: 'linux', arch: 'x64', status: 'not-built', reason: `no Linux package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.13.1-linux-x64.tar.xz')}; plus a Linux launch path in this entry script (package kind tar: not written)` },
  { id: 'linux-arm64', os: 'linux', arch: 'arm64', status: 'not-built', reason: `no Linux package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.13.1-linux-arm64.tar.xz')}; plus a Linux launch path in this entry script (package kind tar: not written)` },
  { id: 'windows-x64', os: 'windows', arch: 'x64', status: 'not-built', reason: `no Windows package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.13.1-win-x64.zip')}; plus a Windows session launcher (start.cmd only explains today) and a session runtime dir for named pipes` },
  { id: 'windows-arm64', os: 'windows', arch: 'arm64', status: 'not-built', reason: `no Windows package exists; ${RUNTIME_GATE}`, needs: `${ADMIT('node-v26.13.1-win-arm64.zip')}; plus a Windows session launcher` },
  { id: 'android-arm64', os: 'android', arch: 'arm64', status: 'not-built', reason: 'Android does not run programs from removable storage; Armor on Android needs a companion app, which is not built', needs: 'a companion app installed by the owner (Play or side-load), which reads the card through the Storage Access Framework after the owner grants the folder' },
  { id: 'ios-arm64', os: 'ios', arch: 'arm64', status: 'not-built', reason: 'iOS and iPadOS never execute code from external storage; Armor there needs a companion App Store or TestFlight app, which is not built', needs: 'a companion app installed by the owner, which opens the card through the Files app document picker; it could read session evidence, never run the desktop packages' },
];
// ---- runtimes ------------------------------------------------------------------------------------------------------
// Card platform id -> supply-gate platform id. windows-arm64 has no gated runtime yet.
export const RUNTIME_PLATFORMS = [
  { id: 'darwin-arm64', os: 'darwin', arch: 'arm64', gate: 'darwin-arm64' },
  { id: 'darwin-x64', os: 'darwin', arch: 'x64', gate: 'darwin-x64' },
  { id: 'linux-x64', os: 'linux', arch: 'x64', gate: 'linux-x64' },
  { id: 'linux-arm64', os: 'linux', arch: 'arm64', gate: 'linux-arm64' },
  { id: 'windows-x64', os: 'windows', arch: 'x64', gate: 'win-x64' },
  { id: 'windows-arm64', os: 'windows', arch: 'arm64', gate: null },
];
export const RUNTIME_KINDS = {
  node: { tool: 'node', label: 'Node.js', bin: (gate) => (gate.startsWith('win-') ? 'node.exe' : 'bin/node'), subset: (gate) => [gate.startsWith('win-') ? 'node.exe' : 'bin/node', 'LICENSE'] },
  python: { tool: 'python-runtime', label: 'CPython', bin: (gate) => (gate.startsWith('win-') ? 'python.exe' : 'bin/python3'), subset: null },
};
const SIGN_CMD = (tool, gate) => `owner: install the owner public key, then with littlebrother/supply/owner-ack.mjs: draft-ack --tool ${tool} --platform ${gate}, review every finding, sign, apply; decide the licence (yes, with evidence); draft-admission, sign, apply; then re-assemble this card with --runtime`;

/** One runtime's status from the gate state: admitted only when packagingAdmission re-verifies everything. */
export function runtimeStatus(kind, plat, { inventory, ownerKeyPem }) {
  const k = RUNTIME_KINDS[kind];
  if (!plat.gate) return { status: 'not-built', reason: `no ${k.label} distribution for ${plat.id} has been examined by the supply-chain gate`, needs: `gate the official ${k.label} build for ${plat.id}, then owner acknowledgement + admission` };
  const rec = inventory.tools?.[k.tool]?.[plat.gate];
  if (!rec) return { status: 'not-built', reason: `no supply-gate record for ${k.tool}/${plat.gate}`, needs: `run lb-supply-run.mjs --tool ${k.tool} --platform ${plat.gate}, then owner acknowledgement + admission` };
  const binScan = (rec.scans ?? []).find((s) => s.path.endsWith(`/${k.bin(plat.gate)}`) || s.path.endsWith(`/${k.bin(plat.gate).replace('bin/python3', 'bin/python')}`)) ?? (rec.scans ?? []).find((s) => /\/(bin\/python3\.\d+|python\.exe)$/.test(s.path));
  const adm = packagingAdmission(rec, { tool: k.tool, platform: plat.gate, sha256: binScan?.sha256 ?? rec.origin?.sha256, ownerKeyPem });
  const base = { version: rec.version, artifact: rec.origin?.file, artifactSha256: rec.origin?.sha256 };
  if (adm.admitted) return { ...base, status: 'admitted', reason: 'admitted by the supply-chain gate (security, provenance, licence and owner admission re-verified)', needs: '' };
  const counts = rec.scanSummary ? Object.entries(rec.scanSummary).map(([v, n]) => `${n} ${v}`).join(', ') : 'no scan summary';
  const partial = (rec.scans ?? []).filter((s) => s.scan?.partial).map((s) => `${s.path.split('/').slice(-2).join('/')} partial (${s.scan.partial.verdict})`);
  const toAck = findingsToAcknowledge(rec.scans ?? []).length;
  return { ...base, status: 'quarantined-awaiting-ack',
    reason: `${k.label} ${rec.version} ${plat.gate} is QUARANTINED by the supply-chain gate (provenance ${rec.checksum?.status}/${(rec.signatures ?? []).map((x) => `${x.kind}:${x.status}`).join('+')}; scan ${counts}; ${toAck} finding(s) need an owner-signed acknowledgement${partial.length ? `; ${partial.join(', ')}: Ghidra could not finish, static-table analysis only` : ''}; no owner key exists); it is not on this card and is never executed`,
    needs: SIGN_CMD(k.tool, plat.gate) + (partial.length ? '; plus an owner policy for partial scans (or a full Ghidra scan on a larger host)' : '') };
}

/** Copy an ADMITTED runtime from its gated archive onto the card. Returns the manifest row fields. */
export async function stageRuntime(cardDir, kind, plat, archive, { inventory, ownerKeyPem }) {
  const k = RUNTIME_KINDS[kind]; const st = runtimeStatus(kind, plat, { inventory, ownerKeyPem });
  if (st.status !== 'admitted') throw new Error(`refusing to put ${kind}:${plat.id} on the card: ${st.status} — ${st.reason}`);
  const sha = sha256File(archive);
  if (sha !== st.artifactSha256) throw new Error(`refusing ${kind}:${plat.id}: archive sha256 ${sha} is not the gated artifact (${st.artifactSha256})`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-rt-'));
  try {
    const tree = await extractInSandbox(archive, path.join(tmp, 'x'), /\.zip$/.test(archive) ? 'zip' : 'tar');
    if (tree.problems.length) throw new Error(`refusing ${kind}:${plat.id}: ${tree.problems.join('; ')}`);
    const top = fs.readdirSync(tree.root); const root = top.length === 1 ? path.join(tree.root, top[0]) : tree.root;
    const rel = `runtimes/${kind}/${plat.id}`; const dest = path.join(cardDir, rel);
    if (fs.existsSync(dest)) throw new Error(`${rel} already exists on the card`);
    const files = [];
    const want = k.subset ? k.subset(plat.gate) : null;
    const copy = (srcRel) => {
      const src = path.join(root, srcRel); const real = fs.realpathSync(src); // FAT32/exFAT hold no symlinks: copy the target bytes
      if (!(real === root || real.startsWith(fs.realpathSync(root) + path.sep))) throw new Error(`${srcRel} resolves outside the runtime`);
      const st2 = fs.statSync(real); if (st2.isDirectory()) { for (const e of fs.readdirSync(src)) copy(path.join(srcRel, e)); return; }
      const out = path.join(dest, srcRel); fs.mkdirSync(path.dirname(out), { recursive: true }); fs.copyFileSync(real, out); fs.chmodSync(out, st2.mode & 0o111 ? 0o755 : 0o644);
      files.push({ rel: srcRel.split(path.sep).join('/'), sha256: sha256File(out), size: st2.size });
    };
    for (const r of want ?? fs.readdirSync(root)) copy(r);
    for (const f of files) if (/[\n\r"\\]/.test(f.rel) || /^\s|\s$/.test(f.rel)) throw new Error(`unsupported file name in runtime: ${JSON.stringify(f.rel)}`);
    files.sort((a, b) => a.rel.localeCompare(b.rel));
    fs.writeFileSync(path.join(dest, 'FILES.sha256'), files.map((f) => `${f.sha256}  ${f.rel}`).join('\n') + '\n');
    return { status: 'admitted', path: rel, sha256: sha256File(path.join(dest, 'FILES.sha256')), size: String(files.reduce((a, f) => a + f.size, 0)), files: String(files.length), bin: k.bin(plat.gate), version: st.version, binSha256: files.find((f) => f.rel === k.bin(plat.gate))?.sha256 ?? '' };
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

/** Manifest rows for every runtime kind x platform (staged ones as given). */
export function runtimeRows({ inventory, ownerKeyPem, staged = {} }) {
  const rows = [];
  for (const kind of Object.keys(RUNTIME_KINDS)) for (const plat of RUNTIME_PLATFORMS) {
    const id = `runtime:${kind}:${plat.id}`;
    if (staged[id]) { rows.push({ id, os: plat.os, arch: plat.arch, ...staged[id], reason: 'admitted by the supply-chain gate; every file listed in FILES.sha256', needs: '' }); continue; }
    const st = runtimeStatus(kind, plat, { inventory, ownerKeyPem });
    const status = st.status === 'admitted' ? 'not-built' : st.status;
    rows.push({ id, os: plat.os, arch: plat.arch, status, version: st.version, reason: st.status === 'admitted' ? 'admitted by the gate but not copied onto this card (assemble with --runtime)' : st.reason, needs: st.status === 'admitted' ? `re-assemble with --runtime ${kind}:${plat.id}=<the gated archive>` : st.needs });
  }
  return rows;
}

export const COMPONENTS = [
  { id: 'component:littlebrother-toolkit:darwin-arm64', os: 'darwin', arch: 'arm64', status: 'quarantined-not-shipped', reason: 'all 18 native toolkit tools and their runtimes are quarantined by the supply-chain gate', needs: 'owner review and a signed acknowledgement per tool, then a toolkit build; Little Brother refuses without it and without an entitlement' },
  // The PenClaw engagement package is a card component like the LB toolkit: a signed "not on the card, here is why" row,
  // never staged as bytes by layout v2. v2 can stage only single runtime trees (node/python) and darwin .dmg packages;
  // it has NO path to carry a Node CLI app with a ~114 MB node_modules, three engine binaries (trivy/semgrep/nuclei) and
  // a browser. So even after the owner admits every component (owner-review-2026-11-18), the package stays off the card
  // until an assembler change adds multi-file component staging (FILES.sha256 per component, admitted-only — no gate change).
  { id: 'component:penclaw-toolkit:darwin-arm64', os: 'darwin', arch: 'arm64', status: 'quarantined-not-shipped', reason: 'the PenClaw package (penclaw @6ce1c55 Node app + node_modules, trivy 0.76.2, semgrep 1.185.0, nuclei 3.11.1, chromium-headless-shell, on the Node runtime) is quarantined by the supply-chain gate, and card layout v2 can stage only single runtime trees and DMG packages — not a Node app with node_modules plus a browser', needs: 'owner review + a signed acknowledgement and admission per component (littlebrother/supply/owner-review-2026-11-18); then a multi-file component-staging path in this assembler (not built today); chromium-headless-shell also needs its pinned revision-1208 bytes on disk (absent) before it can be admitted' },
];

const parseArgs = (argv) => { const o = { _: [], package: [], runtime: [] }; for (let i = 0; i < argv.length; i++) { const a = argv[i]; if (a.startsWith('--')) { const k = a.slice(2); const v = argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') ? argv[++i] : true; if (k === 'package') o.package.push(v); else if (k === 'runtime') o.runtime.push(v); else o[k] = v; } else o._.push(a); } return o; };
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

function stampStart(src, dst, privPem, label, verifiers = '') {
  const priv = crypto.createPrivateKey(privPem), pub = crypto.createPublicKey(priv);
  const pem = pub.export({ type: 'spki', format: 'pem' }).trim();
  const kat = crypto.sign(null, Buffer.from(KAT_MSG), priv).toString('base64');
  let s = fs.readFileSync(src, 'utf8');
  // @@RUNTIME_VERIFIERS@@: "<platform>=<sha256 of the card's ADMITTED node binary> …" — lets a host without an Ed25519
  // openssl (stock macOS: LibreSSL 3.3.6) verify the manifest with the card's own admitted Node, whose bytes are pinned
  // here (the same trust root as the key). Empty when no Node runtime was admitted.
  for (const [k, v] of [['@@KEY_LABEL@@', label], ['@@KEY_FPR@@', fingerprint(pub)], ['@@KEY_PEM@@', pem], ['@@KAT_SIG@@', kat], ['@@RUNTIME_VERIFIERS@@', verifiers]]) {
    if (/'/.test(v)) throw new Error('stamp value contains a quote'); if (!s.includes(k)) throw new Error(`entry template lacks ${k}`); s = s.replace(k, v);
  }
  fs.writeFileSync(dst, s, { mode: 0o755 });
}

export function writeManifest(cardDir, { cardId, label, privPem, packages, runtimes = [], created = new Date().toISOString() }) {
  const pub = crypto.createPublicKey(crypto.createPrivateKey(privPem));
  const byId = new Map(PLATFORM_MATRIX.map((p) => [p.id, { ...p }]));
  for (const p of packages) byId.set(p.id, p);
  const files = SUPPORT.filter((f) => fs.existsSync(path.join(cardDir, f))).map((f) => ({ file: f, sha256: sha256File(path.join(cardDir, f)), size: String(fs.statSync(path.join(cardDir, f)).size) }));
  const rows = [...byId.values(), ...COMPONENTS, ...runtimes].map((p) => line({ id: p.id, os: p.os, arch: p.arch, status: p.status, kind: p.kind, path: p.path, sha256: p.sha256, size: p.size, files: p.files, bin: p.bin, binSha256: p.binSha256, minTier: p.minTier,
    version: p.version, build: p.build, features: p.features, hostLibs: p.hostLibs, reason: p.reason, needs: p.needs }));
  const text = [
    '{',
    `  "schema":"${SCHEMA}",`,
    `  "cardId":"${safe(cardId, 'cardId')}",`,
    `  "created":"${created}",`,
    `  "signingKeyLabel":"${safe(label, 'label')}",`,
    `  "signingKeyFingerprint":"${fingerprint(pub)}",`,
    `  "statusValues":"verified = present, sha256 and size signed here; admitted = a gate-admitted runtime on this card, every file in its FILES.sha256 (sha256 signed here); quarantined-not-shipped / quarantined-awaiting-ack = held by the supply-chain gate, not on this card, never executed; not-built = does not exist yet (see reason and needs)",`,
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

/**
 * Copy the ADMITTED runtimes onto the card (before assemble). specs: ["node:darwin-arm64=ARCHIVE", …]. Refuses any
 * runtime the gate has not admitted, and any archive that is not the gated bytes. Returns { [rowId]: row }.
 */
export async function stageRuntimes(out, specs = [], { inventory = readGateState(INVENTORY_FILE), ownerKeyPem = readOwnerKey() } = {}) {
  const staged = {};
  for (const spec of specs) {
    const [head, archive] = String(spec).split('='); const [kind, id] = head.split(':');
    const plat = RUNTIME_PLATFORMS.find((p) => p.id === id);
    if (!RUNTIME_KINDS[kind] || !plat || !archive) throw new Error(`bad --runtime ${spec} (want node|python:<platform>=<archive>)`);
    staged[`runtime:${kind}:${id}`] = await stageRuntime(out, kind, plat, path.resolve(archive), { inventory, ownerKeyPem });
  }
  return staged;
}

export function assemble({ out, keyFile, label = TEST_LABEL, cardId = `card-${crypto.randomBytes(8).toString('hex')}`, packages = [], copy = true, inspect = inspectDmg,
  stagedRuntimes = {}, inventory = null, ownerKeyPem = undefined }) {
  if (!/TEST KEY|PRODUCTION KEY/.test(label)) throw new Error('refusing: the key label must say TEST KEY or PRODUCTION KEY');
  const privPem = fs.readFileSync(keyFile, 'utf8');
  fs.mkdirSync(path.join(out, 'portable'), { recursive: true });
  const verifiers = Object.entries(stagedRuntimes).filter(([id]) => id.startsWith('runtime:node:')).map(([id, r]) => `${id.slice('runtime:node:'.length)}=${r.binSha256}`).join(' ');
  stampStart(path.join(HERE, 'start'), path.join(out, 'start'), privPem, label, verifiers);
  for (const f of ['start.cmd', 'START-HERE.txt', 'SESSION-TRACES.txt', 'LIMITS.txt', 'f4-notice.json', 'HOST-TIER.txt', 'host-capabilities.mjs']) fs.copyFileSync(path.join(HERE, f), path.join(out, f));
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
  let inv = inventory; try { inv ??= readGateState(INVENTORY_FILE); } catch { inv = { tools: {} }; }
  const runtimes = runtimeRows({ inventory: inv, ownerKeyPem: ownerKeyPem === undefined ? readOwnerKey() : ownerKeyPem, staged: stagedRuntimes });
  writeManifest(out, { cardId, label, privPem, packages: pk, runtimes });
  return { cardId, packages: pk, runtimes: runtimes.map((r) => `${r.id}: ${r.status}`) };
}

async function main() {
  const o = parseArgs(process.argv.slice(2)); const cmd = o._[0];
  if (cmd === 'keygen') { const k = keygen(path.resolve(o.out ?? '.'), o.label ?? TEST_LABEL); console.log(JSON.stringify(k, null, 2)); return 0; }
  if (cmd === 'assemble') {
    const out = path.resolve(o.out); fs.mkdirSync(out, { recursive: true });
    const specs = (o.runtime ?? []); const stagedRuntimes = await stageRuntimes(out, specs);
    const r = assemble({ out, keyFile: o.key, label: o.label ?? TEST_LABEL, cardId: o['card-id'], packages: o.package, copy: o['no-copy'] !== true, stagedRuntimes }); console.log(JSON.stringify(r, null, 2)); return 0;
  }
  if (cmd === 'runtimes') {
    const inventory = readGateState(o.inventory ? path.resolve(o.inventory) : INVENTORY_FILE);
    for (const r of runtimeRows({ inventory, ownerKeyPem: readOwnerKey() })) console.log(`${r.id.padEnd(30)} ${r.status.padEnd(26)} ${r.version ?? ''}\n    why:   ${r.reason}${r.needs ? `\n    needs: ${r.needs}` : ''}`);
    return 0;
  }
  if (cmd === 'sign') { signManifest(path.resolve(o.card), fs.readFileSync(o.key, 'utf8')); return 0; }
  if (cmd === 'verify') { const ok = verifyManifest(path.resolve(o.card), fs.readFileSync(o.pub, 'utf8')); console.log(ok ? 'manifest signature verified' : 'manifest signature INVALID'); return ok ? 0 : 1; }
  console.error('usage: card-manifest.mjs keygen|assemble|sign|verify (see the header)'); return 2;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main();

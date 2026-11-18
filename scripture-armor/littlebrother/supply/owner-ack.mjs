#!/usr/bin/env node
// owner-ack.mjs — the OWNER's path to acknowledge scan findings and admit a third-party tool/runtime through the
// supply-chain gate. Before this file existed, the gate could VERIFY an owner acknowledgement but nothing could produce
// one, so admission was impossible by construction. This tool adds no new trust and lowers no requirement: every
// record it drafts lists exactly what the gate computes (findingsToAcknowledge / the recorded licence decision), and
// `apply` stores a record only after the gate's own verifiers accept it under the pinned owner key.
//
//   keygen  --private <file>                     owner key pair; private key PKCS#8, passphrase-encrypted (aes-256-cbc)
//   draft-ack        --tool T --platform P --out F   unsigned acknowledgement of EVERY current scan finding
//   draft-admission  --tool T --platform P --out F   unsigned admission (tool, platform, bytes, licence decision 'yes')
//   sign    --draft F --private K --by NAME --statement TEXT --out F2
//   apply   --tool T --platform P (--ack F | --admission F)   verify with the pinned key, then record + recompute state
//   status  --tool T --platform P                gate decision and packaging admission, with every reason
//
// Options: --inventory <file> (default the gate's inventory.json), --owner-key <pub.pem> (default the pinned
// littlebrother/supply/owner-ack-key.pub.pem; for tests only), --passphrase-stdin (scripted use; tests).
// Installing the PUBLIC key at littlebrother/supply/owner-ack-key.pub.pem is a deliberate owner action (copy the
// keygen's .pub.pem there and commit it); this tool never does it.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign as cryptoSign, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  OWNER_ACK_SCHEMA, ADMISSION_SCHEMA, OWNER_ACK_KEY_FILE, canonicalJson, findingsToAcknowledge, verifyOwnerAck,
  verifyAdmission, decide, packagingAdmission, loadInventory, recordInventory, readOwnerKey,
} from '../../lb-supply-gate.mjs';

const INVENTORY_DEFAULT = path.join(path.dirname(fileURLToPath(import.meta.url)), 'inventory.json');
const fail = (code, msg) => { const e = new Error(`${code}: ${msg}`); e.code = code; throw e; };

export function keyFingerprint(publicPem) {
  const der = createPublicKey(publicPem).export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex');
}

export function keygen({ privateFile, passphrase }) {
  if (!passphrase || passphrase.length < 12) fail('PASSPHRASE_TOO_WEAK', 'use at least 12 characters');
  if (fs.existsSync(privateFile)) fail('KEY_EXISTS', `${privateFile} exists; refusing to overwrite an owner key`);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const priv = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase });
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  fs.writeFileSync(privateFile, priv, { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(`${privateFile}.pub.pem`, pub, { mode: 0o644, flag: 'wx' });
  return { privateFile, publicFile: `${privateFile}.pub.pem`, fingerprint: keyFingerprint(pub) };
}

function record(inventoryFile, tool, platform) {
  const rec = loadInventory(inventoryFile).tools?.[tool]?.[platform];
  if (!rec) fail('NO_RECORD', `no supply-gate record for ${tool}/${platform} in ${inventoryFile}`);
  return rec;
}

export function draftAck({ inventoryFile, tool, platform }) {
  const rec = record(inventoryFile, tool, platform);
  const findings = findingsToAcknowledge(rec.scans ?? []);
  return { schema: OWNER_ACK_SCHEMA, tool, platform, artifact_sha256: rec.origin?.sha256 ?? null, findings,
    acknowledged_by: '', acknowledged_at: '', statement: '' };
}

export function draftAdmission({ inventoryFile, tool, platform }) {
  const rec = record(inventoryFile, tool, platform);
  const lic = rec.licence ?? {};
  if (lic.redistribution !== 'yes') fail('LICENCE_NOT_CLEARED', `recorded licence decision for ${tool}/${platform} is '${lic.redistribution ?? 'none'}'; an admission requires an evidence-backed 'yes' first`);
  return { schema: ADMISSION_SCHEMA, tool, platform, artifact_sha256: rec.origin?.sha256 ?? null, licence_decision: 'yes',
    licence_evidence_sha256: (lic.evidence ?? []).map((e) => e.sha256).sort(), acknowledged_by: '', acknowledged_at: '', statement: '' };
}

export function signDraft({ draft, privatePem, passphrase, by, statement, now = () => new Date() }) {
  if (!by || !statement) fail('SIGN_FIELDS', 'an acknowledgement must name who (--by) and what (--statement)');
  if (![OWNER_ACK_SCHEMA, ADMISSION_SCHEMA].includes(draft?.schema)) fail('NOT_A_DRAFT', 'not an acknowledgement or admission draft');
  const body = { ...draft, acknowledged_by: by, acknowledged_at: now().toISOString(), statement };
  delete body.signature;
  const key = createPrivateKey({ key: privatePem, passphrase });
  return { ...body, signature: cryptoSign(null, Buffer.from(canonicalJson(body)), key).toString('base64') };
}

/** Verify with the pinned key and the gate's own verifiers; store only if valid; recompute the gate status. */
export function apply({ inventoryFile, tool, platform, ack = null, admission = null, ownerKeyPem }) {
  const rec = structuredClone(record(inventoryFile, tool, platform));
  if (ack) {
    const v = verifyOwnerAck(ack, { tool, artifactSha256: rec.origin?.sha256, findings: findingsToAcknowledge(rec.scans ?? []), ownerKeyPem });
    if (!v.valid) return { applied: false, reasons: v.reasons };
    rec.scanAck = ack;
  }
  if (admission) {
    const v = verifyAdmission(admission, { tool, platform, artifactSha256: rec.origin?.sha256, licence: rec.licence ?? {}, ownerKeyPem });
    if (!v.valid) return { applied: false, reasons: v.reasons };
    rec.admission = admission;
  }
  const d = decide(rec, { ack: rec.scanAck ?? null, ownerKeyPem });
  const securityClear = d.status === 'admitted' || d.status === 'owner-released';
  rec.gate = { ...(rec.gate ?? {}), status: securityClear && rec.admission ? 'admitted' : d.status, decidedAt: new Date().toISOString(), reasons: d.reasons };
  recordInventory(tool, platform, rec, inventoryFile);
  // The package step re-verifies everything again against the EXACT bytes its catalog pins (packagingAdmission);
  // report that decision for every scanned file so the owner sees which bytes would package.
  const packaging = Object.fromEntries((rec.scans ?? []).map((s) => [s.path, packagingAdmission(rec, { tool, platform, sha256: s.sha256, ownerKeyPem })]));
  return { applied: true, gate: rec.gate.status, packaging };
}

export function status({ inventoryFile, tool, platform, ownerKeyPem }) {
  const rec = record(inventoryFile, tool, platform);
  return { decision: decide(rec, { ack: rec.scanAck ?? null, ownerKeyPem }), packaging: packagingAdmission(rec, { tool, platform, sha256: rec.origin?.sha256, ownerKeyPem }),
    findingsToAcknowledge: findingsToAcknowledge(rec.scans ?? []).length, ownerKeyProvisioned: Boolean(ownerKeyPem) };
}

async function readSecret(prompt, fromStdin) {
  if (fromStdin) { const rl = readline.createInterface({ input: process.stdin }); for await (const l of rl) { rl.close(); return l; } return ''; }
  if (!process.stdin.isTTY) fail('NO_TTY', 'run in a terminal (the passphrase is read without echo) or pass --passphrase-stdin');
  process.stderr.write(`${prompt}: `);
  return new Promise((res) => { let b = ''; process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding('utf8');
    process.stdin.on('data', function on(ch) { for (const c of ch) { if (c === '\r' || c === '\n') { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', on); process.stderr.write('\n'); res(b); return; } if (c === '\u0003') process.exit(130); b = c === '\u007f' ? b.slice(0, -1) : b + c; } }); });
}

async function main(argv) {
  const [cmd, ...rest] = argv; const f = {};
  for (let i = 0; i < rest.length; i++) if (rest[i].startsWith('--')) f[rest[i].slice(2)] = rest[i + 1] && !rest[i + 1].startsWith('--') ? rest[++i] : true;
  const inventoryFile = f.inventory ? path.resolve(f.inventory) : INVENTORY_DEFAULT;
  const ownerKeyPem = f['owner-key'] ? fs.readFileSync(path.resolve(f['owner-key']), 'utf8') : readOwnerKey(OWNER_ACK_KEY_FILE);
  const out = (o) => process.stdout.write(`${JSON.stringify(o, null, 2)}\n`);
  const writeOut = (o) => { if (!f.out) fail('USAGE', '--out <file> required'); fs.writeFileSync(path.resolve(f.out), `${JSON.stringify(o, null, 2)}\n`, { flag: 'wx' }); return path.resolve(f.out); };
  if (cmd === 'keygen') { const pass = await readSecret('new owner key passphrase', f['passphrase-stdin']); out(keygen({ privateFile: path.resolve(f.private), passphrase: pass })); return 0; }
  if (cmd === 'draft-ack') { const d = draftAck({ inventoryFile, tool: f.tool, platform: f.platform }); out({ written: writeOut(d), findings: d.findings.length }); return 0; }
  if (cmd === 'draft-admission') { const d = draftAdmission({ inventoryFile, tool: f.tool, platform: f.platform }); out({ written: writeOut(d) }); return 0; }
  if (cmd === 'sign') {
    const draft = JSON.parse(fs.readFileSync(path.resolve(f.draft), 'utf8'));
    const pass = await readSecret('owner key passphrase', f['passphrase-stdin']);
    const signed = signDraft({ draft, privatePem: fs.readFileSync(path.resolve(f.private), 'utf8'), passphrase: pass, by: f.by, statement: f.statement });
    out({ written: writeOut(signed) }); return 0;
  }
  if (cmd === 'apply') {
    const read = (k) => (f[k] ? JSON.parse(fs.readFileSync(path.resolve(f[k]), 'utf8')) : null);
    const r = apply({ inventoryFile, tool: f.tool, platform: f.platform, ack: read('ack'), admission: read('admission'), ownerKeyPem });
    out(r); return r.applied ? 0 : 1;
  }
  if (cmd === 'status') { out(status({ inventoryFile, tool: f.tool, platform: f.platform, ownerKeyPem })); return 0; }
  process.stderr.write('usage: owner-ack.mjs keygen|draft-ack|draft-admission|sign|apply|status … (see header)\n'); return 2;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
}

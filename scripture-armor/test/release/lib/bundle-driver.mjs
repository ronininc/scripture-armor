#!/usr/bin/env node
// TEST-ONLY driver: runs ONE operation against the PACKAGED app's own modules (<armorDir>, i.e.
// "Scripture Armor.app/Contents/Resources/armor"), on the app's bundled node.
//   node bundle-driver.mjs <armorDir> <op> <json-args>
//
// Test issuer: when HARNESS_TEST_KEYSET is set this process replaces exactly ONE bundle module —
// <armorDir>/lb-trust-anchor.mjs — with a TEST anchor (mode 'test', the in-test generated key set), through
// node:module registerHooks, the same seam test/lb-test-trust.mjs uses for source tests. Every other module,
// including the verifier (firewall/trust.mjs), the entitlement client, LB's gate, engine and CLI, is the
// bundle's own file. The test issuer's private key (HARNESS_TEST_ISSUER_PKCS8) is generated per run by the
// release-gate harness; it is labelled TEST-ONLY and never written to disk. Without HARNESS_TEST_KEYSET the
// bundle runs with its PRODUCTION anchor (empty key set -> issuer-key-not-provisioned).
import './keychain-tripwire.mjs'; // owner Keychain hold: first import
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { registerHooks } from 'node:module';
import { pathToFileURL } from 'node:url';
import { Readable, Writable } from 'node:stream';

const [A0, op, argJson = '{}'] = process.argv.slice(2);
const A = fs.realpathSync(A0);
const args = JSON.parse(argJson);
const mod = (rel) => import(pathToFileURL(path.join(A, rel)).href);
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);

const KEYSET = process.env.HARNESS_TEST_KEYSET ? JSON.parse(process.env.HARNESS_TEST_KEYSET) : null;
if (KEYSET) {
  const anchorUrl = pathToFileURL(path.join(A, 'lb-trust-anchor.mjs')).href;
  const signingUrl = pathToFileURL(path.join(A, 'firewall', 'signing.mjs')).href;
  const policy = process.env.HARNESS_LAPSE_POLICY || 'refuse-new-assessments';
  const source = `import { createKeyset } from ${JSON.stringify(signingUrl)};
export const LB_ISSUER_KEYSET = createKeyset(${JSON.stringify(KEYSET)});
export const LB_VERIFY_MODE = 'test';
export const LB_LAPSE_POLICY = ${JSON.stringify(policy)};
export const LB_TRUST_ANCHOR_LABEL = 'TEST ANCHOR (release-gate harness, in-test key) - NOT PRODUCTION';
`;
  registerHooks({ load(url, context, next) { return url.split('?')[0] === anchorUrl ? { format: 'module', source, shortCircuit: true } : next(url, context); } });
}

// ---- test issuer (signs with the bundle's own envelope code) ---------------------------------------------------
async function issuer() {
  const { signEnvelope } = await mod('firewall/signing.mjs');
  const { ARMOR_ENTITLEMENT_SKU } = await mod('firewall/trust.mjs');
  const keyId = process.env.HARNESS_TEST_ISSUER_KEYID;
  const priv = crypto.createPrivateKey({ key: Buffer.from(process.env.HARNESS_TEST_ISSUER_PKCS8 || '', 'base64'), format: 'der', type: 'pkcs8' });
  const nowS = () => Math.floor(Date.now() / 1000);
  return {
    receipt({ deviceFingerprint, issuedAt = nowS(), notBefore = nowS() - 60, expiresAt = nowS() + 7 * 86400, receiptId = `TEST-rcpt-${crypto.randomBytes(4).toString('hex')}`, revocationEpoch = 1, plan = ARMOR_ENTITLEMENT_SKU, signWith = priv }) {
      return signEnvelope({ kind: 'entitlement-receipt', keyId, privateKey: signWith, body: { product: 'scripture-armor', account: 'TEST-ONLY-account', deviceFingerprint, plan, issuedAt, notBefore, expiresAt, receiptId, issuerKeyId: keyId, revocationEpoch } });
    },
    revocationList({ epoch, revokedReceipts = [], revokedDevices = [] }) {
      return signEnvelope({ kind: 'revocation-list', keyId, privateKey: priv, body: { product: 'scripture-armor', epoch, issuedAt: nowS(), minimumReceiptEpoch: 0, revokedReceipts, revokedDevices, revokedEnrollments: [], revokedPolicies: [] } });
    },
  };
}
const nowS = () => Math.floor(Date.now() / 1000);
function receiptSpec(kind, fp) {
  const t = nowS();
  if (kind === 'valid') return { deviceFingerprint: fp };
  if (kind === 'lapsed') return { deviceFingerprint: fp, issuedAt: t - 3 * 86400, notBefore: t - 3 * 86400, expiresAt: t - 86400 };
  if (kind === 'other-device') return { deviceFingerprint: `sha256:${'7'.repeat(64)}` };
  throw new Error(`unknown receipt kind ${kind}`);
}

async function main() {
  if (op === 'anchor') { const a = await mod('lb-trust-anchor.mjs'); return out({ label: a.LB_TRUST_ANCHOR_LABEL, mode: a.LB_VERIFY_MODE, lapsePolicy: a.LB_LAPSE_POLICY, provisioned: a.LB_ISSUER_KEYSET?.provisioned ?? null, test: a.LB_ISSUER_KEYSET?.test ?? null }); }

  if (op === 'online-verify') {
    // The REAL online check (entitlement-client.mjs verifyArmorEntitlement) with only fetch replaced by a local
    // mock of the CRM endpoint: no socket is opened, no real request leaves this process.
    const { verifyArmorEntitlement } = await mod('entitlement-client.mjs');
    const iss = KEYSET ? await issuer() : null;
    const calls = [];
    const fetchImpl = async (url, init) => {
      const req = JSON.parse(init.body); calls.push({ url, deviceFingerprint: req.deviceFingerprint });
      let body;
      if (args.response === 'v1-unsigned') body = { schema: 'ronin.armor-entitlement/v1', product: 'scripture-armor', entitled: true, verifiedAt: nowS(), term: { startsAt: nowS() - 60, endsAt: nowS() + 86400 }, discordAccess: 'separate_verified_admission_required' };
      else {
        const spec = { ...receiptSpec(args.kind || 'valid', req.deviceFingerprint), ...(args.receiptId ? { receiptId: args.receiptId } : {}) };
        body = { schema: 'ronin.armor-entitlement/v2', signedReceipt: iss.receipt(spec) };
        if (args.revoke) body.revocationList = iss.revocationList({ epoch: args.revocationEpoch || 2, revokedReceipts: args.revoke });
      }
      const text = JSON.stringify(body);
      return new Response(text, { status: 200, headers: { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(text)) } });
    };
    try {
      const r = await verifyArmorEntitlement({ seat_key: 'TEST-ONLY-seat' }, { fetchImpl, requireAccountSession: false, profileDir: args.profileDir });
      return out({ ok: true, result: r, fetchCalls: calls.length });
    } catch (e) { return out({ ok: false, code: e.code ?? null, reason: e.reason ?? null, message: e.message, fetchCalls: calls.length }); }
  }

  if (op === 'stored') {
    // Offline decision of the stored receipt + what each consumer makes of it (membership line, firewall perms, LB gate).
    const { storedArmorEntitlement, membershipView } = await mod('entitlement-client.mjs');
    const { entitlementFromReceipt, entitlementPermissions } = await mod('firewall/entitlement.mjs');
    const { checkLbEntitlement } = await mod('lb-entitlement.mjs');
    const now = Date.now() + (args.nowOffsetMs || 0);
    const v = storedArmorEntitlement({ profileDir: args.profileDir, now });
    const lb = checkLbEntitlement({ profileDir: args.profileDir, now });
    const perms = entitlementPermissions(entitlementFromReceipt(v));
    return out({ state: v.state, reason: v.reason, trustAnchor: v.trustAnchor, membership: membershipView(v), firewall: { mayActivate: perms.mayActivate, mayReceiveUpdates: perms.mayReceiveUpdates, keepLastKnownGood: perms.keepLastKnownGood, mayBlockAllForBilling: perms.mayBlockAllForBilling, kind: perms.kind, notice: perms.notice }, lb: { allowed: lb.allowed, state: lb.state, kind: lb.kind, lapsePolicy: lb.lapsePolicy, notice: lb.notice, protectionUnaffected: lb.protectionUnaffected } });
  }

  if (op === 'store-receipt') {
    // Puts a receipt on disk with the bundle's own storeReceipt (simulates "time passed" / a planted file).
    const { storeReceipt, loadReceipt, readDeviceIdentity } = await mod('firewall/trust.mjs');
    const dev = readDeviceIdentity(args.profileDir);
    const fp = dev.ok ? dev.fingerprint : `sha256:${'0'.repeat(64)}`;
    let env;
    if (args.kind === 'tampered') {
      env = { ...loadReceipt(args.profileDir) };
      const body = JSON.parse(Buffer.from(env.payload, 'base64').toString('utf8'));
      body.body.expiresAt += 365 * 86400; // extend the term without the issuer's key
      env.payload = Buffer.from(JSON.stringify(body)).toString('base64');
    } else if (args.kind === 'unsigned-v1') {
      env = { schema: 'ronin.armor-entitlement/v1', product: 'scripture-armor', entitled: true, verifiedAt: nowS(), term: { startsAt: nowS() - 60, endsAt: nowS() + 86400 } };
    } else if (args.kind === 'rogue-key') {
      const iss = await issuer();
      env = iss.receipt({ deviceFingerprint: fp, signWith: crypto.generateKeyPairSync('ed25519').privateKey });
    } else {
      env = (await issuer()).receipt(receiptSpec(args.kind, fp));
    }
    storeReceipt(args.profileDir, env);
    return out({ ok: true, kind: args.kind });
  }

  if (op === 'lb-cli') {
    // The bundle's lb-host CLI function (runCli) — exactly what `node lb-host.mjs …` runs — with a scripted stdin.
    // ttyAnswer simulates the user at an interactive terminal typing the approval word.
    const { runCli } = await mod('lb-host.mjs');
    let so = '', se = '';
    const stdout = new Writable({ write(c, _e, cb) { so += c; cb(); } });
    const stderr = new Writable({ write(c, _e, cb) { se += c; cb(); } });
    let stdin;
    if (args.ttyAnswer !== undefined) { stdin = Readable.from([`${args.ttyAnswer}\n`]); stdin.isTTY = true; }
    else if (args.stdinText !== undefined) stdin = Readable.from([args.stdinText]);
    else stdin = Readable.from([]);
    const code = await runCli(args.argv, { stdout, stderr, stdin, execArgv: process.execArgv, nodeOptions: process.env.NODE_OPTIONS });
    return out({ code, stdout: so, stderr: se });
  }

  if (op === 'incidents-cli') {
    // The bundle's incidents CLI function with an interactive io (scripted answers) and, optionally, the bundle's
    // own TEST mock transport (records, never sends). No real transport exists in the product.
    const { runIncidentsCli } = await mod('incidents/cli.mjs');
    const { createMockTransport } = await mod('incidents/export.mjs');
    const answers = [...(args.answers || [])];
    const lines = [];
    const transport = args.mockTransport ? createMockTransport() : null;
    const code = await runIncidentsCli(args.argv, { interactive: args.interactive === true, ask: async () => answers.shift() ?? '', out: (s) => lines.push(s), transport });
    return out({ code, output: lines.join('\n'), mockSent: transport ? transport.sent.map((m) => ({ to: m.to, subject: m.subject, bodyBytes: m.body.length, attachments: m.attachments.map((a) => ({ filename: a.filename, sha256: a.sha256, bytes: a.bytes, content: a.content })) })) : null });
  }

  if (op === 'incident-retention') {
    // Push more incidents than the store's bound through the bundle's own store (default limits) and report what it keeps.
    const { openIncidentStore, DEFAULTS, incidentsDir } = await mod('incidents/store.mjs');
    // A store instance admits rateMax new incidents per rateWindowMs (log-flood limit); each product run (collect,
    // dashboard) opens its own instance, so the probe reopens every `batch` records like separate runs would.
    let store = openIncidentStore(args.identityDir);
    let recorded = 0, suppressed = 0;
    const base = Date.now() - 2 * 3600_000;
    for (let i = 0; i < args.count; i++) {
      if (args.batch && i > 0 && i % args.batch === 0) { store.flushSuppressed?.(); store = openIncidentStore(args.identityDir); }
      const at = new Date(base + i * 1000).toISOString();
      const r = store.record({ kind: 'vault-denial', component: 'release-gate retention probe', observed_at: at, source: { adapter: 'test', ref: `r${i}` }, summary: `TEST-ONLY retention probe ${i}`, observed: ['synthetic'], suspected: { assessment: 'synthetic', confidence: 'low', false_positive: true, basis: 'test' }, action: { taken: 'blocked', detail: 'synthetic' }, evidence: [], unresolved: [], dedup: `retention-${i}`, sourceKey: `retention-${i}` });
      if (r.status === 'recorded') recorded++; if (r.status === 'suppressed') suppressed++;
    }
    store.flushSuppressed?.();
    const file = path.join(incidentsDir(args.identityDir), 'incidents.json');
    const reopened = openIncidentStore(args.identityDir);
    return out({ defaults: { maxCount: DEFAULTS.maxCount, maxBytes: DEFAULTS.maxBytes, maxAgeMs: DEFAULTS.maxAgeMs }, pushed: args.count, recorded, suppressed, kept: reopened.list({ limit: 100000 }).length, fileBytes: fs.statSync(file).size, state: reopened.state() });
  }

  if (op === 'paid-gate') {
    // What the dashboard's paid endpoints and the firewall decide for this profile, via the bundle's modules:
    // the dashboard gates file/link review and activation on account.verifyEntitlement() (the online signed path)
    // and the local paid-activation marker; membership on the stored signed receipt.
    const { hasPaidActivation } = await mod('paid-activation.mjs');
    const { loadIdentity } = await mod('armor.mjs');
    const { storedArmorEntitlement, membershipView } = await mod('entitlement-client.mjs');
    const id = loadIdentity(args.identityDir);
    const v = storedArmorEntitlement({ profileDir: path.join(args.identityDir, 'firewall') });
    return out({ identity: Boolean(id), paidActivationMarker: id ? hasPaidActivation(args.identityDir, id) : false, membership: membershipView(v) });
  }

  throw new Error(`unknown op ${op}`);
}
main().catch((e) => { out({ ok: false, driverError: String(e?.stack || e).slice(0, 1500) }); process.exitCode = 9; });

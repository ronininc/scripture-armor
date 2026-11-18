// lb-supply-reverify.mjs — re-verify the PROVENANCE of already-quarantined supply artifacts (2026-11-17).
//
//   node lb-supply-reverify.mjs --tool <name> [--platform <id>] --artifact <file> [--tree <extracted dir>] --work <new scratch dir>
//        [--openpgp <OpenPGP.js dist/node/openpgp.mjs>] --out <report.json>
//
// For one tool: the artifact bytes must equal the inventory's recorded sha256 (the bytes the gate scanned); then the
// publisher checksum and every signature / attestation are fetched FRESH from the recipe's allow-listed official URLs
// (lb-supply-run.mjs verifyProvenance — the exact code the gate runs) and re-verified; git-tag source archives are
// re-verified file-by-file against the tag's git tree (needs --tree). The result is compared with the inventory record.
// Read-only with respect to every gate decision: never writes inventory.json or QUARANTINE.json, never releases anything.
// A tool whose provenance cannot be verified stays quarantined regardless of any scan result or acknowledgement.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listTree, loadInventory, sha256File } from './lb-supply-gate.mjs';
import { finishTreeProvenance, verifyProvenance } from './lb-supply-run.mjs';
import { RECIPES } from './littlebrother/supply/recipes.mjs';

/** Why a provenance record cannot clear (hard reasons; never acknowledgeable). Empty array = verified. */
export function provenanceBlockers({ checksum, signatures }) {
  const out = [];
  if (checksum?.status !== 'verified') out.push(`checksum ${checksum?.status ?? 'missing'}${checksum?.detail ? `: ${checksum.detail}` : ''}`);
  for (const s of signatures ?? []) {
    if (s.status === 'verified') continue;
    if (s.status === 'none-published' && !s.publisherSigns) continue;
    const why = s.status === 'weak-hash-rejected' ? 'the publisher signature uses SHA-1, rejected by policy'
      : s.status === 'unknown-signer' ? `the signing key (${s.signer?.keyID ?? '?'}) is not published at any allow-listed key source`
      : s.status === 'key-unavailable' ? 'the publisher key could not be fetched' : s.status;
    out.push(`${s.kind}: ${why}`);
  }
  return out;
}

export async function reverifyTool({ tool, platform = null, artifact, tree = null, work, openpgp = null, inventory = loadInventory() }) {
  const recipe = RECIPES.find((r) => r.tool === tool && (!platform || r.platform === platform));
  if (!recipe) throw new Error(`${tool}${platform ? `/${platform}` : ''}: no recipe`);
  const rec = platform ? inventory.tools[tool]?.[platform] : Object.values(inventory.tools[tool] ?? {}).find((r) => r.gate?.status === 'quarantined' && r.origin?.sha256);
  if (rec && rec.gate?.status !== 'quarantined') throw new Error(`${tool}/${platform}: record is not quarantined`);
  if (!rec) throw new Error(`${tool}: no quarantined inventory record with an origin`);
  const sha256 = sha256File(artifact);
  const out = { tool, platform: rec.platform ?? platform, version: rec.version, artifact: { file: path.basename(artifact), sha256, size: fs.statSync(artifact).size, inventorySha256: rec.origin.sha256, matchesInventory: sha256 === rec.origin.sha256, officialUrl: rec.origin.url }, reverifiedAt: new Date().toISOString() };
  if (!out.artifact.matchesInventory) return { ...out, result: 'mismatch', blockers: ['artifact bytes differ from the inventory record — not the bytes the gate scanned'] };
  const dl = path.join(work, platform ? `${tool}-${platform}` : tool);
  if (fs.existsSync(dl)) throw new Error(`${dl} already exists; use a fresh --work dir`);
  fs.mkdirSync(dl, { recursive: true, mode: 0o700 });
  const entry = { tool, origin: { sha256, size: out.artifact.size, url: rec.origin.url }, ...(await verifyProvenance(recipe, { dl, artifactFile: artifact, origin: { sha256 }, openpgp })) };
  if (recipe.checksum.type === 'git-tree') {
    if (!tree) entry.checksum = { status: 'not-verified', detail: 'git-tree verification needs the extracted tree (--tree)' };
    else finishTreeProvenance(recipe, entry, listTree(tree));
  }
  delete entry._checksumFile;
  const blockers = provenanceBlockers(entry);
  const same = (a, b) => (a ?? null) === (b ?? null);
  out.checksum = entry.checksum;
  out.signatures = entry.signatures.map((s) => ({ kind: s.kind, status: s.status, publisherSigns: !!s.publisherSigns, signer: s.signer?.signerFingerprint ?? s.signer ?? null, signerUser: s.signer?.signerUser ?? null, detail: s.detail ? String(s.detail).slice(0, 300) : null, signerWorkflow: s.signerWorkflow ?? null, notarized: s.notarized ?? undefined }));
  out.inventory = { checksum: rec.checksum?.status, signatures: (rec.signatures ?? []).map((s) => `${s.kind}:${s.status}`) };
  out.agreesWithInventory = same(entry.checksum?.status, rec.checksum?.status) && JSON.stringify(entry.signatures.map((s) => `${s.kind}:${s.status}`)) === JSON.stringify(out.inventory.signatures);
  out.result = blockers.length ? 'unverifiable' : 'verified';
  out.blockers = blockers;
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2); const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
  const out = path.resolve(opt('--out'));
  const res = await reverifyTool({ tool: opt('--tool'), platform: opt('--platform') ?? null, artifact: path.resolve(opt('--artifact')), tree: opt('--tree') ? path.resolve(opt('--tree')) : null, work: path.resolve(opt('--work')), openpgp: opt('--openpgp') ? path.resolve(opt('--openpgp')) : null });
  let report = { schema: 'scripture-armor.lb-supply-reverify/1', note: 'Provenance re-verification of QUARANTINED artifacts. Read-only: no gate decision, inventory record or quarantine is changed.', tools: {} };
  try { report = JSON.parse(fs.readFileSync(out, 'utf8')); } catch {}
  report.updated = new Date().toISOString(); report.tools[res.platform && res.platform !== 'darwin-arm64' ? `${res.tool}/${res.platform}` : res.tool] = res;
  fs.writeFileSync(`${out}.tmp`, `${JSON.stringify(report, null, 2)}\n`); fs.renameSync(`${out}.tmp`, out);
  console.log(JSON.stringify({ tool: res.tool, result: res.result, matches: res.artifact.matchesInventory, checksum: res.checksum?.status, signatures: res.signatures?.map((s) => `${s.kind}:${s.status}`), agrees: res.agreesWithInventory, blockers: res.blockers }));
}

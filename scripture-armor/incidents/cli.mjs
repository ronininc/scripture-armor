#!/usr/bin/env node
// scripture-armor incidents CLI (local only; nothing here sends, fixes, or changes firewall rules).
//
//   incidents collect   [--identity-dir D] [--beacons FILE] [--vault-dir DIR]
//   incidents list      [--limit N] [--json]
//   incidents show      <id>
//   incidents export    [--format markdown|json] [--ids a,b] [--out DIR]
//                       [--save --confirm-sha256 HASH]        (non-interactive second step)
//   incidents baseline  check   <name> <file>
//   incidents baseline  approve <name> <file> --by NAME --reason TEXT   (interactive only)
//   incidents support   --export FILE (--to ADDR | --use-configured) [--note TEXT]   (interactive confirm)
//   incidents support-config --show | --set ADDR                        (interactive confirm)
import path from 'node:path';
import readline from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { defaultIdentityDir, loadIdentity } from '../armor.mjs';
import { assertProductIdentityDir, canonicalPath } from '../product-paths.mjs';
import { openIncidentStore } from './store.mjs';
import { collectIncidents } from './sources.mjs';
import { createExportSession, createSupportReporter, configuredSupportRecipient, setSupportRecipient } from './export.mjs';
import { openBaselineStore, hashFile, signOwnerApproval } from './baseline.mjs';

function parse(argv) {
  const pos = [], opt = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) { const k = a.slice(2); const n = argv[i + 1]; if (n === undefined || n.startsWith('--')) opt[k] = true; else { opt[k] = n; i++; } }
    else pos.push(a);
  }
  return { pos, opt };
}

async function ask(io, question) {
  if (!io.interactive) return null;
  if (io.ask) return io.ask(question);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try { return (await rl.question(question)).trim(); } finally { rl.close(); }
}

export async function runIncidentsCli(argv, io = {}) {
  const out = io.out || ((s) => process.stdout.write(s + '\n'));
  io = { interactive: io.interactive ?? Boolean(process.stdin.isTTY && process.stdout.isTTY), ...io };
  const { pos, opt } = parse(argv);
  const identityDir = assertProductIdentityDir(opt['identity-dir'] || defaultIdentityDir());
  const store = openIncidentStore(identityDir);
  const cmd = pos[0];

  if (cmd === 'collect') {
    const rep = collectIncidents({ identityDir, store, beaconsFile: typeof opt.beacons === 'string' ? opt.beacons : null, vaultDir: typeof opt['vault-dir'] === 'string' ? path.resolve(opt['vault-dir']) : null });
    for (const [name, r] of Object.entries(rep)) out(`${name.padEnd(16)} read ${String(r.read).padStart(5)}  new/updated ${String(r.recorded).padStart(4)}  suppressed ${r.suppressed}  ${r.status}${r.chain ? `  chain: ${r.chain}` : ''}`);
    const st = store.state();
    if (st.degraded) out(`WARNING: incident store degraded since ${st.degraded.since} (${st.degraded.code}); ${st.degraded.failed_writes} write(s) failed.`);
    return 0;
  }
  if (cmd === 'list') {
    const items = store.list({ limit: Number(opt.limit) || 50 });
    if (opt.json) { out(JSON.stringify(items, null, 2)); return 0; }
    for (const i of items) out(`${i.id}  ${i.last_seen}  ${i.kind.padEnd(24)} action=${i.action.taken.padEnd(20)} conf=${i.suspected.confidence}${i.suspected.false_positive === true ? ' (likely false positive)' : ''} x${i.count}  ${JSON.stringify(i.summary)}`);
    if (!items.length) out('No incidents recorded. Run "collect" to read existing Armor telemetry.');
    return 0;
  }
  if (cmd === 'show') {
    const i = store.get(pos[1]);
    if (!i) { out('no such incident'); return 1; }
    out(JSON.stringify(i, null, 2)); return 0;
  }
  if (cmd === 'export') {
    const items = store.list({ limit: 500 });
    const ids = typeof opt.ids === 'string' ? opt.ids.split(',').filter(Boolean) : null;
    const chosen = ids ? items.filter((i) => ids.includes(i.id)) : items;
    // Deterministic "as of" time (latest selected incident) so a preview can be confirmed in a second run.
    const asOf = new Date(Math.max(0, ...chosen.map((i) => Date.parse(i.last_seen) || 0)));
    const session = createExportSession({ identityDir, store, now: () => asOf });
    let p;
    try { p = session.preview({ ids, format: opt.format === 'json' ? 'json' : 'markdown' }); } catch (e) { out(`export: ${e.message}`); return 1; }
    const destDir = typeof opt.out === 'string' ? path.resolve(opt.out) : null;
    if (!opt.save) {
      out('----- PREVIEW (nothing has been written) -----'); out(p.text); out('----- END PREVIEW -----');
      out(`sha256 ${p.sha256}  (${p.incidentCount} incident(s); instruction-like text withheld: ${p.redaction.neutralised})`);
      const answer = await ask(io, 'Type SAVE to write this file locally (anything else cancels): ');
      if (answer === null) { out(`Not saved. To save exactly this preview: export ${opt.format ? `--format ${opt.format} ` : ''}${ids ? `--ids ${ids.join(',')} ` : ''}--save --confirm-sha256 ${p.sha256}`); return 0; }
      const r = session.save({ previewId: p.previewId, sha256: p.sha256, confirm: answer, destDir });
      if (!r.saved) { session.cancel(p.previewId); out(`Cancelled: ${r.reason}`); return 0; }
      out(`Saved ${r.path} (${r.bytes} bytes, mode 0600). It has not been sent anywhere.`); return 0;
    }
    const r = session.save({ previewId: p.previewId, sha256: typeof opt['confirm-sha256'] === 'string' ? opt['confirm-sha256'] : '', confirm: 'SAVE', destDir });
    if (!r.saved) { out(`Not saved: ${r.reason}`); return 1; }
    out(`Saved ${r.path} (${r.bytes} bytes, mode 0600). It has not been sent anywhere.`); return 0;
  }
  if (cmd === 'baseline') {
    const [, sub, name, file] = pos;
    if (!name || !file) { out('usage: baseline check|approve <name> <file>'); return 2; }
    if (sub === 'approve' && !io.interactive) { out('baseline approve requires an interactive owner confirmation; refused.'); return 2; }
    const base = openBaselineStore(identityDir, { onIncident: (c) => store.record(c) });
    const sha = hashFile(file);
    if (sub === 'check') {
      const r = base.check(name, sha, { actionTaken: 'allowed', actionDetail: 'detection only: the file was left in place and not blocked' });
      out(`${name}: ${r.state}${r.state === 'mismatch' ? ` (trusted ${r.trusted}, observed ${r.observed}) — recorded as an incident; the baseline was NOT changed` : ''}`);
      return r.state === 'match' || r.state === 'untracked' ? 0 : 3;
    }
    if (sub === 'approve') {
      if (!io.interactive) { out('baseline approve requires an interactive owner confirmation; refused.'); return 2; }
      if (typeof opt.by !== 'string' || typeof opt.reason !== 'string') { out('--by and --reason are required'); return 2; }
      const current = base.entries()?.[name]?.sha256 ?? null;
      out(`Baseline update for ${name}\n  trusted now: ${current ?? '(none)'}\n  new value:   ${sha}\n  approver:    ${opt.by}\n  reason:      ${opt.reason}`);
      const answer = await ask(io, `Type APPROVE ${sha.slice(0, 12)} to authorise (anything else cancels): `);
      if (answer !== `APPROVE ${sha.slice(0, 12)}`) { out('Cancelled; baseline unchanged.'); return 0; }
      const approval = signOwnerApproval(loadIdentity(identityDir), { name, old_sha256: current, new_sha256: sha, by: opt.by, reason: opt.reason });
      const r = base.update(name, sha, approval);
      out(r.ok ? `Baseline for ${name} updated (owner approval recorded).` : `Refused: ${r.reason}`); return r.ok ? 0 : 1;
    }
    out('usage: baseline check|approve <name> <file>'); return 2;
  }
  if (cmd === 'support') {
    if (typeof opt.export !== 'string') { out('--export FILE (a saved incident export) is required'); return 2; }
    const reporter = createSupportReporter({ identityDir, transport: io.transport || null });
    let d;
    try { d = reporter.draft({ exportFile: path.resolve(opt.export), recipient: typeof opt.to === 'string' ? opt.to : null, useConfigured: opt['use-configured'] === true, note: typeof opt.note === 'string' ? opt.note : '' }); }
    catch (e) { out(`support report: ${e.message}`); return 2; }
    out('----- SUPPORT REPORT DRAFT (nothing sent) -----');
    out(`To: ${d.to}  (${d.toSource === 'configured' ? 'configured support address' : 'entered by you'})`);
    out(`Subject: ${d.subject}`); out('Body:'); out(d.body);
    for (const a of d.attachments) out(`Attachment: ${a.filename} (${a.bytes} bytes, sha256 ${a.sha256})`);
    out(`Transport: ${d.transport}`); out('----- END DRAFT -----');
    if (!io.interactive) { reporter.cancel(d.draftId); out('Not interactive: the draft was not confirmed, saved or sent.'); return 0; }
    const who = await ask(io, 'Retype the recipient address to confirm: ');
    const word = await ask(io, d.transport.startsWith('none') ? 'Type SEND to save this as a local offline draft (nothing is sent): ' : 'Type SEND to send this report: ');
    const r = await reporter.confirm({ draftId: d.draftId, confirmRecipient: who, digest: d.digest, confirm: word });
    if (r.sent) out(`Sent to ${r.to} via ${r.transport}.`);
    else if (r.offline) out(`Saved offline draft ${r.savedDraft}. Nothing was sent.`);
    else { reporter.cancel(d.draftId); out(`Cancelled: ${r.reason}`); }
    return 0;
  }
  if (cmd === 'support-config') {
    if (opt.show) { out(`Configured support address: ${configuredSupportRecipient(identityDir) ?? '(none — you will be asked to enter one)'}`); return 0; }
    if (typeof opt.set === 'string') {
      if (!io.interactive) { out('support-config --set requires interactive confirmation; refused.'); return 2; }
      const a = await ask(io, `Type the address again to set ${opt.set} as the support address: `);
      if (a !== opt.set) { out('Cancelled.'); return 0; }
      setSupportRecipient(identityDir, opt.set); out(`Support address set to ${opt.set}.`); return 0;
    }
    out('usage: support-config --show | --set ADDR'); return 2;
  }
  out('usage: incidents collect|list|show|export|baseline|support|support-config [--identity-dir DIR]');
  return 2;
}

if (process.argv[1] && canonicalPath(process.argv[1]) === canonicalPath(fileURLToPath(import.meta.url))) {
  runIncidentsCli(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => { console.error(`incidents: ${e.message}`); process.exitCode = 1; });
}

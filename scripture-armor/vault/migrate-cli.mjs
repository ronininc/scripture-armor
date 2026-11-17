#!/usr/bin/env node
// Explicit, user-approved migration of a legacy plaintext key file into the v5 vault.
//
//   node vault/migrate-cli.mjs <item> <phase> --vault-dir <abs> --checkpoint <abs> (--identity-dir <abs> | --profile-dir <abs>) [--plan-id <id>]
//     item  : identity              (<identity-dir>/identity.json)
//             firewall-device-key   (<profile-dir>/device-key/device-ed25519.pem)
//     phase : status | plan (dry run, read-only, no passphrase) | apply | retire | rollback
//
// There are NO default paths: every location must be named, so this command can never touch a store
// the user did not point it at. Writes need, read from the terminal (or stdin lines when not a TTY):
//   line 1: the vault passphrase (fresh local authorization for each vault grant of this operation)
//   line 2: the typed confirmation shown by the command, e.g. "MIGRATE <plan-id>", "RETIRE identity",
//           "ROLLBACK identity". Anything else aborts with nothing changed.
// No network is used. Output is JSON on stdout; secrets are never printed.
import path from 'node:path';
import readline from 'node:readline';
import { openVault } from './vault.mjs';
import { createFileCheckpoint } from './checkpoint.mjs';
import { identityMigrationItem, planMigration, applyMigration, retirePlaintext, rollbackMigration, migrationStatus } from './legacy-migration.mjs';

const USAGE = 'usage: migrate-cli.mjs <identity|firewall-device-key> <status|plan|apply|retire|rollback> --vault-dir <abs> --checkpoint <abs> (--identity-dir <abs> | --profile-dir <abs>) [--plan-id <id>]';
const out = (o) => process.stdout.write(`${JSON.stringify(o, null, 2)}\n`);
const die = (msg, code = 2) => { process.stderr.write(`migrate: ${msg}\n`); process.exit(code); };

function flags(argv) {
  const f = {};
  for (let i = 0; i < argv.length; i++) if (argv[i].startsWith('--')) f[argv[i].slice(2)] = argv[++i];
  return f;
}
const abs = (f, k) => { const v = f[k]; if (!v || !path.isAbsolute(v)) die(`--${k} <absolute path> is required (there are no defaults)`); return v; };

async function readAnswers(prompts) {
  if (!process.stdin.isTTY) {
    const lines = [];
    const rl = readline.createInterface({ input: process.stdin });
    for await (const l of rl) { lines.push(l); if (lines.length === prompts.length) break; }
    rl.close();
    return lines;
  }
  const answers = [];
  for (const p of prompts) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    if (p.secret) rl._writeToOutput = (s) => { if (s.includes(p.text)) process.stderr.write(p.text); };
    answers.push(await new Promise((res) => rl.question(p.text, (a) => { rl.close(); if (p.secret) process.stderr.write('\n'); res(a); })));
  }
  return answers;
}

async function main() {
  const [itemName, phase, ...rest] = process.argv.slice(2);
  if (!itemName || !phase) die(USAGE);
  const f = flags(rest);
  const vaultDir = abs(f, 'vault-dir'), checkpointFile = abs(f, 'checkpoint');
  let item;
  if (itemName === 'identity') item = identityMigrationItem(abs(f, 'identity-dir'));
  else if (itemName === 'firewall-device-key') item = (await import('../firewall/device-key-custody.mjs')).deviceKeyMigrationItem(abs(f, 'profile-dir'));
  else die(USAGE);
  const checkpoint = createFileCheckpoint(checkpointFile);
  const locked = openVault({ dir: vaultDir, checkpoint });
  if (phase === 'status') return out(migrationStatus({ item, vault: locked }));
  if (phase === 'plan') return out(planMigration({ item, vault: locked }));
  if (!['apply', 'retire', 'rollback'].includes(phase)) die(USAGE);

  let expected, show;
  if (phase === 'apply') {
    if (!f['plan-id']) die('--plan-id <id from the dry run> is required for apply');
    const plan = planMigration({ item, vault: locked });
    if (plan.planId !== f['plan-id']) die('the plan changed since the dry run (file or vault differs); run "plan" again', 1);
    show = plan; expected = `MIGRATE ${plan.planId}`;
  } else {
    show = { phase, item: item.kind, status: migrationStatus({ item, vault: locked }), consequences: phase === 'retire' ? item.consequences : undefined };
    expected = `${phase.toUpperCase()} ${itemName}`;
  }
  process.stderr.write(`${JSON.stringify(show, null, 2)}\nTo proceed, enter the vault passphrase, then type exactly: ${expected}\n`);
  const [passphrase, typed] = await readAnswers([{ text: 'vault passphrase: ', secret: true }, { text: `confirmation (${expected}): ` }]);
  if ((typed || '').trim() !== expected) die('confirmation did not match; nothing was changed', 1);
  const session = locked.unlock({ passphrase });
  const authorize = (spec) => session.authorize({ ...spec, passphrase });
  const confirm = () => true; // the typed confirmation above, against the plan shown above
  try {
    if (phase === 'apply') out(applyMigration({ item, session, planId: f['plan-id'], authorize, confirm }));
    else if (phase === 'retire') out(retirePlaintext({ item, session, authorize, confirm }));
    else out(rollbackMigration({ item, session, authorize, confirm }));
  } finally { session.lock(); }
}

main().catch((e) => die(e.message, 1));

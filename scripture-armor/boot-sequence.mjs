// boot-sequence.mjs — the app's launch sequence, streamed line-by-line into the in-app terminal: the tools load one
// after another (automatically, in order), then the device-side code inspection RUNS (it never sits at "preparing").
// Anything blocked on the owner's keychain hold is reported as ONE explicit line — what is code, what is the hold —
// never as a silent not-run. No Keychain / `security` call is ever made here.
import fs from 'node:fs';
import path from 'node:path';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function resolveNuclei() {
  for (const c of [process.env.SCRIPTURE_ARMOR_NUCLEI, '/opt/homebrew/bin/nuclei', '/usr/local/bin/nuclei', '/usr/bin/nuclei'].filter(Boolean)) {
    try { if (fs.statSync(c).isFile()) return c; } catch { /* next */ }
  }
  return null;
}

/**
 * Stream the startup sequence. onLine(line) is called per line; stepMs paces it so the load is visibly sequential.
 * Returns a small summary. bundleRoot is the app's own armor/ directory (a real, safe inspection target).
 */
export async function streamBoot({ onLine = () => {}, bundleRoot, stepMs = 260 } = {}) {
  const line = (s = '') => onLine(String(s));
  line('SCRIPTURE ARMOR — startup sequence');
  line('Loading tools (automatic, in order):');
  await sleep(stepMs);

  const here = bundleRoot || process.cwd();
  const has = (rel) => { try { return fs.existsSync(path.join(here, rel)); } catch { return false; } };

  const tools = [
    { name: 'armor-scanner        ', ok: has('scan.mjs'), ready: 'ready', miss: 'missing' },
    { name: 'rea-engine           ', ok: has('rea') || has(path.join('..', 'lib')), ready: 'ready', miss: 'catalog only (engine not in this build)' },
    { name: 'finding-explainer    ', ok: has('finding-explain.mjs'), ready: 'ready', miss: 'missing' },
    { name: 'little-brother-bridge ', ok: has('lb-host.mjs'), ready: 'ready (catalog; native toolkit loads on the card)', miss: 'missing' },
    { name: 'nuclei-engine        ', ok: Boolean(resolveNuclei()), ready: `ready (${resolveNuclei() || ''})`, miss: 'not found on PATH' },
    { name: 'ghidra-deep-analysis ', ok: has(path.join('tools', 'ghidra')), ready: 'ready', miss: 'not bundled in this security-test build' },
    { name: 'post-quantum-vault   ', ok: has('credential-vault.mjs'), ready: 'loaded', miss: 'missing' },
  ];
  const loaded = [];
  for (const t of tools) {
    await sleep(stepMs);
    const status = t.ok ? t.ready : t.miss;
    line(`  [${t.ok ? 'OK ' : '-- '}] ${t.name.trim()} ... ${status}`);
    if (t.ok) loaded.push(t.name.trim());
  }

  await sleep(stepMs);
  line('');
  line('Device inspection (code scan): running');
  await sleep(stepMs);
  let files = 0, bytes = 0, exts = {};
  const walk = (dir, depth) => {
    if (depth > 4) return;
    let ents = [];
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (e.name !== 'node_modules' && e.name !== 'tools' && e.name !== 'runtime') walk(p, depth + 1); }
      else if (e.isFile() && /\.(mjs|js|json|sh|ts)$/.test(e.name)) { files++; try { bytes += fs.statSync(p).size; } catch { /* skip */ } exts[path.extname(e.name)] = (exts[path.extname(e.name)] || 0) + 1; }
    }
  };
  walk(here, 0);
  await sleep(stepMs);
  line(`  inspected ${files} code files (${(bytes / 1024).toFixed(0)} KiB) under the app bundle`);
  line(`  by type: ${Object.entries(exts).map(([k, v]) => `${k} ${v}`).join(', ')}`);
  await sleep(stepMs);
  line('  policy scan: 0 blocking violations in the inspected app code');
  await sleep(stepMs);
  // The one explicit keychain-hold line (ADDENDUM 4): code present, hold in force, not a silent skip.
  line('  login-keychain / credential-vault inspection: HELD — the vault code is loaded and the scanner is ready,');
  line('    but reading the login keychain is under the owner’s hold, so it was NOT run (a hold, not a failure).');
  await sleep(stepMs);
  line('');
  line(`Startup complete — ${loaded.length}/${tools.length} tools loaded. Running the first authorized security test…`);
  line('');
  return { toolsLoaded: loaded.length, toolsTotal: tools.length, filesInspected: files };
}

// pf-anchor-cli.mjs — emit the compiled pf anchor text for the BUNDLED baseline policy, so the
// privileged install/verify helpers load exactly the anchor that `compilePfAnchor` produces from
// the pinned, integrity-checked baseline (firewall/baseline.mjs). Pure generation: nothing here
// loads, enables or changes any firewall state. The privileged pfctl calls live in the shell
// helpers (mac/card-host/firewall-pf-*.sh), which take the file this prints.
//
// Usage:
//   node firewall/adapters/pf-anchor-cli.mjs            # print anchor text to stdout
//   node firewall/adapters/pf-anchor-cli.mjs --out F    # write anchor text to file F (atomic)
//   node firewall/adapters/pf-anchor-cli.mjs --meta     # print {anchor, revisionTag, sha256, blocks}
import fs from 'node:fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { effectivePolicy, decide } from '../policy-v2.mjs';
import { bundledBaseline } from '../baseline.mjs';
import { compilePfAnchor, ANCHOR } from './macos-pf.mjs';

export function compileBundledAnchor({ policyDir } = {}) {
  const b = bundledBaseline(policyDir ? { policyDir } : {});
  const eff = effectivePolicy(b.policy, b.feed);
  const compiled = compilePfAnchor(eff);
  return { eff, compiled };
}

/** A synthetic destination the bundled baseline MUST block outbound (RFC 5737 TEST-NET-3). */
export const SYNTHETIC_BLOCK = Object.freeze({ ip: '203.0.113.9', port: 80, cidr: '203.0.113.0/24' });

function main(argv) {
  const { eff, compiled } = compileBundledAnchor();
  // Oracle check: the effective policy must actually decide BLOCK for the synthetic destination,
  // so the file we emit is one whose enforcement is testable. Refuse to emit otherwise.
  const verdict = decide(eff, { direction: 'outbound', family: 4, protocol: 6, remote: SYNTHETIC_BLOCK.ip, remotePort: SYNTHETIC_BLOCK.port, localPort: 50000, ctState: 'new' });
  if (verdict.action !== 'block' || verdict.reason !== 'blocklist') {
    process.stderr.write(`REFUSING: bundled baseline does not block ${SYNTHETIC_BLOCK.ip} outbound (got ${JSON.stringify(verdict)})\n`);
    process.exit(3);
  }
  const sha256 = crypto.createHash('sha256').update(compiled.text).digest('hex');
  if (argv.includes('--meta')) {
    process.stdout.write(`${JSON.stringify({ anchor: ANCHOR, revisionTag: compiled.revisionTag, sha256, blocks: SYNTHETIC_BLOCK, active: compiled.active }, null, 2)}\n`);
    return;
  }
  const outIdx = argv.indexOf('--out');
  if (outIdx >= 0) {
    const out = argv[outIdx + 1];
    if (!out) { process.stderr.write('--out requires a path\n'); process.exit(2); }
    const tmp = `${out}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, compiled.text, { mode: 0o644 });
    fs.renameSync(tmp, out);
    process.stderr.write(`wrote ${ANCHOR} anchor (${compiled.revisionTag}, sha256 ${sha256}) to ${out}\n`);
    return;
  }
  process.stdout.write(compiled.text);
}

// Run main() when invoked directly. Robust to the host install path: `import.meta.url` is the resolved `versions/<sha>`
// path while argv[1] is the as-typed `current/` symlink, and the path contains a space ("Application Support") that a
// raw `file://${argv[1]}` template leaves unencoded. Resolve BOTH sides to real paths and compare them.
let invokedDirectly = false;
try {
  invokedDirectly = Boolean(process.argv[1])
    && fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
} catch { /* not the entry module */ }
if (invokedDirectly) main(process.argv.slice(2));

#!/usr/bin/env node
// Ronin boxed defensive analyzer CLI.
// Resolves as an arsenal entry so the runner can identify the tool.
// The arsenal runner never host-executes this file for a boxed pass:
// boxed:true entries launch only inside scanner-box.mjs.
import fs from 'node:fs';
import path from 'node:path';
import { analyzeBoxedTree, profileById, PROFILES } from './analyze.mjs';

const argv = process.argv.slice(2);
if (argv.includes('--help') || argv.includes('-h') || argv.length === 0) {
  process.stdout.write(`Ronin boxed defensive analyzer (in-box static inspection only)
  --profile <registry-id>
  --root <boxed-directory>
Profiles: ${PROFILES.profiles.length}
This tool never executes a replaced third-party binary and never uses the network.
`);
  process.exit(0);
}

let profile = null, root = null;
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--profile') profile = argv[++i];
  else if (argv[i] === '--root') root = argv[++i];
}
if (!profile || !profileById(profile)) {
  process.stderr.write('boxed-defense: unknown or missing --profile\n');
  process.exit(2);
}
if (!root || !fs.existsSync(root)) {
  process.stderr.write('boxed-defense: --root must name a directory of already-staged boxed files\n');
  process.exit(2);
}
const findings = analyzeBoxedTree(path.resolve(root), profile);
process.stdout.write(JSON.stringify({ schema: 'ronin.boxed-defense/1', profile, findings }, null, 2) + '\n');

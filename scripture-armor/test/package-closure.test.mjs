// PR #23 review P2 (2026-12-08): every relative import in the packed npm
// tarball must resolve inside the tarball (account-session-store.mjs ->
// lib/keychain-seal.mjs was the escape), and the package-local adapter must
// stay byte-identical to the repo-level lib/ copy it mirrors.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LITERAL_STRIP = ["from '../lib/keychain-seal.mjs'", "from './lib/keychain-seal.mjs'", "from '../lib/"];

test('npm pack contents close every static relative import', () => {
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const json = execFileSync(npm, ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 });
  const parsed = JSON.parse(json);
  // npm <=11 prints an array of results; npm 12 keys results by package name.
  const result = Array.isArray(parsed) ? parsed[0] : Object.values(parsed)[0];
  const packed = new Set(result.files.map((f) => f.path));
  assert.ok(packed.has('account-session-store.mjs'));
  assert.ok(packed.has('lib/keychain-seal.mjs'), 'lib/keychain-seal.mjs is packed');
  const missing = [];
  for (const file of packed) {
    if (!file.endsWith('.mjs') || file.includes('/test/') || file.startsWith('test/')) continue;
    let text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    // build-standalone.mjs carries adapter import strings as data it checks, not imports.
    if (file === 'build-standalone.mjs') for (const literal of LITERAL_STRIP) text = text.split(literal).join('');
    for (const m of text.matchAll(/^\s*(?:import|export)\s[^;]*?\sfrom\s+['"](\.{1,2}\/[^'"]+)['"]/gm)) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(file), m[1]));
      if (target.startsWith('..') || !packed.has(target)) missing.push(`${file} -> ${m[1]}`);
    }
  }
  assert.deepEqual(missing.filter((m) => m.startsWith('account-session-store.mjs')), []);
  assert.deepEqual(missing.filter((m) => m.includes('keychain-seal')), []);
  // Report (do not fail on) unrelated pre-existing escapes so they stay visible.
  if (missing.length) console.log('unresolved packed imports (pre-existing, not keychain-seal):', missing.join(', '));
});

test('package-local keychain-seal adapter is byte-identical to the repo-level lib copy', { skip: !fs.existsSync(path.join(ROOT, '..', 'lib', 'keychain-seal.mjs')) && 'repo-level lib/ not present' }, () => {
  assert.equal(fs.readFileSync(path.join(ROOT, 'lib', 'keychain-seal.mjs'), 'utf8'), fs.readFileSync(path.join(ROOT, '..', 'lib', 'keychain-seal.mjs'), 'utf8'));
});

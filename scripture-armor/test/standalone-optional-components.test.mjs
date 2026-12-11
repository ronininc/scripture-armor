// PR #23 review P1 (2026-12-08): tools/colosseum is optional. A clean
// checkout (trees gitignored) must stage; a checkout with the trees must
// stage them exactly as before.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { stageSourceComponents, SOURCE_COMPONENTS, OPTIONAL_SOURCE_COMPONENTS } from '../build-standalone.mjs';

const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'armor-optional-components-'));
function fixtureRoot({ colosseum }) {
  const root = temp();
  fs.writeFileSync(path.join(root, 'scan.mjs'), 'export const fixture = 1;\n');
  if (colosseum) {
    const tool = path.join(root, 'tools', 'colosseum', 'f-001');
    fs.mkdirSync(tool, { recursive: true });
    const body = 'print("fixture")\n';
    fs.writeFileSync(path.join(tool, 'main.py'), body, { mode: 0o755 });
    fs.symlinkSync('main.py', path.join(tool, 'alias.py'));
    const sha = crypto.createHash('sha256').update(body).digest('hex');
    fs.writeFileSync(path.join(root, 'tool-registry.json'), JSON.stringify([{ id: 'f-001', toolPath: 'tools/colosseum/f-001' }]));
    fs.writeFileSync(path.join(root, 'bundle-allowlist.json'), JSON.stringify({
      schema: 'scripture-armor.bundle-allowlist/1', colosseumTopFiles: [], registryBound: true, reference: [],
      pins: [
        { path: 'tools/colosseum/f-001/main.py', sha256: sha },
        { path: 'tools/colosseum/f-001/alias.py', sha256: sha },
      ],
    }));
    fs.mkdirSync(path.join(root, 'tools', 'colosseum', 'unbound'), { recursive: true });
    fs.writeFileSync(path.join(root, 'tools', 'colosseum', 'unbound', 'x.py'), 'print(1)\n');
  }
  return root;
}
const quiet = (fn) => { const warn = console.warn, lines = []; console.warn = (...a) => lines.push(a.join(' ')); try { return { value: fn(), lines }; } finally { console.warn = warn; } };

test('tools/colosseum stays listed and is the only optional component', () => {
  assert.ok(SOURCE_COMPONENTS.includes('tools/colosseum'));
  assert.deepEqual([...OPTIONAL_SOURCE_COMPONENTS], ['tools/colosseum']);
});

test('present Colosseum trees are staged exactly as before (bytes, modes, internal links)', () => {
  const root = fixtureRoot({ colosseum: true }), out = path.join(temp(), 'out');
  fs.mkdirSync(out);
  const { value, lines } = quiet(() => stageSourceComponents(out, { root, components: ['scan.mjs', 'tools/colosseum'] }));
  assert.deepEqual(value.omittedOptional, []);
  assert.deepEqual(lines, []);
  const staged = path.join(out, 'tools', 'colosseum', 'f-001');
  assert.equal(fs.readFileSync(path.join(staged, 'main.py'), 'utf8'), 'print("fixture")\n');
  assert.equal(fs.statSync(path.join(staged, 'main.py')).mode & 0o777, 0o755);
  assert.equal(fs.readlinkSync(path.join(staged, 'alias.py')), 'main.py');
  assert.equal(fs.existsSync(path.join(out, 'tools', 'colosseum', 'unbound')), false, 'unbound tree not staged');
});

test('missing Colosseum trees are skipped with a clear warning; the rest still stages', () => {
  const root = fixtureRoot({ colosseum: false }), out = path.join(temp(), 'out');
  fs.mkdirSync(out);
  const { value, lines } = quiet(() => stageSourceComponents(out, { root, components: ['scan.mjs', 'tools/colosseum'] }));
  assert.deepEqual(value.omittedOptional, ['tools/colosseum']);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /optional component missing, building without it: tools\/colosseum/);
  assert.ok(fs.existsSync(path.join(out, 'scan.mjs')));
  assert.equal(fs.existsSync(path.join(out, 'tools', 'colosseum')), false);
});

test('a missing mandatory component still refuses the build', () => {
  const root = fixtureRoot({ colosseum: true }), out = path.join(temp(), 'out');
  fs.mkdirSync(out);
  assert.throws(() => stageSourceComponents(out, { root, components: ['scan.mjs', 'dashboard.mjs', 'tools/colosseum'] }), /mandatory component missing: dashboard\.mjs/);
});

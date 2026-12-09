// Ronin-authored UPX tamper fixture (owner ruling 2026-12-08): replaces the
// unsignable atomic-red-team test_upx_header_changed artifact. The scanner's
// tamper check must flag the generated header-changed layout exactly as it
// flags the third-party artifact, and leave the untampered layout alone.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildUpxFixture, writeUpxFixture, TAMPER_TAG } from '../fixtures/upx-tamper/upx-tamper-fixture.mjs';
import { upxMachOHeaderEvidence, upxHeaderTamperEvidence } from '../scan.mjs';
import { explainFinding } from '../finding-explain.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

test('generated packed layout carries a checksum-valid pack header and an intact l_info', () => {
  const b = buildUpxFixture({ variant: 'packed' });
  assert.equal(b.readUInt32LE(0), 0xfeedfacf);
  const pack = upxMachOHeaderEvidence(b);
  assert.ok(pack);
  assert.equal(upxHeaderTamperEvidence(b, pack), null);
});

test('generated header-changed layout is detected as tampered, with the overwritten tag named', () => {
  const b = buildUpxFixture({ variant: 'header-changed' });
  const pack = upxMachOHeaderEvidence(b);
  assert.ok(pack, 'the pack header itself stays valid, as in the original artifact');
  assert.deepEqual(upxHeaderTamperEvidence(b, pack), { tampered: true, lInfo: 'altered', offset: 64, tag: TAMPER_TAG });
  const gone = Buffer.from(b); gone.fill(0, 64, 76);
  assert.equal(upxHeaderTamperEvidence(gone, pack).lInfo, 'missing');
  assert.notEqual(explainFinding({ rule: 'packed-header-tampered', severity: 'medium', basis: 'pattern', location: 'x', detail: 'y' }).mode, 'generic');
});

test('fixture is deterministic, data-only, and written only where the caller says', () => {
  assert.deepEqual(buildUpxFixture({ variant: 'header-changed' }), buildUpxFixture({ variant: 'header-changed' }));
  assert.throws(() => buildUpxFixture({ variant: 'nope' }));
  assert.throws(() => buildUpxFixture({ variant: 'header-changed', tag: 'UPX!' }));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'upx-fixture-'));
  try {
    const f = writeUpxFixture(path.join(dir, 'test_upx_header_changed'), { variant: 'header-changed' });
    assert.equal(fs.statSync(f).mode & 0o111, 0, 'never executable');
    assert.throws(() => writeUpxFixture(f, { variant: 'packed' }), /EEXIST/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  const src = fs.readFileSync(path.join(HERE, '..', 'fixtures', 'upx-tamper', 'upx-tamper-fixture.mjs'), 'utf8');
  const imports = [...src.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]).sort();
  assert.deepEqual(imports, ['node:fs', 'node:path'], 'generator imports only fs and path: no process, network or other modules');
});

const ART = path.join(HERE, '..', 'tools', 'colosseum', 'foldable', 'atomic-red-team', 'atomics', 'T1027.002', 'bin', 'darwin');
test('same verdict as the third-party artifact it replaces (when the arsenal trees are present)', { skip: !fs.existsSync(path.join(ART, 'test_upx_header_changed')) }, () => {
  for (const [name, expected] of [['test_upx', null], ['test_upx_header_changed', 'altered']]) {
    const b = fs.readFileSync(path.join(ART, name));
    const t = upxHeaderTamperEvidence(b, upxMachOHeaderEvidence(b));
    assert.equal(t ? t.lInfo : null, expected, name);
  }
});

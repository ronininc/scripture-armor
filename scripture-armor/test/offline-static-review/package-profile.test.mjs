import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync, readFileSync, realpathSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';

const root = resolve(fileURLToPath(new URL('../../', import.meta.url)));
const builder = join(root, 'build-standalone.mjs');
const rea = resolve(root, '..', 'lib');

function build(out, profile) {
  const args = [builder, '--out', out, '--flavor', 'small', '--rea-dir', rea];
  if (profile) args.push('--package-profile', profile);
  execFileSync(process.execPath, args, {cwd:root, stdio:['ignore','pipe','pipe'], timeout:120000});
  return JSON.parse(readFileSync(join(out, 'BUNDLE.json'), 'utf8'));
}

test('offline analyzer package profile is explicit and leaves the default bundle unchanged', () => {
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'armor-package-profile-')));
  try {
    const normalOut = join(temp, 'normal');
    const profileOut = join(temp, 'offline-review');
    const normal = build(normalOut, null);
    const profiled = build(profileOut, 'offline-static-review');

    assert.equal(normal.packageProfile, undefined);
    assert.equal(normal.files.some(file => file.path.startsWith('installer-components/')), false);
    assert.equal(profiled.packageProfile, 'offline-static-review');
    const component = new Map(profiled.files
      .filter(file => file.path.startsWith('installer-components/'))
      .map(file => [file.path, file]));
    assert.deepEqual([...component.keys()].sort(), [
      'installer-components/offline-static-review/STAGING.json',
      'installer-components/offline-static-review/offline-static-review.tar',
    ]);
    for (const file of component.values()) {
      assert.ok(file.size > 0);
      assert.match(file.sha256, /^[0-9a-f]{64}$/);
      assert.equal(file.mode & 0o111, 0);
    }
    const staging = JSON.parse(readFileSync(join(profileOut,
      'installer-components/offline-static-review/STAGING.json'), 'utf8'));
    assert.equal(staging.activation, 'none');
    assert.equal(staging.network, false);
    assert.equal(staging.registry, false);
    assert.equal(staging.privileges, 'unchanged');

    assert.throws(() => build(join(temp, 'unknown'), 'other-profile'));
  } finally {
    rmSync(temp, {recursive:true,force:true});
  }
});

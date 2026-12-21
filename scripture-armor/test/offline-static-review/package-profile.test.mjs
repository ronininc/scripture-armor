import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync} from 'node:fs';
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
    assert.deepEqual(profiled.files.filter(file => !component.has(file.path)), normal.files);
    assert.deepEqual(Object.keys(profiled).filter(key => key !== 'packageProfile'), Object.keys(normal));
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
    assert.equal(existsSync(join(temp, 'unknown')), false);
    for (const flags of [
      ['--package-profile'],
      ['--package-profile=offline-static-review'],
      ['--package-profile','offline-static-review','--package-profile','offline-static-review'],
    ]) {
      const out = join(temp, 'invalid');
      assert.throws(() => execFileSync(process.execPath,
        [builder, '--out', out, '--flavor', 'small', '--rea-dir', rea, ...flags],
        {cwd:root, stdio:['ignore','pipe','pipe']}), /one valid --package-profile/);
      assert.equal(existsSync(out), false);
    }
    const outside = join(temp, 'outside');
    const alias = join(temp, 'alias');
    mkdirSync(outside, {mode:0o700});
    symlinkSync(outside, alias, 'dir');
    assert.throws(() => build(join(alias, 'blocked'), 'offline-static-review'), /without symlinks/);
    assert.equal(existsSync(join(outside, 'blocked')), false);
  } finally {
    rmSync(temp, {recursive:true,force:true});
  }
});

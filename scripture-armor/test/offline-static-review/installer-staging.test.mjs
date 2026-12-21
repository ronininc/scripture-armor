import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {
  chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';

import {checkOfflineAnalyzerArchive} from './release-policy.mjs';
import {stageOfflineAnalyzerInstallerComponent} from './stage-installer-component.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

test('installer staging contains only the inert synthetic analyzer and preserves host state', () => {
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'armor-installer-stage-')));
  const canary = join(temp, 'host-state');
  const stage = join(temp, 'stage');
  const extracted = join(temp, 'owner-check');
  try {
    mkdirSync(canary);
    const canaries = new Map([
      ['installed-tools.json', Buffer.from('{"unchanged":true}\n')],
      ['signed-in-user.json', Buffer.from('{"unchanged":true}\n')],
      ['outside-output.txt', Buffer.from('UNCHANGED\n')],
    ]);
    for (const [name, bytes] of canaries) writeFileSync(join(canary, name), bytes, {mode:0o600});
    const uid = process.getuid?.(), gid = process.getgid?.();

    const staged = stageOfflineAnalyzerInstallerComponent(stage);
    assert.equal(staged.root, stage);
    assert.deepEqual(readdirSync(stage), ['offline-static-review']);
    assert.deepEqual(readdirSync(staged.component).sort(), ['STAGING.json','offline-static-review.tar']);
    assert.equal(lstatSync(staged.archive).mode & 0o111, 0);
    assert.equal(lstatSync(join(staged.component, 'STAGING.json')).mode & 0o111, 0);
    const archive = readFileSync(staged.archive);
    assert.equal(checkOfflineAnalyzerArchive(archive).status, 'accepted');
    assert.equal(staged.record.archiveSha256, sha256(archive));
    assert.equal(staged.record.activation, 'none');
    assert.equal(staged.record.network, false);
    assert.equal(staged.record.registry, false);
    assert.equal(staged.record.privileges, 'unchanged');

    mkdirSync(extracted);
    const unpack = spawnSync('/usr/bin/tar', ['-xf', staged.archive, '-C', extracted]);
    assert.equal(unpack.status, 0, unpack.stderr?.toString());
    const entry = join(extracted, staged.record.ownerEntry);
    const stdoutOnly = spawnSync(process.execPath, [entry], {encoding:'utf8'});
    assert.equal(stdoutOnly.status, 0, stdoutOnly.stderr);
    const result = JSON.parse(stdoutOnly.stdout);
    assert.equal(result.targetExecuted, false);
    assert.equal(result.commandAuthority, false);
    assert.deepEqual(readdirSync(extracted).sort(), [
      'MANIFEST.sha256','README.md','owner-check.mjs','sandbox-review-static-worker.mjs',
      'sandbox-review.mjs','synthetic-fixture.txt',
    ]);

    const saved = spawnSync(process.execPath, [entry, '--report'], {encoding:'utf8'});
    assert.equal(saved.status, 0, saved.stderr);
    assert.equal(JSON.parse(saved.stdout).report, staged.record.fixedReport);
    const reportPath = join(extracted, staged.record.fixedReport);
    const report = JSON.parse(readFileSync(reportPath, 'utf8'));
    assert.equal(report.targetExecuted, false);
    assert.equal(report.commandAuthority, false);
    assert.equal(report.isolation.network, false);
    assert.equal(lstatSync(reportPath).mode & 0o777, 0o600);

    for (const [name, bytes] of canaries)
      assert.deepEqual(readFileSync(join(canary, name)), bytes);
    assert.equal(process.getuid?.(), uid);
    assert.equal(process.getgid?.(), gid);
  } finally {
    rmSync(temp, {recursive:true,force:true});
  }
});

test('installer staging refuses existing paths and ancestor symlinks without altering outside files', () => {
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'armor-installer-paths-')));
  try {
    const outside = join(temp, 'outside');
    const alias = join(temp, 'alias');
    const insecure = join(temp, 'shared');
    mkdirSync(outside, {mode:0o700});
    mkdirSync(insecure, {mode:0o700});
    chmodSync(insecure, 0o777);
    writeFileSync(join(outside, 'canary'), 'untouched');
    symlinkSync(outside, alias, 'dir');
    assert.throws(() => stageOfflineAnalyzerInstallerComponent(alias), {code:'EEXIST'});
    assert.throws(() => stageOfflineAnalyzerInstallerComponent(join(alias, 'new')), /without symlinks/);
    assert.throws(() => stageOfflineAnalyzerInstallerComponent(join(insecure, 'new')), /owner-controlled/);
    assert.throws(() => stageOfflineAnalyzerInstallerComponent(outside), {code:'EEXIST'});
    assert.throws(() => stageOfflineAnalyzerInstallerComponent(outside + '/../new'), /new staging directory/);
    assert.deepEqual(readdirSync(outside), ['canary']);
    assert.equal(readFileSync(join(outside,'canary'),'utf8'), 'untouched');
    assert.deepEqual(readdirSync(insecure), []);
  } finally {
    rmSync(temp, {recursive:true, force:true});
  }
});

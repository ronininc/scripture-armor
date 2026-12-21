#!/usr/bin/env node
import {createHash} from 'node:crypto';
import {lstatSync, mkdirSync, realpathSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

import {privateArchiveBytes} from './build-private-archive.mjs';
import {checkOfflineAnalyzerArchive} from './release-policy.mjs';

const COMPONENT = 'offline-static-review';
const ARCHIVE = 'offline-static-review.tar';
const STAGING = 'STAGING.json';

function sha256(bytes) { return createHash('sha256').update(bytes).digest('hex'); }

/**
 * Create a non-activating installer input in a new directory.
 * The hook never writes outside outputDir, never reads owner state, and stages
 * no registry, installer script, service, entitlement, or executable entry.
 */
function requirePrivateParent(parent) {
  const uid = process.getuid?.();
  const stat = lstatSync(parent);
  if (uid === undefined || !stat.isDirectory() || stat.uid !== uid ||
      (stat.mode & 0o022) || realpathSync(parent) !== parent)
    throw Error('Staging requires an existing, owner-controlled parent without symlinks.');
  for (let ancestor = dirname(parent); ancestor !== dirname(ancestor); ancestor = dirname(ancestor)) {
    const entry = lstatSync(ancestor);
    if (!entry.isDirectory() || (entry.uid !== 0 && entry.uid !== uid) ||
        ((entry.mode & 0o022) && !(entry.mode & 0o1000)))
      throw Error('Staging ancestor must not permit another user to replace the destination.');
  }
}

export function assertOfflineStageDestination(outputDir) {
  if (typeof outputDir !== 'string' || !outputDir || /[\0\r\n]/.test(outputDir) ||
      outputDir.split('/').includes('..'))
    throw new Error('A new staging directory is required.');
  const root = resolve(outputDir);
  requirePrivateParent(dirname(root));
  // lstat observes even a dangling link; nothing may replace existing output.
  try {
    lstatSync(root);
    throw Object.assign(new Error('Staging directory already exists.'), {code:'EEXIST'});
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return root;
}

export function stageOfflineAnalyzerInstallerComponent(outputDir) {
  const root = assertOfflineStageDestination(outputDir);
  // Build and check before creating anything at the destination.
  const bytes = privateArchiveBytes();
  const policy = checkOfflineAnalyzerArchive(bytes);
  mkdirSync(root, {mode:0o700});
  const component = join(root, COMPONENT);
  mkdirSync(component, {mode:0o700});
  const archivePath = join(component, ARCHIVE);
  const record = {
    schema:'scripture-armor.installer-staging-component/1',
    component:COMPONENT,
    archive:ARCHIVE,
    archiveSha256:sha256(bytes),
    archivePolicy:policy.schema,
    ownerEntry:'owner-check.mjs',
    fixedReport:'synthetic-review-report.json',
    activation:'none',
    network:false,
    registry:false,
    privileges:'unchanged',
  };
  writeFileSync(archivePath, bytes, {mode:0o400,flag:'wx'});
  // Write the completion record last. Never recursively delete a supplied path
  // on error; a partial directory has no record and may not be reused.
  writeFileSync(join(component, STAGING), JSON.stringify(record, null, 2) + '\n',
    {encoding:'utf8',mode:0o400,flag:'wx'});
  return Object.freeze({root, component, archive:archivePath, record:Object.freeze(record)});
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3) throw new Error('usage: node stage-installer-component.mjs NEW_OUTPUT_DIR');
  console.log(JSON.stringify(stageOfflineAnalyzerInstallerComponent(process.argv[2])));
}

#!/usr/bin/env node
import {createHash} from 'node:crypto';
import {mkdirSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

import {buildPrivateArchive} from './build-private-archive.mjs';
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
export function stageOfflineAnalyzerInstallerComponent(outputDir) {
  if (typeof outputDir !== 'string' || !outputDir || /[\0\r\n]/.test(outputDir))
    throw new Error('A new staging directory is required.');
  const root = resolve(outputDir);
  mkdirSync(root, {mode:0o700});
  try {
    const component = join(root, COMPONENT);
    mkdirSync(component, {mode:0o700});
    const archivePath = join(component, ARCHIVE);
    buildPrivateArchive(archivePath);
    const bytes = readFileSync(archivePath);
    const policy = checkOfflineAnalyzerArchive(bytes);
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
    writeFileSync(join(component, STAGING), JSON.stringify(record, null, 2) + '\n',
      {encoding:'utf8',mode:0o400,flag:'wx'});
    return Object.freeze({root, component, archive:archivePath, record:Object.freeze(record)});
  } catch (error) {
    rmSync(root, {recursive:true,force:true});
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3) throw new Error('usage: node stage-installer-component.mjs NEW_OUTPUT_DIR');
  console.log(JSON.stringify(stageOfflineAnalyzerInstallerComponent(process.argv[2])));
}

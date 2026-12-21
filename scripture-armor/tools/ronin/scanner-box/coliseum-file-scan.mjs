#!/usr/bin/env node
// Explicitly selected local files only: no URLs, tool binaries, or command input.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {PROFILES,profileById} from '../boxed-defense/analyze.mjs';
import {runInBox} from './scanner-box.mjs';

const isProfile = (id) => typeof id === 'string' && /^colosseum-[a-z]-[0-9]{3}(?:-[a-z0-9]+)*$/.test(id) && Boolean(profileById(id));
const validName = (name) => typeof name === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,89}$/.test(name);
export const coliseumFileProfiles = () => PROFILES.profiles
  .filter(({id}) => isProfile(id)).map(({id,displayName}) => ({id,displayName}));

function scanOutcome(result,profileId,requireFileEvidence) {
  const incomplete = result.findings?.some(({id}) => [
    'boxed-content-not-verified','boxed-specialized-check-not-verified','boxed-defense-unknown-profile',
  ].includes(id));
  return { ...result, profileId, complete: result.contained === true && result.exitCode === 0 &&
    (!requireFileEvidence || result.fileEvidence?.eof === true) && !incomplete && result.boundary.length === 0 };
}

export async function scanUploadedColiseumFile({bytes,name,profileId} = {}) {
  if (!isProfile(profileId)) throw Error('Choose a registered defensive Coliseum profile.');
  if (!Buffer.isBuffer(bytes) || bytes.length<1 || bytes.length>16*1024**2 || !validName(name))
    throw Error('Choose one supported local file no larger than 16 MiB.');
  const result=await runInBox({module:'boxed-defense',samples:[{name,data:bytes,mode:0o400}],
    workerArgs:['--profile',profileId],timeoutMs:90_000});
  return scanOutcome(result,profileId,false);
}

export async function scanDroppedColiseumFile({file,profileId} = {}) {
  if (!isProfile(profileId)) {
    throw Error('Choose a registered defensive Coliseum profile.');
  }
  if (typeof file !== 'string' || !path.isAbsolute(file) || file.includes('\0')) {
    throw Error('Choose one local file by absolute path; links are not accepted.');
  }
  const name=path.basename(file);
  if (!validName(name)) throw Error('Unsupported local file name.');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const result = await runInBox({
      module: 'boxed-defense', boxedFile: {fd, name},
      workerArgs: ['--profile',profileId], timeoutMs: 90_000,
    });
    return scanOutcome(result,profileId,true);
  } finally { fs.closeSync(fd); }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [profileId,file,...rest]=process.argv.slice(2);
    if (!profileId || !file || rest.length) throw Error('Expected one profile ID and one absolute local file path.');
    const result=await scanDroppedColiseumFile({file,profileId});
    console.log(JSON.stringify(result));
    if (!result.complete) process.exitCode=1;
  } catch (error) { console.error(error.message); process.exitCode=1; }
}

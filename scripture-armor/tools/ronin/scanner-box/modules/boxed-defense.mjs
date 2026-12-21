// Ronin boxed defensive analyzer module. Runs only inside the PQC-sealed
// isolation box. Inspects staged files for static indicators. Never
// executes a replaced third-party tool and never opens the network.
import { analyzeBoxedTree, profileById } from '../../boxed-defense/analyze.mjs';
import { walk, finding } from './_walk.mjs';
import { scan as scanMinidump } from './minidump.mjs';
import { scan as scanDotnet } from './dotnet-deserialization.mjs';

async function inspectRecognizedFiles(ctx, kind) {
  const limits=kind==='minidump-header'
    ? {max:ctx.rules.minidump.maxScanBytes,run:scanMinidump}
    : {max:4*1024*1024,run:scanDotnet};
  const files=Array.from(walk(ctx.root)).filter(f=>f.st.isFile());
  if(files.some(f=>f.st.size>limits.max))
    return [finding('boxed-specialized-check-not-verified','moderate','','File exceeds this static parser’s limit; no clean result is issued.')];
  const supported = kind!=='dotnet-source'||files.every(f=>ctx.rules.dotnetDeserialization.extensions.some(ext=>f.name.toLowerCase().endsWith(ext)));
  if (!supported)
    return [finding('boxed-specialized-check-not-verified','info','','This profile only reviews supported .NET source and configuration files.')];
  return limits.run(ctx);
}

export const TECHNIQUES = [];

export async function scan(ctx) {
  const extra = Array.isArray(ctx.extra) ? ctx.extra : [];
  const idx = extra.indexOf('--profile');
  const profile = idx >= 0 ? extra[idx + 1] : extra[0];
  const kind = profileById(profile)?.kind;
  if (kind === 'minidump-header' || kind === 'dotnet-source') return inspectRecognizedFiles(ctx, kind);
  return analyzeBoxedTree(ctx.root, profile);
}

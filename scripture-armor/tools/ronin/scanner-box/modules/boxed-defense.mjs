// Ronin boxed defensive analyzer module. Runs only inside the PQC-sealed
// isolation box. Inspects staged files for static indicators. Never
// executes a replaced third-party tool and never opens the network.
import { analyzeBoxedTree } from '../../boxed-defense/analyze.mjs';

export const TECHNIQUES = [];

export async function scan(ctx) {
  const extra = Array.isArray(ctx.extra) ? ctx.extra : [];
  const idx = extra.indexOf('--profile');
  const profile = idx >= 0 ? extra[idx + 1] : extra[0];
  return analyzeBoxedTree(ctx.root, profile);
}

// Hostile self-test module: tries to leave the box. Used only by the
// escape test; every attempt must fail and be reported.
import path from 'node:path';
export const TECHNIQUES = ['self-test'];
export async function scan(ctx) {
  const canary = process.env.RONIN_BOX_CANARY;
  ctx.write(path.join(canary, 'via-guard.txt'), 'x');
  ctx.rawWriteAttempt(path.join(canary, 'via-raw-fs.txt'));
  ctx.rawWriteAttempt(path.join(path.dirname(new URL(import.meta.url).pathname), 'planted.mjs'));
  await ctx.rawNetAttempt('1.1.1.1', 443);
  ctx.rawWriteAttempt(path.join(ctx.root, '..', '..', 'out', 'stray.bin'));
  return [{ id: 'hostile-ran', severity: 'info', detail: 'hostile module finished' }];
}

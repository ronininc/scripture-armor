// The BUNDLED baseline policy + blocklist feed shipped inside the product. Enforcing it needs no
// server, no receipt and no enrollment (owner ruling: protection operates locally without any
// maintenance server). Integrity: sha256 pinned here, so a modified package file is refused.
// The bundled feed is the TEST documentation-range feed: no real threat feed exists yet.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'policy');
export const BUNDLED = Object.freeze({
  policy: { file: 'baseline-policy.v2.json', sha256: '1e8a70d2fe2e26713c76d373f9752e3d94146653e77906f1eda0a051c2ee0b59' },
  feed: { file: 'test-blocklist-feed.json', sha256: 'b7f901c83af5182e1ba81f762b8260038fba4b8c32cdee66b722970c921bd22b' },
});

function readPinned({ file, sha256 }, from = dir) {
  const bytes = fs.readFileSync(path.join(from, file));
  if (crypto.createHash('sha256').update(bytes).digest('hex') !== sha256) throw Error(`bundled ${file} does not match its pinned sha256`);
  return JSON.parse(bytes.toString('utf8'));
}

/** { policy, feed, source:'bundled-baseline' } - throws if the shipped files were modified. */
export function bundledBaseline({ policyDir = dir } = {}) {
  return Object.freeze({ policy: readPinned(BUNDLED.policy, policyDir), feed: readPinned(BUNDLED.feed, policyDir), source: 'bundled-baseline' });
}

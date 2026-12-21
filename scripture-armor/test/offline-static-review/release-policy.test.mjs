import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {checkOfflineAnalyzerArchive, OFFLINE_ANALYZER_MEMBERS} from './release-policy.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const octal = (value, width) => `${value.toString(8).padStart(width - 1, '0')}\0`;

function header(name, size, mode = 0o444) {
  const block = Buffer.alloc(512);
  block.write(name, 0, 100, 'utf8');
  block.write(octal(mode, 8), 100, 8, 'ascii');
  block.write(octal(0, 8), 108, 8, 'ascii');
  block.write(octal(0, 8), 116, 8, 'ascii');
  block.write(octal(size, 12), 124, 12, 'ascii');
  block.write(octal(0, 12), 136, 12, 'ascii');
  block.fill(0x20, 148, 156);
  block.write('0', 156, 1, 'ascii');
  block.write('ustar\0', 257, 6, 'ascii');
  block.write('00', 263, 2, 'ascii');
  const sum = block.reduce((total, byte) => total + byte, 0);
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return block;
}

function archive({extra, omit, executable, badDigest} = {}) {
  const files = new Map([
    ['sandbox-review.mjs', Buffer.from("export const synthetic=true;\n")],
    ['sandbox-review-static-worker.mjs', Buffer.from('// fixed synthetic worker\n')],
    ['synthetic-fixture.txt', Buffer.from('DEBUG=true\n"verify_tls": false\n')],
    ['owner-check.mjs', Buffer.from("import './sandbox-review.mjs';\n")],
    ['README.md', Buffer.from('Synthetic-only offline archive fixture.\n')],
  ]);
  if (omit) files.delete(omit);
  if (extra) files.set(extra, Buffer.from('extra'));
  const manifest = [...files]
    .filter(([name]) => name !== extra)
    .map(([name, bytes], index) => `${badDigest && index === 0 ? '0'.repeat(64) : sha256(bytes)}  ${name}\n`).join('');
  files.set('MANIFEST.sha256', Buffer.from(manifest));
  const chunks=[];
  for (const [name, bytes] of files) {
    chunks.push(header(name, bytes.length, name === executable ? 0o544 : 0o444), bytes);
    const padding=(512 - bytes.length % 512) % 512;
    if (padding) chunks.push(Buffer.alloc(padding));
  }
  chunks.push(Buffer.alloc(1024));
  return Buffer.concat(chunks);
}

test('offline analyzer release policy accepts one clean synthetic archive and rejects bounded mutations', () => {
  const clean = archive();
  const accepted = checkOfflineAnalyzerArchive(clean);
  assert.equal(accepted.schema, 'scripture-armor.offline-analyzer-release-policy/1');
  assert.equal(accepted.status, 'accepted');
  assert.equal(accepted.archiveSha256, sha256(clean));
  assert.deepEqual(accepted.members, OFFLINE_ANALYZER_MEMBERS);

  for (const mutated of [
    archive({extra:'unexpected.txt'}),
    archive({omit:'README.md'}),
    archive({executable:'owner-check.mjs'}),
    archive({badDigest:true}),
  ]) assert.throws(() => checkOfflineAnalyzerArchive(mutated), /OFFLINE_ANALYZER_RELEASE_POLICY_REFUSED/);
});

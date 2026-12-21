import {createHash} from 'node:crypto';

export const OFFLINE_ANALYZER_MEMBERS = Object.freeze([
  'sandbox-review.mjs',
  'sandbox-review-static-worker.mjs',
  'synthetic-fixture.txt',
  'owner-check.mjs',
  'README.md',
  'MANIFEST.sha256',
]);

const MAX_ARCHIVE_BYTES = 1024 * 1024;
const MAX_MEMBER_BYTES = 256 * 1024;
const MAX_MANIFEST_BYTES = 4096;
const BLOCK = 512;

function refusal(reason) {
  throw new Error(`OFFLINE_ANALYZER_RELEASE_POLICY_REFUSED:${reason}`);
}

function parseOctal(field, label) {
  const text = field.toString('ascii').replace(/\0.*$/s, '').trim();
  if (!/^[0-7]+$/.test(text)) refusal(`${label}_OCTAL`);
  const value = Number.parseInt(text, 8);
  if (!Number.isSafeInteger(value)) refusal(`${label}_RANGE`);
  return value;
}

function headerChecksum(header) {
  const copy = Buffer.from(header);
  copy.fill(0x20, 148, 156);
  return copy.reduce((sum, byte) => sum + byte, 0);
}

function parseArchive(archive) {
  if (!Buffer.isBuffer(archive) || archive.length < BLOCK * 3 ||
      archive.length > MAX_ARCHIVE_BYTES || archive.length % BLOCK !== 0) refusal('ARCHIVE_SIZE');
  const files = new Map();
  let offset = 0;
  let ended = false;
  while (offset + BLOCK <= archive.length) {
    const header = archive.subarray(offset, offset + BLOCK);
    if (header.every(byte => byte === 0)) {
      if (offset + BLOCK * 2 > archive.length ||
          !archive.subarray(offset + BLOCK, offset + BLOCK * 2).every(byte => byte === 0) ||
          !archive.subarray(offset + BLOCK * 2).every(byte => byte === 0)) refusal('ARCHIVE_TRAILER');
      ended = true;
      break;
    }
    if (files.size >= OFFLINE_ANALYZER_MEMBERS.length) refusal('MEMBER_COUNT');
    if (header.subarray(257, 263).toString('binary') !== 'ustar\0' ||
        header.subarray(263, 265).toString('ascii') !== '00' || header[156] !== 0x30 ||
        !header.subarray(157, 257).every(byte => byte === 0) ||
        !header.subarray(329).every(byte => byte === 0)) refusal('HEADER_SCHEMA');
    const storedChecksum = parseOctal(header.subarray(148, 156), 'CHECKSUM');
    if (storedChecksum !== headerChecksum(header)) refusal('HEADER_CHECKSUM');
    const nul = header.indexOf(0, 0);
    if (nul < 1 || nul > 99 || !header.subarray(nul, 100).every(byte => byte === 0)) refusal('MEMBER_NAME');
    const name = header.subarray(0, nul).toString('utf8');
    if (!/^[A-Za-z0-9.-]{1,64}$/.test(name) || files.has(name)) refusal('MEMBER_NAME');
    const mode = parseOctal(header.subarray(100, 108), 'MODE');
    if (mode !== 0o444) refusal('MEMBER_MODE');
    const size = parseOctal(header.subarray(124, 136), 'SIZE');
    if (size > MAX_MEMBER_BYTES || (name === 'MANIFEST.sha256' && size > MAX_MANIFEST_BYTES)) refusal('MEMBER_SIZE');
    const bodyStart = offset + BLOCK, bodyEnd = bodyStart + size;
    if (bodyEnd > archive.length) refusal('TRUNCATED_MEMBER');
    const paddedEnd = bodyStart + Math.ceil(size / BLOCK) * BLOCK;
    if (paddedEnd > archive.length || !archive.subarray(bodyEnd, paddedEnd).every(byte => byte === 0)) refusal('MEMBER_PADDING');
    files.set(name, {mode, bytes:Buffer.from(archive.subarray(bodyStart, bodyEnd))});
    offset = paddedEnd;
  }
  if (!ended) refusal('ARCHIVE_TRAILER');
  return files;
}

function sha256(bytes) { return createHash('sha256').update(bytes).digest('hex'); }

export function checkOfflineAnalyzerArchive(archive) {
  const files = parseArchive(archive);
  const names = [...files.keys()].sort();
  const allowed = [...OFFLINE_ANALYZER_MEMBERS].sort();
  if (names.length !== allowed.length || names.some((name, index) => name !== allowed[index])) refusal('MEMBER_ALLOWLIST');
  const rawManifest = files.get('MANIFEST.sha256').bytes;
  if (!rawManifest.every(byte => byte === 10 || (byte >= 32 && byte <= 126))) refusal('MANIFEST_SCHEMA');
  const manifest = rawManifest.toString('ascii');
  if (!manifest.endsWith('\n')) refusal('MANIFEST_SCHEMA');
  const lines = manifest.slice(0, -1).split('\n');
  const expected = OFFLINE_ANALYZER_MEMBERS.filter(name => name !== 'MANIFEST.sha256');
  if (lines.length !== expected.length) refusal('MANIFEST_COUNT');
  const seen = new Set();
  for (const line of lines) {
    const match = /^([0-9a-f]{64})  ([A-Za-z0-9.-]{1,64})$/.exec(line);
    if (!match || !expected.includes(match[2]) || seen.has(match[2])) refusal('MANIFEST_SCHEMA');
    seen.add(match[2]);
    if (sha256(files.get(match[2]).bytes) !== match[1]) refusal('MANIFEST_DIGEST');
  }
  if (seen.size !== expected.length) refusal('MANIFEST_MISSING');
  return Object.freeze({
    schema:'scripture-armor.offline-analyzer-release-policy/1',
    status:'accepted',
    archiveSha256:sha256(archive),
    members:Object.freeze([...OFFLINE_ANALYZER_MEMBERS]),
  });
}

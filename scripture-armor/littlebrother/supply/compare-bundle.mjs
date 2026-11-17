// compare-bundle.mjs — per-file provenance comparison of a tool tree Armor ships (READ-ONLY) against the official
// release tree extracted by the supply gate (2026-11-17).
//
//   node littlebrother/supply/compare-bundle.mjs --official <dir> --bundle <dir> [--prune ghidra-prune-manifest.json] [--out report.json]
//   node littlebrother/supply/compare-bundle.mjs --official-zip <release.zip> --zip-root ghidra_12.2_PUBLIC/ --bundle <dir> ...
//     (reads the verified release zip in place — no extraction — for disks too small to unpack it)
//
// Classes: identical | pruned (absent in the bundle AND covered by the prune manifest) | missing-unexpected |
// extra-in-bundle | macho-resigned (bytes differ, but every Mach-O section — code, constants, data — is byte-identical per
// architecture; only the load-command signature fields and __LINKEDIT, where the code signature lives, changed) | differs (anything else: unexplained).
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import zlib from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const sha = (b) => createHash('sha256').update(b).digest('hex');
function walk(root) {
  const out = new Map();
  const rec = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); const rel = path.relative(root, p); if (e.isSymbolicLink()) out.set(rel, { link: fs.readlinkSync(p) }); else if (e.isDirectory()) rec(p); else if (e.isFile()) out.set(rel, { file: p }); } };
  rec(root); return out;
}

/** Hash every Mach-O SECTION's file bytes (per slice for fat files); the code signature lives in __LINKEDIT, outside every section. Returns null if not Mach-O. */
export function machoSegmentHashes(buf) {
  if (buf.length < 32) return null;
  const m = buf.readUInt32BE(0);
  if ((m === 0xcafebabe || m === 0xcafebabf) && buf.readUInt32BE(4) < 64) { // fat Mach-O (a Java class file also starts 0xcafebabe; its next word is a version > 64)
    const n = buf.readUInt32BE(4); const is64 = m === 0xcafebabf; const slices = [];
    for (let i = 0; i < n; i++) {
      const o = 8 + i * (is64 ? 32 : 20);
      const cpu = buf.readUInt32BE(o); const sub = buf.readUInt32BE(o + 4) & 0xffffff;
      const off = is64 ? Number(buf.readBigUInt64BE(o + 8)) : buf.readUInt32BE(o + 8);
      const size = is64 ? Number(buf.readBigUInt64BE(o + 16)) : buf.readUInt32BE(o + 12);
      slices.push({ arch: `${cpu}:${sub}`, segs: thin(buf.subarray(off, off + size)) });
    }
    return slices;
  }
  const t = thin(buf); return t ? [{ arch: 'thin', segs: t }] : null;
}
function thin(b) {
  if (b.length < 32 || b.readUInt32LE(0) !== 0xfeedfacf) return null; // 64-bit little-endian only (arm64/x86_64)
  const ncmds = b.readUInt32LE(16); let o = 32; const segs = {};
  for (let i = 0; i < ncmds; i++) {
    const cmd = b.readUInt32LE(o); const size = b.readUInt32LE(o + 4);
    if (cmd === 0x19) {
      const seg = b.toString('latin1', o + 8, o + 24).replace(/\0+$/, '');
      const nsects = b.readUInt32LE(o + 64);
      for (let k = 0; k < nsects; k++) {
        const so = o + 72 + k * 80;
        const sect = b.toString('latin1', so, so + 16).replace(/\0+$/, '');
        const ssize = Number(b.readBigUInt64LE(so + 40)); const soff = b.readUInt32LE(so + 48); const flags = b.readUInt32LE(so + 64);
        const zerofill = [0x1, 0xc, 0x12].includes(flags & 0xff);
        if (!zerofill && soff) segs[`${seg},${sect}`] = sha(b.subarray(soff, soff + ssize));
      }
    }
    o += size;
  }
  return segs;
}

/**
 * Read a zip's entries WITHOUT extracting it (so a 570 MB release need not be unpacked on a small disk): returns
 * Map(relPath under `root` -> { read(): Buffer } | { link }). Stored and deflated entries only; refuses zip64.
 */
export function zipEntries(zipFile, root = '') {
  const fd = fs.openSync(zipFile, 'r'); const size = fs.fstatSync(fd).size;
  const tailLen = Math.min(size, 65557); const tail = Buffer.alloc(tailLen); fs.readSync(fd, tail, 0, tailLen, size - tailLen);
  let eocd = -1; for (let i = tailLen - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not a zip (no end-of-central-directory record)');
  const count = tail.readUInt16LE(eocd + 10); const cdSize = tail.readUInt32LE(eocd + 12); const cdOff = tail.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdOff === 0xffffffff) throw new Error('zip64 archives are not supported by this reader');
  const cd = Buffer.alloc(cdSize); fs.readSync(fd, cd, 0, cdSize, cdOff);
  const out = new Map(); let o = 0;
  for (let i = 0; i < count; i++) {
    if (cd.readUInt32LE(o) !== 0x02014b50) throw new Error('corrupt central directory');
    const method = cd.readUInt16LE(o + 10); const csize = cd.readUInt32LE(o + 20); const usize = cd.readUInt32LE(o + 24);
    const nlen = cd.readUInt16LE(o + 28); const xlen = cd.readUInt16LE(o + 30); const clen = cd.readUInt16LE(o + 32);
    const ext = cd.readUInt32LE(o + 38); const lho = cd.readUInt32LE(o + 42); const name = cd.toString('utf8', o + 46, o + 46 + nlen);
    o += 46 + nlen + xlen + clen;
    if (name.endsWith('/') || (root && !name.startsWith(root))) continue;
    const rel = name.slice(root.length);
    const read = () => {
      const lh = Buffer.alloc(30); fs.readSync(fd, lh, 0, 30, lho);
      const start = lho + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
      const data = Buffer.alloc(csize); fs.readSync(fd, data, 0, csize, start);
      const b = method === 0 ? data : method === 8 ? zlib.inflateRawSync(data) : null;
      if (!b || b.length !== usize) throw new Error(`${name}: unsupported method ${method} or size mismatch`);
      return b;
    };
    const mode = (ext >>> 16) & 0o170000;
    out.set(rel, mode === 0o120000 ? { link: read().toString('utf8') } : { read });
  }
  return { entries: out, close: () => fs.closeSync(fd) };
}

export function compareTrees(official, bundle, { pruneDeny = [], officialZip = null, zipRoot = '' } = {}) {
  const zip = officialZip ? zipEntries(officialZip, zipRoot) : null;
  const A = zip ? zip.entries : walk(official); const B = walk(bundle);
  const covered = (rel) => pruneDeny.some((d) => rel === d || rel.startsWith(`${d}/`));
  const res = { identical: 0, pruned: 0, macho_resigned: [], differs: [], missing_unexpected: [], extra_in_bundle: [], links: { same: 0, differ: [] } };
  for (const [rel, a] of A) {
    const b = B.get(rel);
    if (!b) { if (covered(rel)) res.pruned++; else res.missing_unexpected.push(rel); continue; }
    if (a.link || b.link) { if (a.link === b.link) res.links.same++; else res.links.differ.push({ rel, official: a.link ?? '(file)', bundle: b.link ?? '(file)' }); continue; }
    const ab = a.read ? a.read() : fs.readFileSync(a.file); const bb = fs.readFileSync(b.file);
    if (ab.equals(bb)) { res.identical++; continue; }
    const safe = (x) => { try { return machoSegmentHashes(x); } catch { return null; } };
    const am = safe(ab); const bm = safe(bb);
    if (am && bm && JSON.stringify(am) === JSON.stringify(bm)) res.macho_resigned.push({ rel, officialSha256: sha(ab), bundleSha256: sha(bb), segments: am.map((s) => `${s.arch}:${Object.keys(s.segs).join('+')}`) });
    else res.differs.push({ rel, officialSha256: sha(ab), bundleSha256: sha(bb), macho: !!am });
  }
  for (const rel of B.keys()) if (!A.has(rel)) res.extra_in_bundle.push(rel);
  if (zip) zip.close();
  res.summary = { officialFiles: A.size, bundleFiles: B.size, identical: res.identical, pruned: res.pruned, machoResigned: res.macho_resigned.length, differs: res.differs.length, missingUnexpected: res.missing_unexpected.length, extraInBundle: res.extra_in_bundle.length };
  res.verdict = res.differs.length || res.missing_unexpected.length || res.extra_in_bundle.length || res.links.differ.length ? 'unexplained-differences' : 'bundle-derived-from-official-release';
  return res;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2); const opt = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
  const prune = opt('--prune') ? JSON.parse(fs.readFileSync(opt('--prune'), 'utf8')) : null;
  const deny = prune ? [...prune.deny, ...(prune.denyIfPresent ?? [])].map((d) => d.path) : [];
  const r = opt('--official-zip') ? compareTrees(null, path.resolve(opt('--bundle')), { pruneDeny: deny, officialZip: path.resolve(opt('--official-zip')), zipRoot: opt('--zip-root') ?? '' })
    : compareTrees(path.resolve(opt('--official')), path.resolve(opt('--bundle')), { pruneDeny: deny });
  if (opt('--out')) fs.writeFileSync(opt('--out'), `${JSON.stringify(r, null, 2)}\n`);
  console.log(JSON.stringify({ verdict: r.verdict, summary: r.summary, differs: r.differs.slice(0, 20), missing_unexpected: r.missing_unexpected.slice(0, 20), extra_in_bundle: r.extra_in_bundle.slice(0, 20), links: r.links }, null, 2));
}

// What the reading tools expect from Node, rebuilt for a bare JavaScript engine.
// The "file system" is a list of files in memory. There is no disk, network,
// process or clock access here, and nothing is offered that could add one.
const M = Object.create(null), LOAD = Object.create(null), FILES = new Map();
// The phone's engine takes no more than 255 alternatives in a pattern that names a group, and some checks have more.
// Those patterns count their groups instead: (?<name>x) becomes (x), and \k<name> the number of that group. A name may
// stand in several alternatives; \k<name> then means every one that can have matched where it stands. Same answers.
const numbered = (src) => {
  const groups = [], backs = []; let at = [0, 0], n = 0, ids = 0; const above = []; // at: group and alternative, from the outside in
  for (let i = 0, set = false; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') { if (!set && src.startsWith('k<', i + 1)) { const z = src.indexOf('>', i); backs.push({ from: i, to: z + 1, name: src.slice(i + 3, z), at: [...at] }); i = z; } else i++; } else if (set) set = c !== ']'; else if (c === '[') set = true;
    else if (c === '|') at[at.length - 1]++; else if (c === ')') at = above.pop();
    else if (c === '(') {
      const name = src[i + 1] === '?' ? /^\?<([\w$]+)>/.exec(src.slice(i + 1, i + 99)) : null; if (name || src[i + 1] !== '?') n++;
      if (name) groups.push({ from: i + 1, to: i + 1 + name[0].length, name: name[1], n, at: [...at] });
      above.push(at); at = [...at, ++ids, 0];
    }
  }
  const apart = (a, b) => { for (let k = 0; k < a.length && k < b.length && a[k] === b[k]; k += 2) if (a[k + 1] !== b[k + 1]) return true; return false; }; // two alternatives of one group: never both
  let out = '', done = 0;
  for (const x of [...groups, ...backs].sort((a, b) => a.from - b.from)) { out += src.slice(done, x.from) + (x.n ? '' : `(?:${groups.filter((g) => g.name === x.name && !apart(g.at, x.at)).map((g) => '\\' + g.n).join('')})`); done = x.to; }
  return out + src.slice(done);
};
const RegExp = function (p, flags) { return new globalThis.RegExp(typeof p === 'string' && p.length > 255 && p.includes('(?<') && p.split('|').length > 255 ? numbered(p) : p, flags); };
RegExp.prototype = globalThis.RegExp.prototype;
const utf8Out = (b) => {
  let s = '', i = 0; const n = b.length, part = [];
  const cont = (k, lo = 0x80, hi = 0xbf) => k < n && b[k] >= lo && b[k] <= hi;
  while (i < n) {
    const c = b[i]; let cp = 0xfffd, len = 1;
    if (c < 0x80) cp = c;
    else if (c >= 0xc2 && c <= 0xdf) { if (cont(i + 1)) { cp = (c & 31) << 6 | b[i + 1] & 63; len = 2; } }
    else if (c >= 0xe0 && c <= 0xef) { const lo = c === 0xe0 ? 0xa0 : 0x80, hi = c === 0xed ? 0x9f : 0xbf; if (cont(i + 1, lo, hi)) { if (cont(i + 2)) { cp = (c & 15) << 12 | (b[i + 1] & 63) << 6 | b[i + 2] & 63; len = 3; } else len = 2; } }
    else if (c >= 0xf0 && c <= 0xf4) { const lo = c === 0xf0 ? 0x90 : 0x80, hi = c === 0xf4 ? 0x8f : 0xbf; if (cont(i + 1, lo, hi)) { if (cont(i + 2)) { if (cont(i + 3)) { cp = (c & 7) << 18 | (b[i + 1] & 63) << 12 | (b[i + 2] & 63) << 6 | b[i + 3] & 63; len = 4; } else len = 3; } else len = 2; } }
    s += String.fromCodePoint(cp); i += len; if (s.length > 8192) { part.push(s); s = ''; }
  }
  part.push(s); return part.join('');
};
const utf8In = (s) => { const o = []; for (const ch of String(s)) { let c = ch.codePointAt(0); if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd; if (c < 0x80) o.push(c); else if (c < 0x800) o.push(c >> 6 | 192, c & 63 | 128); else if (c < 0x10000) o.push(c >> 12 | 224, c >> 6 & 63 | 128, c & 63 | 128); else o.push(c >> 18 | 240, c >> 12 & 63 | 128, c >> 6 & 63 | 128, c & 63 | 128); } return o; };
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
class Buffer extends Uint8Array {
  static from(v, enc) {
    if (typeof v !== 'string') return Buffer.wrap(Uint8Array.from(v));
    if (enc === 'base64') { const o = []; let acc = 0, bits = 0; for (const c of v) { if (c === '=') break; const x = B64.indexOf(c === '-' ? '+' : c === '_' ? '/' : c); if (x < 0) continue; acc = acc << 6 | x; bits += 6; if (bits >= 8) { bits -= 8; o.push(acc >> bits & 255); } } return Buffer.wrap(Uint8Array.from(o)); }
    if (enc === 'latin1' || enc === 'binary' || enc === 'ascii') return Buffer.wrap(Uint8Array.from(v, (c) => c.charCodeAt(0) & 255));
    if (enc && !/^utf-?8$/i.test(enc)) throw new Error('unsupported encoding ' + enc);
    return Buffer.wrap(Uint8Array.from(utf8In(v)));
  }
  static wrap(u) { return new Buffer(u.buffer, u.byteOffset, u.byteLength); }
  static alloc(n) { return new Buffer(n); }
  static allocUnsafe(n) { return new Buffer(n); }
  static isBuffer(v) { return v instanceof Buffer; }
  toString(enc = 'utf8', a = 0, z = this.length) {
    const b = this.subarray(a, z);
    if (/^utf-?8$/i.test(enc)) return utf8Out(b);
    if (enc === 'latin1' || enc === 'binary' || enc === 'ascii') { const p = []; for (let i = 0; i < b.length; i += 8192) p.push(String.fromCharCode(...b.subarray(i, i + 8192))); return p.join(''); }
    if (enc === 'hex') return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    if (enc === 'utf16le' || enc === 'ucs2') { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | b[i + 1] << 8); return s; }
    throw new Error('unsupported encoding ' + enc);
  }
  swap16() { for (let i = 0; i + 1 < this.length; i += 2) { const x = this[i]; this[i] = this[i + 1]; this[i + 1] = x; } return this; }
  indexOf(v, from = 0) {
    if (typeof v === 'number') return super.indexOf(v, from);
    const n = typeof v === 'string' ? utf8In(v) : v; if (!n.length) return from;
    outer: for (let i = super.indexOf(n[0], from); i >= 0; i = super.indexOf(n[0], i + 1)) { for (let k = 1; k < n.length; k++) if (this[i + k] !== n[k]) continue outer; return i; }
    return -1;
  }
  includes(v, from = 0) { return this.indexOf(v, from) >= 0; }
  readUInt8(o = 0) { return this.dv(o, 1).getUint8(0); }
  readUInt16LE(o = 0) { return this.dv(o, 2).getUint16(0, true); }
  readUInt32LE(o = 0) { return this.dv(o, 4).getUint32(0, true); }
  readUInt32BE(o = 0) { return this.dv(o, 4).getUint32(0, false); }
  readBigUInt64LE(o = 0) { return this.dv(o, 8).getBigUint64(0, true); }
  dv(o, n) { if (!Number.isInteger(o) || o < 0 || o + n > this.length) throw new RangeError('out of range'); return new DataView(this.buffer, this.byteOffset + o, n); }
}
const norm = (p) => { const abs = String(p).startsWith('/'), o = []; for (const s of String(p).split('/')) { if (!s || s === '.') continue; if (s === '..') { if (o.length && o.at(-1) !== '..') o.pop(); else if (!abs) o.push('..'); } else o.push(s); } return (abs ? '/' : '') + o.join('/') || (abs ? '/' : '.'); };
const basename = (p, ext) => { const b = String(p).replace(/\/+$/, '').split('/').pop(); return ext && b.endsWith(ext) && b !== ext ? b.slice(0, -ext.length) : b; };
const path = { sep: '/', basename, normalize: norm, join: (...a) => norm(a.filter(Boolean).join('/')), resolve: (...a) => { let r = ''; for (const s of a) r = String(s).startsWith('/') ? String(s) : r + '/' + s; return norm(r.startsWith('/') ? r : '/' + r); },
  dirname: (p) => { const i = String(p).replace(/\/+$/, '').lastIndexOf('/'); return i < 0 ? '.' : i === 0 ? '/' : String(p).slice(0, i); }, extname: (p) => { const b = basename(p), i = b.lastIndexOf('.'); return i > 0 ? b.slice(i) : ''; },
  relative: (a, b) => { const x = path.resolve(a).split('/'), y = path.resolve(b).split('/'); while (x.length && y.length && x[0] === y[0]) { x.shift(); y.shift(); } return [...x.map(() => '..'), ...y].join('/'); } };
path.posix = path;
const missing = (p) => Object.assign(new Error('ENOENT: ' + p), { code: 'ENOENT' });
const isDir = (p) => p === '/' || [...FILES.keys()].some((k) => k.startsWith(p + '/'));
const stat = (p) => {
  p = norm(p instanceof URL ? p.pathname : p); const f = FILES.get(p), dir = !f && isDir(p); if (!f && !dir) throw missing(p);
  return { size: f ? f.length : 0, dev: 1, ino: f ? 2 : 3, mode: f ? 0o100600 : 0o40700, nlink: 1, uid: 0, mtimeMs: 0, mtimeNs: 0n, ctimeNs: 0n, isFile: () => !!f, isDirectory: () => dir, isSymbolicLink: () => false };
};
const big = (s) => ({ ...s, size: BigInt(s.size), dev: 1n, ino: BigInt(s.ino), mode: BigInt(s.mode), nlink: 1n });
const FDS = new Map(); let nextFd = 3;
const fs = {
  constants: { O_RDONLY: 0, O_NOFOLLOW: 0, O_NONBLOCK: 0 }, lstatSync: stat, statSync: stat, realpathSync: norm,
  existsSync: (p) => { try { stat(p); return true; } catch { return false; } },
  readFileSync: (p, enc) => { p = norm(p instanceof URL ? p.pathname : p); const f = FILES.get(p); if (!f) throw missing(p); enc = typeof enc === 'string' ? enc : enc?.encoding; return enc ? f.toString(enc) : Buffer.wrap(f.slice()); },
  readdirSync: (p, o) => { p = norm(p); const pre = p === '/' ? '/' : p + '/', names = new Set(); for (const k of FILES.keys()) if (k.startsWith(pre)) names.add(k.slice(pre.length).split('/')[0]); if (!names.size) throw missing(p); const l = [...names].sort(); return o?.withFileTypes ? l.map((name) => ({ name, ...stat(pre + name) })) : l; },
  mkdirSync: () => {}, writeFileSync: (p, v, o) => { p = norm(p); if (o?.flag === 'wx' && FILES.has(p)) throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' }); FILES.set(p, typeof v === 'string' ? Buffer.from(v) : Buffer.wrap(v)); },
  openSync: (p) => { p = norm(p); if (!FILES.has(p)) throw missing(p); FDS.set(nextFd, { p, at: 0 }); return nextFd++; }, closeSync: (fd) => { FDS.delete(fd); }, fstatSync: (fd, o) => { const s = stat(FDS.get(fd).p); return o?.bigint ? big(s) : s; },
  readSync: (fd, b, off, len, pos) => { const h = FDS.get(fd), f = FILES.get(h.p), at = pos ?? h.at, c = f.subarray(at, at + len); b.set(c, off); if (pos == null) h.at += c.length; return c.length; },
};
class StringDecoder {
  constructor() { this.rest = Buffer.alloc(0); }
  write(b) { const a = Buffer.alloc(this.rest.length + b.length); a.set(this.rest); a.set(b, this.rest.length); let cut = a.length; for (let k = 1; k <= 3 && k <= a.length; k++) { const c = a[a.length - k]; if ((c & 0xc0) === 0x80) continue; const need = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 1; if (need > k) cut = a.length - k; break; } this.rest = Buffer.wrap(a.slice(cut)); return utf8Out(a.subarray(0, cut)); }
  end() { const s = utf8Out(this.rest); this.rest = Buffer.alloc(0); return s; }
}
class URL { constructor(rel, base) { this.pathname = base ? path.join(path.dirname(String(base).replace(/^mem:/, '')), rel) : String(rel).replace(/^mem:/, ''); } }
const process = { argv: [], env: {}, platform: 'any', exitCode: 0 };
const no = (what) => () => { throw new Error(what + ' is not available on the phone'); };
Object.assign(M, { 'node:fs': { default: fs, ...fs }, 'node:path': { default: path, ...path }, 'node:url': { fileURLToPath: (u) => String(u).replace(/^mem:/, '') }, 'node:string_decoder': { StringDecoder }, 'node:os': { homedir: () => '/home' }, 'node:crypto': { createHash: no('Hashing') }, 'agnostic-review.mjs': { inspectAgnostic: no('Opening archives and documents') }, 'format-flaws.mjs': { formatFlaws: no('Format inspection'), FORMAT_CLASSES: {} } });

// Real flaws in files that are not plain text: key stores, certificates,
// archives, documents, pictures, databases, dumps, saved models and compiled
// files. One call reads one file from memory. Nothing is unpacked to disk or
// opened in its own program, and no password is ever tried on anything.
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const FORMAT_CLASSES = Object.freeze({
  'key-store-file': { title: 'Key or password store kept with the code', cwe: 'CWE-522', cvss: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', how: 'Someone who can read this project, or an old copy of it, takes the file home and tries passwords on it as fast as their computer can. Nobody notices.' },
  'weak-certificate': { title: 'Certificate that can be broken or forged', cwe: 'CWE-326', cvss: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', how: 'Someone with enough computing power works out the key or makes a second certificate that looks the same, and then poses as this server.' },
  'archive-escape': { title: 'Archive writes outside its folder', cwe: 'CWE-22', cvss: 'AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', how: 'Whoever unpacks this archive gets files in places they did not choose, such as start-up scripts, and those are run later.' },
  'archive-setuid': { title: 'Archive installs a program with its owner’s rights', cwe: 'CWE-732', cvss: 'AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H', how: 'When an administrator unpacks this archive, any user of the computer can start that program with administrator rights and look for a flaw in it.' },
  'archive-weak-lock': { title: 'Archive password that can be bypassed', cwe: 'CWE-327', cvss: 'AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', how: 'The old zip protection can be undone without knowing the password, by anyone who has the file and can guess a few bytes of what is inside.' },
  'secrets-in-archive': { title: 'Passwords, keys or history inside an archive', cwe: 'CWE-538', cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', how: 'Everyone who gets this archive can open the settings, keys or project history in it and use the passwords they hold.' },
  'document-runs-code': { title: 'Document that runs something when opened', cwe: 'CWE-829', cvss: 'AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', how: 'Someone who changes the document, or the address it loads from, gets their own program run on the computer of everyone who opens it.' },
  'disguised-file': { title: 'Program code inside another kind of file', cwe: 'CWE-434', cvss: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', how: 'The file looks harmless and passes a check on its name. Once a server or a person opens it as a program, the code in it runs.' },
  'photo-location': { title: 'Photo shows where it was taken', cwe: 'CWE-359', cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', how: 'Anyone who saves the photo can read the exact place it was taken from the file, often somebody’s home.' },
  'data-in-project': { title: 'Database with people’s data kept with the code', cwe: 'CWE-538', cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', how: 'Everyone who can read this project, or an old copy of it, can open the database and read the accounts and data in it.' },
  'memory-dump': { title: 'Memory dump or traffic recording left behind', cwe: 'CWE-528', cvss: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', how: 'Someone who gets this file searches it for the passwords, keys and messages that were in memory or on the network when it was made.' },
  'saved-object-runs-code': { title: 'Saved model or object runs commands when loaded', cwe: 'CWE-502', cvss: 'AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', how: 'Loading this file is the same as starting a program. Whoever made or changed it decides what runs on the computer that loads it.' },
});

// Practice files of tests and examples are left out: broken and unsafe on purpose.
const PRACTICE = /(?:^|\/)(?:__)?(?:tests?|specs?|(?:test[-_]?)?fixtures?|test[-_]?data|testing|integration|examples?|samples?|mocks?|e2e)(?:__)?\/|[-_.](?:test|spec)\.\w+$/i;
const CODE = /^(?:py|go|[cm]?[jt]sx?|java|kt|rb|rs|c|cc|cpp|h|hpp|cs|php|swift|scala|pl|md|rst)$/, CRYPTO = /^lib(?:gnutls|crypto|ssl|mbed\w*|wolfssl|gcrypt|nss\w*)\b/; // certificates in code are dummies; crypto libraries test themselves with built-in keys
const MOST = 24 * 1024 * 1024, EACH = 4 * 1024 * 1024, MANY = 20000;
const at = (b, i, text) => b.subarray(i, i + text.length).toString('latin1') === text;
const oid = (s) => Buffer.from(s, 'hex');
const OLD_SIGNATURES = ['2a864886f70d010105', '2a864886f70d010104', '2a864886f70d010102', '2a8648ce3d0401', '2a8648ce380403'].map((s) => Buffer.concat([Buffer.from([6, s.length / 2]), oid(s)])); // SHA-1, MD5 and MD2 with RSA, SHA-1 with ECDSA and DSA
const VERSION_3 = oid('020103'), PKCS7_DATA = oid('2a864886f70d0107'), RC2_40 = oid('2a864886f70d010c0106');
const LIVE_KEY = /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?:\s|\\n|\\r){1,4}[A-Za-z0-9+/=\s\\]{60}|\b(?:AKIA|ASIA)(?![A-Z0-9]{0,16}EXAMPLE)[A-Z2-7]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[bpars]-\d{8,}-[\w-]{20,}|\bsk_live_[0-9A-Za-z]{24}|\bSG\.[\w-]{22}\.[\w-]{43}\b/;

// ------------------------------------------------------------- containers
export function zipList(b) {
  let end = -1; for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b.readUInt32LE(i) === 0x06054b50) { end = i; break; }
  if (end < 0) return [];
  const out = []; let left = MOST; // what all entries together may still cost, by their real size: the sizes an archive states can be false
  for (let i = b.readUInt32LE(end + 16), n = b.readUInt16LE(end + 10); n > 0 && out.length < MANY && i + 46 <= b.length && b.readUInt32LE(i) === 0x02014b50; n--) {
    const flags = b.readUInt16LE(i + 8), method = b.readUInt16LE(i + 10), packed = b.readUInt32LE(i + 20), size = b.readUInt32LE(i + 24), len = b.readUInt16LE(i + 28), local = b.readUInt32LE(i + 42), unix = [3, 19].includes(b[i + 5]) ? b.readUInt32LE(i + 38) >>> 16 : 0;
    const name = b.subarray(i + 46, i + 46 + len).toString('utf8'), kind = unix & 0o170000, unpack = () => {
      const room = Math.min(EACH, left); if (flags & 1 || size > EACH || room < 1 || local + 30 > b.length || ![0, 8].includes(method)) return Buffer.alloc(0);
      const from = local + 30 + b.readUInt16LE(local + 26) + b.readUInt16LE(local + 28), raw = b.subarray(from, from + packed);
      try { const got = method === 0 ? raw.subarray(0, room) : zlib.inflateRawSync(raw, { maxOutputLength: room }); left -= got.length; return got; } catch { left -= Math.min(room, packed * 1032); return Buffer.alloc(0); }
    };
    let kept; const data = () => (kept ??= unpack());
    out.push({ name, locked: Boolean(flags & 1), oldLock: Boolean(flags & 1) && method !== 99 && !(flags & 0x40), mode: kind === 0o100000 ? unix & 0o7777 : 0, link: kind === 0o120000 ? data().toString('utf8') : null, data });
    i += 46 + len + b.readUInt16LE(i + 30) + b.readUInt16LE(i + 32);
  }
  return out;
}
function tarList(b) {
  const out = [], str = (i, n) => b.subarray(i, i + n).toString('utf8').replace(/\0[\s\S]*$/, ''); let long = null;
  for (let i = 0; i + 512 <= b.length && b[i] && out.length < MANY;) {
    const size = parseInt(str(i + 124, 12), 8) || 0, type = String.fromCharCode(b[i + 156] || 48), prefix = at(b, i + 257, 'ustar\0') ? str(i + 345, 155) : '', from = i + 512, data = () => b.subarray(from, from + Math.min(size, EACH));
    if (type === 'L') long = data().toString('utf8').replace(/\0[\s\S]*$/, '');
    else if (type === 'x') long = /\d+ path=([^\n]+)\n/.exec(data().toString('utf8'))?.[1] ?? long;
    else if (type !== 'g') { out.push({ name: long ?? (prefix ? `${prefix}/` : '') + str(i, 100), mode: type === '0' ? parseInt(str(i + 100, 8), 8) || 0 : 0, link: type === '2' ? str(i + 157, 100) : null, data }); long = null; }
    i = from + Math.ceil(size / 512) * 512;
  }
  return out;
}
const isTar = (b) => at(b, 257, 'ustar');

// ------------------------------------------------------------ small readers
// The place in a picture's Exif block: folder 0x8825 with a latitude and a longitude that are not zero.
function hasPlace(b) {
  const start = [b.indexOf('Exif\0\0', 0, 'latin1') + 6, b.indexOf('eXIf', 0, 'latin1') + 4].find((i) => i > 5 && i < 65536); if (!start) return false;
  const t = b.subarray(start), little = at(t, 0, 'II'); if (!little && !at(t, 0, 'MM')) return false;
  const u16 = (i) => (little ? t.readUInt16LE(i) : t.readUInt16BE(i)), u32 = (i) => (little ? t.readUInt32LE(i) : t.readUInt32BE(i));
  const folder = (i) => Array.from({ length: Math.min(u16(i), 200) }, (_, n) => i + 2 + n * 12), place = folder(u32(4)).find((e) => u16(e) === 0x8825); if (!place) return false;
  const known = folder(u32(place + 8)).filter((e) => [2, 4].includes(u16(e)) && [0, 8, 16].some((k) => u32(u32(e + 8) + k) > 0)).map((e) => u16(e)); return known.includes(2) && known.includes(4);
}
// Functions of the system a saved Python object has no reason to call.
const CALLS = /^(?:os|posix|nt|subprocess|pty|commands|runpy|_?socket|shutil|ctypes(?:\.\w+)*|importlib(?:\.\w+)*|webbrowser|bdb|pdb|code|timeit|pip(?:\.\w+)*)$/, BUILTIN = /^(?:eval|exec|execfile|compile|__import__|breakpoint)$/;
const FIXED = { J: 4, K: 1, M: 2, G: 8, '\x82': 1, '\x83': 2, '\x84': 4 }, COUNTED = { T: 4, U: 1, X: 4, B: 4, C: 1, '\x8a': 1, '\x8b': 4, '\x8c': 1, '\x8d': 8, '\x8e': 8, '\x96': 8 };
// Goes through a saved object step by step, the way Python would load it but
// without doing any of it. True when loading it calls one of those functions;
// only naming one is harmless.
function callsSystem(b) {
  let i = 0, stack = [], memo = new Map(); const MARK = {}, pop = (n = 1) => stack.splice(Math.max(0, stack.length - n)), toMark = () => stack.splice(Math.max(0, stack.lastIndexOf(MARK))).slice(1), num = (n) => { const v = Number(n > 6 ? b.readBigUInt64LE(i) : b.readUIntLE(i, n)); i += n; return v; };
  const line = () => { const end = b.indexOf(10, i); if (end < 0) throw new Error('cut off'); const t = b.toString('latin1', i, end); i = end + 1; return t.replace(/\r$/, ''); };
  const harmful = (f) => Boolean(f?.module) && (CALLS.test(f.module) || (/^(?:builtins|__builtin__)$/.test(f.module) && BUILTIN.test(f.name)));
  for (let n = 0; i < b.length && n < 2e6; n++) {
    const c = String.fromCharCode(b[i++]);
    if (c === '(') stack.push(MARK); else if (c === '0') pop(); else if (c === '1') toMark(); else if (c === '2') stack.push(stack.at(-1));
    else if ('N)]}\x88\x89\x8f\x97'.includes(c)) stack.push(null); else if ('FILP'.includes(c)) { line(); stack.push(null); } else if ('VS'.includes(c)) stack.push(line().replace(/^['"]|['"]$/g, ''));
    else if (FIXED[c]) { i += FIXED[c]; stack.push(null); } else if (COUNTED[c]) { const len = num(COUNTED[c]); stack.push('TUX\x8c\x8d'.includes(c) && len < 200 ? b.toString('latin1', i, i + len) : null); i += len; }
    else if ('ab'.includes(c)) pop(); else if (c === 's') pop(2); else if ('eu\x90'.includes(c)) toMark(); else if ('dlt\x91'.includes(c)) { toMark(); stack.push(null); }
    else if ('Q\x85\x86\x87'.includes(c)) { pop('Q\x85\x86\x87'.indexOf(c) || 1); stack.push(null); }
    else if (c === 'c') { const module = line(); stack.push({ module, name: line() }); } else if (c === '\x93') { const [module, name] = pop(2); stack.push({ module, name }); }
    else if (c === 'R' || c === '\x81') { if (harmful(pop(2)[0])) return true; stack.push(null); } else if (c === '\x92') { if (harmful(pop(3)[0])) return true; stack.push(null); }
    else if (c === 'i') { const module = line(), name = line(); toMark(); if (harmful({ module, name })) return true; stack.push(null); } else if (c === 'o') { if (harmful(toMark()[0])) return true; stack.push(null); }
    else if (c === 'g') stack.push(memo.get(Number(line()))); else if (c === 'h') stack.push(memo.get(num(1))); else if (c === 'j') stack.push(memo.get(num(4)));
    else if (c === 'p') memo.set(Number(line()), stack.at(-1)); else if (c === 'q') memo.set(num(1), stack.at(-1)); else if (c === 'r') memo.set(num(4), stack.at(-1)); else if (c === '\x94') memo.set(memo.size, stack.at(-1));
    else if (c === '\x80') i += 1; else if (c === '\x95') i += 8; else if (c === '.') { if (b[i] !== 0x80) return false; stack = []; memo = new Map(); } else if (c !== '\x98') return false;
  }
  return false;
}
function pdfText(b) {
  let t = b.toString('latin1'), used = 0;
  for (let i = t.indexOf('stream'), n = 0; i >= 0 && n < 400 && used < MOST / 2; i = t.indexOf('stream', i + 6), n++) {
    if (at(b, i - 3, 'end') || !/\/ObjStm\b/.test(t.slice(Math.max(0, i - 400), i))) continue;
    const end = t.indexOf('endstream', i); if (end < 0) break;
    try { const got = zlib.inflateSync(b.subarray(i + 6 + (t[i + 6] === '\r' ? 2 : 1), end), { maxOutputLength: EACH, finishFlush: zlib.constants.Z_SYNC_FLUSH }); used += got.length; t += '\n' + got.toString('latin1'); } catch { /* packed in another way */ }
  }
  return t;
}

// ------------------------------------------------------------- the checks
const STORE = 'Take it out of the project and its history, change the keys and passwords in it, and keep it in a password manager or key service.';
export function formatFlaws(b, name) {
  const out = [], path = String(name).replace(/\\/g, '/'), base = path.split('/').pop(), ext = (/\.(\w+)$/.exec(base)?.[1] ?? '').toLowerCase();
  if (!b.length || PRACTICE.test(path.replace(/!\//g, '/'))) return out;
  const say = (cls, severity, detail, fix, line = 0) => { if (!out.some((f) => f.cls === cls)) out.push({ cls, severity, confidence: 'high', line, detail, fix }); };
  const part = (f) => { try { f(); } catch { /* cut off or damaged: nothing to say about this part */ } };
  const text = !b.subarray(0, 8192).includes(0);

  part(() => { // keys and password stores
    if (b[0] === 0x30 && b.length < 16384 && !text) for (const type of ['pkcs8', 'pkcs1', 'sec1']) { let k = null; try { k = crypto.createPrivateKey({ key: b, format: 'der', type }); } catch { continue; } if (k) { say('hardcoded-secret', 'critical', 'This file is a private key without a password. Whoever can read the project can use it to pose as its owner.', 'Make a new key, stop using this one, and keep the new one outside the project.'); break; } }
    const what = b[0] === 0x30 && b.subarray(0, 12).includes(VERSION_3) && b.subarray(0, 48).includes(PKCS7_DATA) ? 'a private key with its certificate' : [0xfeedfeed, 0xcececece].includes(b.length > 12 && b.readUInt32BE(0)) && b.readUInt32BE(8) && b.readUInt32BE(12) !== 2 && base !== 'debug.keystore' ? 'a Java key store with a private key'
      : b.subarray(0, 8).equals(oid('03d9a29a67fb4bb5')) ? 'a KeePass password store' : at(b, 0, 'kych') ? 'a macOS keychain' : at(b, 0, 'regf') && /^(?:sam|security)(?:\.\w+)?$/i.test(base) ? 'the Windows list of accounts and passwords' : /ntds\.dit/i.test(base) && b.subarray(4, 8).equals(oid('efcdab89')) ? 'the account database of a whole Windows network'
        : ((b[0] & 0xfc) === 0x94 || b[0] === 0xc5) && /^(?:gpg|pgp|key|sec|kbx)$/.test(ext) ? 'a private OpenPGP key' : null;
    if (what) say('key-store-file', /Windows/.test(what) ? 'critical' : 'high', `This file is ${what}. Someone who copies it can try passwords on it at home without being noticed.${b.includes(RC2_40) ? ' It is locked with a very old method that is quickly broken.' : ''}`, STORE);
  });
  part(() => { // certificates
    const der = b[0] === 0x30 && !text && /^(?:cer|crt|der)$/.test(ext) ? [[b, 0]] : [], s = text && b.length < 2e6 && !CODE.test(ext) ? b.toString('latin1') : '';
    const list = [...der, ...[...s.matchAll(/-----BEGIN (?:TRUSTED )?CERTIFICATE-----[\s\S]{40,20000}?-----END (?:TRUSTED )?CERTIFICATE-----/g)].map((m) => [m[0], s.slice(0, m.index).split('\n').length])];
    if (list.length <= 6) for (const [raw, line] of list) part(() => { // longer lists are the roots everyone trusts
      const c = new crypto.X509Certificate(raw), size = c.publicKey.asymmetricKeyType === 'rsa' ? c.publicKey.asymmetricKeyDetails.modulusLength : 4096;
      if (size < 2048) say('weak-certificate', 'high', `This certificate has a key of only ${size} bits. Keys that short can be worked out, and then someone can pose as this server.`, 'Order a new certificate with an RSA key of 3072 bits or an elliptic-curve key.', line);
      else if (c.issuer !== c.subject && OLD_SIGNATURES.some((o) => c.raw.includes(o))) say('weak-certificate', 'high', 'This certificate is signed with an outdated method (SHA-1 or older). A second certificate that looks the same can be made.', 'Have it issued again with a SHA-256 signature.', line);
    });
  });

  let list = [], unpacked = b;
  part(() => { if (at(b, 0, 'PK')) list = zipList(b); else { if (b[0] === 0x1f && b[1] === 0x8b) unpacked = zlib.gunzipSync(b, { maxOutputLength: MOST }); if (isTar(unpacked)) list = tarList(unpacked); } });
  part(() => { // archives
    if (!list.length) return;
    const names = list.map((e) => e.name.replace(/\\/g, '/')), system = names.some((n) => /^(?:\.?\/)?(?:etc\/passwd|usr\/bin\/env|bin\/sh)$/.test(n)), links = list.filter((e) => e.link && /^\/|(?:^|\/)\.\.(?:\/|$)/.test(e.link)).map((e) => e.name.replace(/\/$/, '') + '/');
    const outside = names.find((n) => /(?:^|\/)\.\.(?:\/|$)|^[A-Za-z]:\//.test(n)) ?? (system ? undefined : names.find((n) => n.startsWith('/') || links.some((l) => n.startsWith(l))));
    if (outside) say('archive-escape', 'high', `Unpacking this archive writes "${outside.slice(0, 60)}" outside the chosen folder. That can replace settings or start-up files of whoever unpacks it.`, 'Build the archive again with plain relative names, and refuse such names when you unpack.');
    const root = system ? null : list.find((e) => e.mode & 0o6000); if (root) say('archive-setuid', at(b, 0, 'PK') ? 'medium' : 'high', // most programs that unpack zip files drop this switch
      `The file "${root.name.slice(0, 60)}" in this archive runs with the rights of its owner, whoever starts it. Unpacked by an administrator, every user can use those rights.`, 'Take the set-user switch off that file before you pack it.');
    if (list.some((e) => e.oldLock)) say('archive-weak-lock', 'medium', 'This archive is locked with the old zip protection. Someone with the file can open it without the password.', 'Pack it again with AES-256 encryption.');
    const secret = list.find((e) => { const n = e.name.split('/').pop(); return /^(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|\.pgpass|credentials\.json|terraform\.tfstate|.*\.(?:kdbx|ppk))$/.test(n) || (/\.(?:p12|pfx|jks)$/.test(n) && !/^(?:com|org|io|net)\/|trust|cacerts/.test(e.name)) || /(?:^|\/)\.(?:aws\/credentials|git\/(?:HEAD|config))$/.test(e.name) || (/^\.env(?:\.(?:local|prod\w*|staging|live))?$/.test(n) && (e.locked ? false : /^\s*(?:export\s+)?\w*(?:pass|secret|key|token|dsn|url)\w*\s*=\s*["']?[^\s"'<$]{6}/im.test(e.data().toString('utf8')))); });
    if (secret && !system) say('secrets-in-archive', 'high', /\.git\//.test(secret.name) ? 'This archive carries the whole project history. Everyone who gets it can read all earlier versions, including passwords that were removed later.' : `This archive carries "${secret.name.slice(0, 60)}", a file that holds passwords or keys. Everyone who gets the archive can use them.`, 'Leave that file out when you pack, make the archive again, and change what was in it.');
  });
  part(() => { // office documents and PDF
    const loads = list.filter((e) => /_rels\/[^/]*\.rels$/.test(e.name)).map((e) => [...e.data().toString('utf8').matchAll(/<Relationship\b[^>]*>/g)].map((m) => m[0]).find((r) => /TargetMode="External"/i.test(r) && /relationships\/(?:attachedTemplate|oleObject|frame|subDocument)"/.test(r) && /Target="(?:https?:|file:|\\\\)/i.test(r))).find(Boolean);
    if (loads) say('document-runs-code', 'high', 'This document loads a template or object from an outside address each time it is opened. Whoever controls that address can send a program along.', 'Attach a local template: in Word, Developer, Document Template, and remove the web address.');
    const macro = list.find((e) => /(?:^|\/)vbaProject\.bin$/i.test(e.name))?.data() ?? (at(b, 0, '\xd0\xcf\x11\xe0') && b.includes(Buffer.from('_VBA_PROJECT', 'utf16le')) ? b : null);
    if (macro) say('document-runs-code', /Auto_?(?:Open|Exec|Close)|(?:Document|Workbook)_(?:Open|Close|Activate)/i.test(macro.toString('latin1')) ? 'high' : 'medium', 'This document contains a program (a macro). People who open it are asked to allow it, and anyone who changes the document can put their own program there.', 'Save it without macros, or sign the macro so that a changed one is refused.');
    if (!at(b, 0, '%PDF-')) return;
    const t = pdfText(b), opens = /\/(?:OpenAction\s*(?:<<|\d+\s+\d+\s+R)|AA\s*<<)/.test(t);
    if (/\/S\s*\/Launch\b/.test(t)) say('document-runs-code', 'high', 'This PDF tries to start another program or file on the computer of the person who opens it.', 'Make the PDF again without the launch action.');
    else if (opens && /\/S\s*\/JavaScript\b/.test(t)) say('document-runs-code', 'medium', 'This PDF runs a script as soon as it is opened. Whoever changes the file decides what that script does.', 'Make the PDF again without a script, or let it run only when a button is pressed.');
    else if (/\/S\s*\/SubmitForm\b[\s\S]{0,300}?\(http:\/\//.test(t)) say('document-runs-code', 'medium', 'The form in this PDF sends what people fill in over an unprotected connection. Others on the network can read it.', 'Send the form to an address that starts with https.');
  });
  part(() => { // one kind of file inside another
    const picture = at(b, 0, '\x89PNG') || at(b, 0, '\xff\xd8\xff') || at(b, 0, 'GIF8') || at(b, 0, 'BM') || (at(b, 0, 'RIFF') && at(b, 8, 'WEBP')) || at(b, 0, '\0\0\x01\0');
    if (picture && /<\?php\s|<\?=\s*[`$]_?(?:GET|POST|REQUEST|\()|<%@?\s*(?:page|eval|language)\b/i.test(b.toString('latin1'))) say('disguised-file', 'high', 'This picture has program code for a web server hidden in it. If the server ever runs the file, whoever put it there takes over.', 'Delete the file, find out how it got here, and save uploaded pictures again as new pictures.');
    const program = (at(b, 0, 'MZ') && b.length > 64 && at(b, b.readUInt32LE(60), 'PE\0\0')) || at(b, 0, '\x7fELF') || [0xcffaedfe, 0xcefaedfe].includes(b.length > 4 && b.readUInt32BE(0));
    if (program && /^(?:txt|log|csv|md|jpe?g|png|gif|bmp|ico|webp|svg|pdf|docx?|xlsx?|pptx?|mp[34]|json|xml|ya?ml|html?|css|ttf|woff2?)$/.test(ext)) say('disguised-file', 'high', `This file is a program, but its name says it is a .${ext} file. That is how programs are slipped past people and filters.`, 'Find out where it came from. Delete it if nobody can say.');
    if (picture && hasPlace(b)) say('photo-location', 'low', 'This photo carries the exact place where it was taken. Everyone who can download it can read that place.', 'Save the photo without location data before you publish it.');
  });
  part(() => { // data and dumps
    if (at(b, 0, 'SQLite format 3\0')) {
      const t = b.toString('latin1'), people = [...t.matchAll(/CREATE TABLE[^(\0]{1,120}\(([^\0]{1,4000})/gi)].some((m) => /\b\w*(?:passw(?:or)?d|pwd|pass_?hash|ssn|iban|card_?number|birth|email|e_mail|phone)\w*\b/i.test(m[1]));
      if (people && (/\$2[aby]\$\d\d\$[./A-Za-z0-9]{50}|\$argon2(?:id|i|d)\$|pbkdf2_sha(?:1|256|512)\$|\$scrypt\$/.test(t) || new Set(t.match(/[\w.+-]{2,40}@[\w-]{2,40}\.[a-z]{2,10}/g)).size >= 3)) say('data-in-project', 'high', 'This is a database with real accounts in it: names, addresses or passwords of people. Everyone who can read the project can open it.', 'Remove it from the project and its history, and have the passwords in it changed.');
    } else if (at(b, 0, 'PGDMP') || (at(b, 0, 'TAPE') && b.includes(Buffer.from('Microsoft SQL Server', 'utf16le')))) say('data-in-project', 'medium', 'This is a backup of a whole database. Everyone who can read the project can load it and read what is in it.', 'Keep backups outside the project, encrypted, and remove this one from its history.');
    const core = (at(b, 0, '\x7fELF') && b.length > 18 && (b[5] === 2 ? b.readUInt16BE(16) : b.readUInt16LE(16)) === 4) || ([0xcffaedfe, 0xcefaedfe].includes(b.length > 16 && b.readUInt32BE(0)) && b.readUInt32LE(12) === 4);
    if (core || at(b, 0, 'MDMP\x93\xa7') || at(b, 0, 'PAGEDU') || at(b, 0, 'JAVA PROFILE 1.')) say('memory-dump', 'high', 'This is a copy of a program’s memory. It holds the passwords, keys and personal data the program was working with at that moment.', 'Delete it here and from the history, and change passwords and keys the program used.');
    const recording = [0xd4c3b2a1, 0xa1b2c3d4, 0x4d3cb2a1, 0xa1b23c4d, 0x0a0d0d0a].includes(b.length > 24 && b.readUInt32BE(0)) ? b.toString('latin1') : '';
    if (/\bAuthorization: (?:Basic|Bearer) [\w+/=.-]{8}|\r\nCookie: [^\r\n]{0,400}(?:sess|auth|token|sid)\w*=|(?:^|[\r\n\0-\x1f])PASS \S{3,}\r\n|[?&\n](?:password|passwd|pwd)=[^&\s]{3}/i.test(recording)) say('memory-dump', 'high', 'This recording of network traffic has log-ons in it that can be read. Whoever has the file can use them.', 'Delete it here and from the history, and change the passwords that were used.');
  });
  part(() => { // saved Python objects and models, and keys inside compiled files
    const saved = list.length ? list.filter((e) => /\.pkl$/.test(e.name)).map((e) => e.data) : (b[0] === 0x80 && b[1] <= 5) || /^(?:pkl|pickle|p|joblib|pt|pth|ckpt|sav|npy)$/.test(ext) ? [() => b] : [];
    if (saved.some((d) => { try { return callsSystem(d()); } catch { return false; } })) say('saved-object-runs-code', 'critical', 'Loading this saved object calls functions of the system, such as starting a program. It is not just data: whoever made the file decides what happens.', 'Do not load it. Get the model from its maker again in the safetensors format, or as plain data.');
    const layers = list.length ? list.filter((e) => /^config\.json$/.test(e.name)).map((e) => e.data().toString('utf8')).join() : at(b, 0, '\x89HDF') ? b.toString('latin1') : '';
    if (/"class_name":\s*"Lambda"/.test(layers)) say('saved-object-runs-code', 'medium', 'This saved model contains a piece of program code (a Lambda layer) that runs when the model is loaded or used.', 'Load it with safe_mode on, or build the model again without the Lambda layer.');
    if (text || CRYPTO.test(base)) return; // text is read by the other tools
    const holds = (d) => { const t = d.toString('latin1'); return LIVE_KEY.test(t) || (at(d, 0, 'MZ') && LIVE_KEY.test(t.replace(/([\x20-\x7e])\0/g, '$1'))); };
    if (list.length ? list.some((e) => { if (/(?:^|\/)test(?:s|ing)?\//.test(e.name)) return false; const d = e.data(); return d.subarray(0, 8192).includes(0) && holds(d); }) : holds(unpacked)) say('hardcoded-secret', 'high', 'A working key or password is built into this compiled file. Anyone who has the file can take it out with a simple search.', 'Withdraw that key, and let the program get its key from a server or the system’s key store.');
  });
  return out;
}

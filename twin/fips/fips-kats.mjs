// LOCAL TWIN — NOT A NIST ISSUANCE.
// Known-answer-test vectors for the FIPS 140-3 self-test twin.
// Classical vectors are transcribed from their public standards documents
// (each entry names its source). Post-quantum KATs are NOT transcribed:
// they are extracted at load time from the pinned ACVP-Server gen-val
// files by extractPqKats(), with tgId/tcId recorded, so every value is
// reproducible from files on disk.
import fs from 'node:fs';
import path from 'node:path';
import { gateReason } from '../acvp/acvp-lib.mjs';

export const MARKER = 'LOCAL TWIN — NOT A NIST ISSUANCE. Local reconstruction of FIPS 140-3 self-tests; no CMVP validation is claimed or implied.';

// ChaCha20-Poly1305 plaintext of RFC 8439 App. A.5, assembled byte-exactly
// (the two curly quotes are UTF-8 e2 80 9c / e2 80 9d in the RFC dump).
const CHACHA_PT = Buffer.concat([
  Buffer.from('Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as /', 'utf8'),
  Buffer.from([0xe2, 0x80, 0x9c]),
  Buffer.from('work in progress./', 'utf8'),
  Buffer.from([0xe2, 0x80, 0x9d]),
]);

export const CLASSICAL_KATS = [
  {
    id: 'SHA-256/1', algorithm: 'SHA-256', source: 'FIPS 180-4 example (one-block)',
    run: (c) => c.createHash('sha256').update('abc').digest('hex').toUpperCase(),
    expected: 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD',
  },
  {
    id: 'SHA-256/2', algorithm: 'SHA-256', source: 'FIPS 180-4 example (two-block, 448-bit message)',
    run: (c) => c.createHash('sha256').update('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq').digest('hex').toUpperCase(),
    expected: '248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1',
  },
  {
    id: 'HMAC-SHA-256/1', algorithm: 'HMAC-SHA-256', source: 'RFC 4231 Test Case 1',
    run: (c) => c.createHmac('sha256', Buffer.alloc(20, 0x0b)).update('Hi There').digest('hex').toUpperCase(),
    expected: 'B0344C61D8DB38535CA8AFCEAF0BF12B881DC200C9833DA726E9376C2E32CFF7',
  },
  {
    id: 'HMAC-SHA-256/2', algorithm: 'HMAC-SHA-256', source: 'RFC 4231 Test Case 2',
    run: (c) => c.createHmac('sha256', Buffer.from('Jefe')).update('what do ya want for nothing?').digest('hex').toUpperCase(),
    expected: '5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843',
  },
  {
    id: 'HKDF-SHA-256/1', algorithm: 'HKDF (SHA-256)', source: 'RFC 5869 Test Case 1',
    run: (c) => Buffer.from(c.hkdfSync('sha256', Buffer.alloc(22, 0x0b), Buffer.from('000102030405060708090A0B0C', 'hex'), Buffer.from('F0F1F2F3F4F5F6F7F8F9', 'hex'), 42)).toString('hex').toUpperCase(),
    expected: '3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865',
  },
  {
    id: 'ChaCha20-Poly1305/1', algorithm: 'ChaCha20-Poly1305 AEAD', source: 'RFC 8439 Appendix A.5 (fetched from rfc-editor.org 2026-10-28; encrypt direction compared byte-exact, tag included)',
    run: (c) => {
      const key = Buffer.from('1C9240A5EB55D38AF333888604F6B5F0473917C1402B80099DCA5CBC207075C0', 'hex');
      const nonce = Buffer.from('000000000102030405060708', 'hex');
      const aad = Buffer.from('F33388860000000000004E91', 'hex');
      const cipher = c.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
      cipher.setAAD(aad);
      const ct = Buffer.concat([cipher.update(CHACHA_PT), cipher.final()]);
      return (ct.toString('hex') + ':' + cipher.getAuthTag().toString('hex')).toUpperCase();
    },
    expected: ('64A0861575861AF460F062C79BE643BD5E805CFD345CF389F108670AC76C8CB2' +
      '4C6CFC18755D43EEA09EE94E382D26B0BDB7B73C321B0100D4F03B7F355894CF' +
      '332F830E710B97CE98C8A84ABD0B948114AD176E008D33BD60F982B1FF37C855' +
      '9797A06EF4F0EF61C186324E2B3506383606907B6A7C02B0F9F6157B53C867E4' +
      'B9166C767B804D46A59B5216CDE7A4E99040C5A40433225EE282A1B0A06C523E' +
      'AF4534D7F83FA1155B0047718CBC546A0D072B04B3564EEA1B422273F548271A' +
      '0BB2316053FA76991955EBD63159434ECEBB4E466DAE5A1073A6727627097A10' +
      '49E617D91D361094FA68F0FF77987130305BEABA2EDA04DF997B714D6C6F2C29' +
      'A6AD5CB4022B02709B' + ':' + 'EEAD9D67890CBB22392336FEA1851F38'),
  },
];

// X25519 / Ed25519 KATs need key construction; they live in the battery as
// structured entries (RFC 7748 Alice/Bob; RFC 8032 TEST 1 — transcribed
// values, each independently anchored: public keys are checked against the
// private seeds, so a transcription slip cannot pass silently).
export const X25519_KAT = {
  source: 'RFC 7748 §6.1 (Curve25519 Diffie-Hellman example; transcribed from rfc-editor.org text fetched 2026-10-28)',
  alicePriv: '77076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C2A',
  alicePub: '8520F0098930A754748B7DDCB43EF75A0DBF3A0D26381AF4EBA4A98EAA9B4E6A',
  bobPriv: '5DAB087E624A8A4B79E17F8B83800EE66F3BB1292618B6FD1C2F8B27FF88E0EB',
  bobPub: 'DE9EDB7D7B7DC1B4D35B61C2ECE435373F8343C85B78674DADFC7E146F882B4F',
  shared: '4A5D9D5BA4CE2DE1728E3BF480350F25E07E21C947D19E3376F09B3C1E161742',
};
export const ED25519_KAT = {
  source: 'RFC 8032 §7.1 TEST 1 (empty message)',
  seed: '9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60',
  pk: 'D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A',
  msg: '',
  sig: 'E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E065224901555FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B',
};

// PQ KATs extracted from the pinned gen-val tree (never hand-copied).
export function extractPqKats(genvalDir) {
  const read = (d) => JSON.parse(fs.readFileSync(path.join(genvalDir, d, 'internalProjection.json'), 'utf8'));
  const kemKg = read('ML-KEM-keyGen-FIPS203');
  const kemEd = read('ML-KEM-encapDecap-FIPS203');
  const dsaKg = read('ML-DSA-keyGen-FIPS204');
  const dsaSv = read('ML-DSA-sigVer-FIPS204');
  const gKem = kemKg.testGroups.find(g => g.parameterSet === 'ML-KEM-768');
  const tKem = gKem.tests[0];
  const gDec = kemEd.testGroups.find(g => g.parameterSet === 'ML-KEM-768' && g.function === 'decapsulation');
  const tDec = gDec.tests[0];
  const gDsa = dsaKg.testGroups.find(g => g.parameterSet === 'ML-DSA-65');
  const tDsa = gDsa.tests[0];
  // sigVer KAT: the ONLY gradeable ML-DSA-65 sigVer case in the whole tree
  // (grader's own gateReason applied) is tg3/tc39 — and it is a NEGATIVE
  // case: expected verdict testPassed=false. A CAST that checks a verdict
  // is a verdict check either way; the expected value is recorded and the
  // battery compares for equality, never assumed true.
  let svKat = null;
  for (const g of dsaSv.testGroups) {
    if (g.parameterSet !== 'ML-DSA-65') continue;
    const t = g.tests.find(t => gateReason(g, t) === null);
    if (t) { svKat = { tgId: g.tgId, tcId: t.tcId, pk: t.pk, message: t.message, signature: t.signature, testPassed: t.testPassed }; break; }
  }
  return {
    source: 'usnistgov/ACVP-Server @ 975de31 gen-val internalProjection (extracted at runtime)',
    mlKem768KeyGen: { tgId: gKem.tgId, tcId: tKem.tcId, d: tKem.d, z: tKem.z, ek: tKem.ek },
    mlKem768Decaps: { tgId: gDec.tgId, tcId: tDec.tcId, dk: tDec.dk, c: tDec.c, k: tDec.k },
    mlDsa65KeyGen: { tgId: gDsa.tgId, tcId: tDsa.tcId, seed: tDsa.seed, pk: tDsa.pk },
    mlDsa65SigVer: svKat,
  };
}

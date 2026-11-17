// Recovery secret: 256 random bits shown ONCE as 24 words.
//
// Structure is BIP-39-shaped (256-bit entropy + 8-bit SHA-256 checksum = 264 bits = 24 x 11-bit
// indices), but the wordlist is NOT the BIP-39 English list: no vetted list was available offline
// (no downloads permitted), and reproducing BIP-39 from memory risks a silently wrong list. This
// "armor-cvcv-v1" list is generated deterministically below: 2048 distinct 4-letter
// consonant-vowel-consonant-vowel words. Side benefit: an Armor recovery phrase cannot be confused
// with (or imported as) a cryptocurrency wallet seed. A usability review of the list is still open.
//
// Input handling: NFKD normalisation, lower-case, any whitespace/punctuation as separator. The
// 8-bit checksum catches a mistyped word before the expensive Argon2id run with probability
// 255/256; a missed typo simply fails to open the wrap (no security impact).
import crypto from 'node:crypto';

const C1 = 'bdfghjklmnprstvz'; // 16
const V = 'aeio'; // 4
const C2 = 'bdgklmnr'; // 8
export const WORDLIST_ID = 'armor-cvcv-v1';
export const WORDLIST = Object.freeze((() => {
  const out = [];
  for (const a of C1) for (const b of V) for (const c of C2) for (const d of V) out.push(a + b + c + d);
  return out;
})());
const INDEX = new Map(WORDLIST.map((w, i) => [w, i]));
if (WORDLIST.length !== 2048 || INDEX.size !== 2048) throw Error('wordlist invariant');

export function wordlistDigest() { return crypto.createHash('sha256').update(WORDLIST.join('\n')).digest('hex'); }

export function entropyToWords(entropy) {
  if (!Buffer.isBuffer(entropy) || entropy.length !== 32) throw Error('recovery entropy must be 32 bytes');
  const check = crypto.createHash('sha256').update(entropy).digest()[0];
  let bits = 0n;
  for (const b of entropy) bits = (bits << 8n) | BigInt(b);
  bits = (bits << 8n) | BigInt(check);
  const words = [];
  for (let i = 23; i >= 0; i -= 1) words.push(WORDLIST[Number((bits >> BigInt(i * 11)) & 2047n)]);
  return words;
}

export function normaliseWords(input) {
  const s = (Array.isArray(input) ? input.join(' ') : String(input ?? '')).normalize('NFKD').toLowerCase();
  return s.split(/[^a-z]+/).filter(Boolean);
}

/** Returns the 32-byte entropy, or throws a precise, non-secret reason. */
export function wordsToEntropy(input) {
  const words = normaliseWords(input);
  if (words.length !== 24) throw Error(`recovery-words-count: expected 24 words, got ${words.length}`);
  let bits = 0n;
  words.forEach((w, i) => {
    const idx = INDEX.get(w);
    if (idx === undefined) throw Error(`recovery-words-unknown: word ${i + 1} is not in the ${WORDLIST_ID} list`);
    bits = (bits << 11n) | BigInt(idx);
  });
  const check = Number(bits & 255n);
  bits >>= 8n;
  const entropy = Buffer.alloc(32);
  for (let i = 31; i >= 0; i -= 1) { entropy[i] = Number(bits & 255n); bits >>= 8n; }
  if (crypto.createHash('sha256').update(entropy).digest()[0] !== check) throw Error('recovery-words-checksum: the words do not form a valid recovery phrase (typo?)');
  return entropy;
}

export function newRecoverySecret() {
  const entropy = crypto.randomBytes(32);
  return { entropy, words: entropyToWords(entropy) };
}

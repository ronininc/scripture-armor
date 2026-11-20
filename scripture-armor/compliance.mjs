// Scripture Armor — CVSS + compliance mapping (engagement-layer order 3, 2026-11-19).
//
// Every PROVEN/SHIELDED finding carries a CVSS v3.1 vector + base score and a
// mapping to the standard frameworks (PCI DSS, HIPAA, SOC 2, NIST 800-53) —
// which controls the finding touches. The mapping ships in the report and the
// record's technical layer; the plain layer says what the score means in words.

// ---- CVSS v3.1 base score (official metric weights + roundup) --------------
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
export function parseCvssVector(vec) {
  const out = {};
  for (const part of String(vec || '').split('/')) {
    const [k, v] = part.split(':');
    if (k && v) out[k] = v;
  }
  return out;
}
// Official CVSS 3.1 roundup: smallest 1-decimal value >= x (to avoid FP drift).
function roundup(x) { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; }
export function cvssRating(score) {
  if (score <= 0) return 'None';
  if (score < 4) return 'Low';
  if (score < 7) return 'Medium';
  if (score < 9) return 'High';
  return 'Critical';
}
/** Compute the CVSS v3.1 base score from a vector string. Returns {score, rating, metrics}. */
export function cvssBaseScore(vec) {
  const m = parseCvssVector(vec);
  const scope = m.S === 'C' ? 'C' : 'U';
  const av = W.AV[m.AV], ac = W.AC[m.AC], ui = W.UI[m.UI], pr = W.PR[scope][m.PR];
  const c = W.CIA[m.C], i = W.CIA[m.I], a = W.CIA[m.A];
  if ([av, ac, ui, pr, c, i, a].some((x) => x === undefined)) throw new Error('invalid CVSS vector: ' + vec);
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'C' ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const expl = 8.22 * av * ac * pr * ui;
  let score;
  if (impact <= 0) score = 0;
  else score = roundup(Math.min((scope === 'C' ? 1.08 : 1) * (impact + expl), 10));
  return { score, rating: cvssRating(score), metrics: { ...m, S: scope } };
}

// ---- default vectors per finding class (explicit vector always wins) -------
const CLASS_VECTORS = {
  injection: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', // rce/sqli/lfi -> code/data exec
  xss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
  redirect: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N',
  cors: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  headers: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N',
  misconfig: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
  exposure: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  auth: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
  crypto: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
};
export function defaultVectorFor(cls) {
  const k = String(cls || '').toLowerCase();
  for (const key of Object.keys(CLASS_VECTORS)) if (k.indexOf(key) >= 0) return CLASS_VECTORS[key];
  return CLASS_VECTORS.exposure;
}

// ---- compliance control mapping (which controls a class touches) -----------
const MAP = {
  injection: { pci: ['6.2.4', '6.5.1'], hipaa: ['164.312(c)(1)'], soc2: ['CC7.1', 'CC8.1'], nist: ['SI-10', 'SI-3'] },
  xss: { pci: ['6.5.7'], hipaa: ['164.312(c)(1)'], soc2: ['CC7.1'], nist: ['SI-10'] },
  auth: { pci: ['8.2', '8.3'], hipaa: ['164.312(a)(1)', '164.312(d)'], soc2: ['CC6.1'], nist: ['AC-3', 'AC-6', 'IA-2'] },
  crypto: { pci: ['4.2.1'], hipaa: ['164.312(e)(1)'], soc2: ['CC6.7'], nist: ['SC-8', 'SC-13'] },
  exposure: { pci: ['3.5', '7.1'], hipaa: ['164.312(a)(2)(iv)', '164.312(e)(1)'], soc2: ['CC6.1'], nist: ['SC-28', 'AC-21'] },
  misconfig: { pci: ['2.2'], hipaa: ['164.308(a)(1)'], soc2: ['CC7.1'], nist: ['CM-6', 'CM-7'] },
  headers: { pci: ['6.4.1'], hipaa: ['164.312(c)(1)'], soc2: ['CC7.1'], nist: ['CM-6'] },
  cors: { pci: ['1.3'], hipaa: ['164.312(e)(1)'], soc2: ['CC6.6'], nist: ['AC-4', 'SC-7'] },
  redirect: { pci: ['6.5.8'], hipaa: ['164.312(c)(1)'], soc2: ['CC7.1'], nist: ['SI-10'] },
};
// Every class also touches the vuln-management baseline.
const BASELINE = { pci: ['11.3'], hipaa: ['164.308(a)(8)'], soc2: ['CC4.1'], nist: ['RA-5'] };
export function complianceMapping(cls) {
  const k = String(cls || '').toLowerCase();
  let hit = null;
  for (const key of Object.keys(MAP)) if (k.indexOf(key) >= 0) { hit = MAP[key]; break; }
  if (!hit) hit = MAP.exposure;
  const merge = (f) => [...new Set([...(hit[f] || []), ...BASELINE[f]])];
  return { 'PCI DSS': merge('pci'), 'HIPAA': merge('hipaa'), 'SOC 2': merge('soc2'), 'NIST 800-53': merge('nist') };
}

function ratingPlain(rating, score) {
  return ({
    Critical: 'Critical (' + score + '/10): treat as urgent — exploitable for serious impact.',
    High: 'High (' + score + '/10): important — fix promptly.',
    Medium: 'Medium (' + score + '/10): fix in the normal cycle.',
    Low: 'Low (' + score + '/10): minor; fix when convenient.',
    None: 'None (0/10): informational.',
  })[rating] || (rating + ' (' + score + '/10)');
}

/**
 * Score a finding and attach CVSS + compliance. Uses f.cvssVector if present,
 * else a default vector for its class. Returns an object merged onto the
 * finding (non-mutating): { cvss:{vector,score,rating}, compliance, plain }.
 */
export function scoreAndMap(f = {}) {
  const cls = f.class || f.cat || 'exposure';
  const vector = f.cvssVector || defaultVectorFor(cls);
  const { score, rating, metrics } = cvssBaseScore(vector);
  const compliance = complianceMapping(cls);
  const touched = Object.entries(compliance).map(([k, v]) => k + ' ' + v.join(', ')).join('; ');
  return {
    cvss: { vector, score, rating, metrics, vectorIsDefault: !f.cvssVector },
    compliance,
    plain: ratingPlain(rating, score) + ' Touches: ' + touched + '.',
  };
}

import test from 'node:test';
import assert from 'node:assert/strict';
import { cvssBaseScore, cvssRating, complianceMapping, defaultVectorFor, scoreAndMap } from '../compliance.mjs';

test('CVSS v3.1 reference scores', () => {
  assert.equal(cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').score, 9.8);
  assert.equal(cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N').score, 0.0);
  assert.equal(cvssBaseScore('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H').score, 7.8);
  assert.equal(cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N').score, 7.5);
  assert.equal(cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N').score, 6.1); // scope-changed XSS
});
test('ratings', () => {
  assert.equal(cvssRating(9.8), 'Critical'); assert.equal(cvssRating(7.5), 'High');
  assert.equal(cvssRating(6.1), 'Medium'); assert.equal(cvssRating(3.1), 'Low'); assert.equal(cvssRating(0), 'None');
});
test('invalid vector throws', () => {
  assert.throws(() => cvssBaseScore('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), /invalid CVSS/);
});
test('compliance mapping: injection touches the right controls + baseline', () => {
  const m = complianceMapping('injection');
  assert.ok(m['PCI DSS'].includes('6.5.1')); assert.ok(m['NIST 800-53'].includes('SI-10'));
  assert.ok(m['PCI DSS'].includes('11.3')); // vuln-mgmt baseline merged
  assert.ok(m['NIST 800-53'].includes('RA-5'));
});
test('compliance mapping: crypto/auth/exposure distinct', () => {
  assert.ok(complianceMapping('crypto')['NIST 800-53'].includes('SC-8'));
  assert.ok(complianceMapping('auth')['NIST 800-53'].includes('IA-2'));
  assert.ok(complianceMapping('exposure')['NIST 800-53'].includes('SC-28'));
});
test('defaultVectorFor by class', () => {
  assert.match(defaultVectorFor('injection'), /C:H\/I:H\/A:H/);
  assert.match(defaultVectorFor('php-shell:upload-progress'), /CVSS:3\.1/); // falls through to exposure default
});
test('scoreAndMap: attaches cvss + compliance + plain, flags default vector', () => {
  const s = scoreAndMap({ class: 'injection', title: 'php-shell' });
  assert.equal(s.cvss.score, 9.8); assert.equal(s.cvss.rating, 'Critical'); assert.equal(s.cvss.vectorIsDefault, true);
  assert.ok(s.compliance['PCI DSS'].length); assert.match(s.plain, /Critical \(9\.8\/10\)/); assert.match(s.plain, /Touches:/);
  const e = scoreAndMap({ class: 'exposure', cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' });
  assert.equal(e.cvss.score, 7.5); assert.equal(e.cvss.vectorIsDefault, false);
});

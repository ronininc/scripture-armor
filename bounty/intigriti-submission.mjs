// One Intigriti-shaped submission file per finding.
// It fills the form fields a researcher pastes into the Intigriti submit page:
// Title, Asset, Severity, Description, Steps to Reproduce, Impact, Evidence and
// Suggested fix. A scanning flag is not proof, so missing human proof stays a
// clear "To do" marker and the file says DRAFT at the top. Armor never submits.

const clip = (s, n = 600) => {
  const t = String(s ?? '').replace(/\r/g, '').trim();
  return t.length > n ? `${t.slice(0, n - 1)}...` : t;
};

const band = (score) => (score >= 9 ? 'Critical' : score >= 7 ? 'High' : score >= 4 ? 'Medium' : score > 0 ? 'Low' : 'Info');

export function renderIntigritiSubmission(report, { target = null, program = null, username = null, generatedAt = new Date().toISOString() } = {}) {
  const r = report || {};
  const assetHost = target ? String(target).replace(/^https?:\/\//i, '').replace(/\/.*$/, '') : (r.proof?.asset || '_To do: the in-scope asset_');
  const lines = [];
  lines.push(`# ${r.title || 'Finding'}`);
  lines.push('');
  lines.push(`> **DRAFT - do not submit yet.** ${r.blocked?.[0] || 'A person must reproduce this and write the proof steps before submitting.'}`);
  for (const w of r.warnings || []) lines.push(`> ${w}`);
  lines.push('');
  lines.push('## Intigriti form fields');
  lines.push('');
  lines.push(`- **Title:** ${r.title || ''}`);
  lines.push(`- **Program:** ${program || r.program || ''}`);
  lines.push(`- **Asset:** ${assetHost}`);
  lines.push(`- **Endpoint:** ${target || r.proof?.endpoint || '_To do: exact URL or component_'}`);
  lines.push(`- **Severity:** ${band(Number(r.score) || 0)} ${Number(r.score) ? `(${Number(r.score).toFixed(1)}, CVSS:3.1/${r.vector})` : ''}`.trim());
  lines.push(`- **Type:** ${r.type || ''}${r.cwe ? ` (${r.cwe})` : ''}`);
  if (username) lines.push(`- **Researcher handle used in the request header:** ${username}`);
  lines.push(`- **Report ID:** \`${r.id || ''}\``);
  lines.push(`- **Generated:** ${generatedAt}`);
  lines.push('');
  lines.push('## Description');
  lines.push('');
  lines.push(clip(r.how || 'See the finding notes below.', 1200));
  lines.push('');
  lines.push('## Steps to reproduce');
  lines.push('');
  const steps = r.proof?.steps || [];
  if (steps.length) {
    steps.forEach((s, i) => lines.push(`${i + 1}. ${s}`));
  } else {
    lines.push('1. _To do: write the exact request or page action you tested, using only your own account._');
    lines.push('2. _To do: write what the server or page returned and why that proves the flaw._');
  }
  lines.push('');
  lines.push('## Impact');
  lines.push('');
  lines.push(r.proof?.impact || '_To do: say who is harmed and what they lose or can do._');
  lines.push('');
  lines.push('## Evidence');
  lines.push('');
  if (r.proof?.observed) lines.push(clip(r.proof.observed, 1500));
  else lines.push('_To do: add response snippets, screenshots or text evidence inline. Intigriti staff may not open attachments._');
  lines.push('');
  lines.push('Where the static scan flagged it:');
  lines.push('');
  for (const loc of r.locations || []) lines.push(`- \`${loc}\``);
  lines.push('');
  if (r.detail) lines.push(`Scanner note: ${clip(r.detail, 1200)}`);
  lines.push('');
  lines.push('## Suggested fix');
  lines.push('');
  lines.push(r.fix || '_To do: short fix for the affected code._');
  lines.push('');
  lines.push('## Use of AI');
  lines.push('');
  lines.push(`Scripture Armor, an automated code reader with AI help, pointed out this location and drafted parts of this text.${r.proof ? ' I reproduced the issue, checked the details and wrote the proof myself.' : ' No proof yet: a person must reproduce it first.'}`);
  lines.push('');
  return lines.join('\n');
}

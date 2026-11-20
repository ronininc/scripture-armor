// Scripture Armor — PURGE unit 6: governed template slots.
//
// Legal-doc-kit style: FIXED template text with MARKED fill-in fields ONLY,
// filled from the ledger. No free-text generation, no model-authored legal
// argument — the body is fixed; only the marked {{slots}} are substituted.
//
// NOT LEGAL ADVICE. A TEMPLATE_NOT_REVIEWED marker ships in the build until the
// owner's one-time lawyer review clears the set. While the marker stands, every
// generated document is watermarked DRAFT and is NOT send-ready. The build does
// not wait for the review; the SENDING of R3+ documents (unit 5) does.

export const TEMPLATES_SCHEMA = 'scripture-armor.purge-templates/1';
export const TEMPLATE_IDS = Object.freeze(['cease-and-desist', 'statutory-notice', 'regulator-complaint', 'fcra-disclosure', 'fcra-dispute']);

// Fixed bodies. {{slot}} markers are the ONLY substitution points.
const TEMPLATES = Object.freeze({
  'cease-and-desist': { title: 'Cease and Desist — Data Removal', rung: 'R3', slots: ['date', 'brokerName', 'customerName', 'recordRef', 'deadlineDate', 'provenanceArg'], optional: ['provenanceArg'],
    body: `{{date}}

To: {{brokerName}}

RE: Demand to cease processing and remove the personal information of {{customerName}} ({{recordRef}}).

I previously submitted an opt-out / deletion request that your organization has not honored. I now demand that you cease all processing, display, sale, and licensing of my personal information and remove it from your services and any affiliated properties by {{deadlineDate}}.

{{provenanceArg}}

This is a formal demand. Confirm removal in writing. A copy of this correspondence and all prior requests is retained as evidence.

{{customerName}}` },

  'statutory-notice': { title: 'Statutory Notice of Intent', rung: 'R4', slots: ['date', 'brokerName', 'customerName', 'customerState', 'statute', 'deadlineDate', 'recordRef'],
    body: `{{date}}

To: {{brokerName}}

NOTICE OF INTENT under {{statute}} ({{customerState}}).

{{customerName}} has exercised the right to deletion of personal information ({{recordRef}}). Your organization has not complied. This is formal notice of intent to pursue the remedies available under {{statute}} if removal is not confirmed by {{deadlineDate}}.

A complete chronology and sealed evidence bundle accompany this notice.

{{customerName}}` },

  'regulator-complaint': { title: 'Regulator Complaint Packet', rung: 'R4', slots: ['date', 'regulator', 'brokerName', 'customerName', 'customerState', 'statute', 'recordRef', 'evidenceBundleId'],
    body: `{{date}}

To: {{regulator}}

COMPLAINT against {{brokerName}}.

Complainant: {{customerName}} ({{customerState}}). {{brokerName}} failed to honor a lawful deletion request under {{statute}} for {{recordRef}}. The attached sealed evidence bundle ({{evidenceBundleId}}) documents the request, the response (or absence), and the chronology.

Requested action: enforcement of the complainant's deletion right and any penalties available.

{{customerName}}` },

  'fcra-disclosure': { title: 'FCRA File Disclosure Request', rung: 'R3', slots: ['date', 'brokerName', 'customerName', 'recordRef'],
    body: `{{date}}

To: {{brokerName}}

Request for file disclosure under the Fair Credit Reporting Act (FCRA), 15 U.S.C. 1681g.

{{customerName}} requests full disclosure of all information in your files associated with {{recordRef}}, including sources and recipients.

{{customerName}}` },

  'fcra-dispute': { title: 'FCRA Dispute', rung: 'R4', slots: ['date', 'brokerName', 'customerName', 'recordRef', 'disputedItem'],
    body: `{{date}}

To: {{brokerName}}

Dispute under the Fair Credit Reporting Act (FCRA), 15 U.S.C. 1681i.

{{customerName}} disputes the following information associated with {{recordRef}} as inaccurate and/or impermissibly retained: {{disputedItem}}. Investigate, correct or delete, and provide written results.

{{customerName}}` },
});

export function templateMeta(id) { const t = TEMPLATES[id]; return t ? { id, title: t.title, rung: t.rung, slots: [...t.slots] } : null; }

/** Render a template: substitute ONLY the marked {{slots}}; the fixed text is never altered. */
export function renderTemplate(id, fills = {}) {
  const t = TEMPLATES[id];
  if (!t) throw new Error('unknown template: ' + id);
  const optional = new Set(t.optional || []);
  const missing = [];
  let body = t.body.replace(/\{\{(\w+)\}\}/g, (_, slot) => {
    if (fills[slot] == null || String(fills[slot]) === '') {
      if (optional.has(slot)) return '';            // optional + empty: render nothing, not MISSING
      missing.push(slot); return '[MISSING: ' + slot + ']';
    }
    return String(fills[slot]);
  });
  body = body.replace(/\n{3,}/g, '\n\n');             // collapse blank lines left by an empty optional slot
  return { id, title: t.title, rung: t.rung, body, missing };
}

/**
 * The template set, with the review gate. Ships TEMPLATE_NOT_REVIEWED=true:
 * documents are watermarked DRAFT and never send-ready until markReviewed().
 */
export function createTemplateSet({ reviewed = false } = {}) {
  let state = { reviewed: Boolean(reviewed), reviewedBy: null, reviewedAt: null };
  return Object.freeze({
    schema: TEMPLATES_SCHEMA,
    get TEMPLATE_NOT_REVIEWED() { return !state.reviewed; },
    /** The owner's one-time lawyer-review clearance (owner action; the agent never sets this on its own). */
    markReviewed({ by, at = Math.floor(Date.now() / 1000) } = {}) {
      if (!by) throw new Error('review refused: a reviewer (by) is required — this is the owner one-time lawyer review');
      state = { reviewed: true, reviewedBy: String(by), reviewedAt: Number(at) };
      return { reviewed: true, reviewedBy: state.reviewedBy, reviewedAt: state.reviewedAt };
    },
    /**
     * Generate a document. While TEMPLATE_NOT_REVIEWED, it is watermarked DRAFT
     * and sendReady=false. A document with MISSING slots is never send-ready.
     */
    generate(id, fills = {}) {
      const r = renderTemplate(id, fills);
      const draft = !state.reviewed;
      const sendReady = !draft && r.missing.length === 0;
      return {
        schema: TEMPLATES_SCHEMA, id: r.id, title: r.title, rung: r.rung,
        watermark: draft ? 'DRAFT — TEMPLATE_NOT_REVIEWED (not legal advice; pending owner lawyer review)' : null,
        body: draft ? 'DRAFT — NOT FOR SENDING\n\n' + r.body : r.body,
        missing: r.missing, reviewed: state.reviewed, sendReady,
      };
    },
    /** Two-layer record. */
    record() {
      return {
        plain: 'Template set: ' + TEMPLATE_IDS.length + ' governed templates (fixed text, marked fill-ins only). ' + (state.reviewed ? 'Reviewed by ' + state.reviewedBy + ' — documents can be sent at the right rung.' : 'TEMPLATE_NOT_REVIEWED — every generated document is a watermarked DRAFT and will not be sent until your lawyer review clears the set.'),
        technical: { schema: TEMPLATES_SCHEMA, templates: TEMPLATE_IDS, reviewed: state.reviewed, reviewedBy: state.reviewedBy, reviewedAt: state.reviewedAt },
      };
    },
  });
}

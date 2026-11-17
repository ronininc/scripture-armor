// Dashboard routes for incidents. Mounted by dashboard.mjs AFTER its session
// gate (hasDashboardSession), so every route needs the owner's dashboard
// session; POSTs additionally pass the dashboard's same-origin + single-flight
// checks. The dashboard has NO mail transport: support reports confirmed here
// are saved as local offline drafts only.
import fs from 'node:fs';
import path from 'node:path';
import { openIncidentStore, incidentsDir } from './store.mjs';
import { collectIncidents } from './sources.mjs';
import { createExportSession, createSupportReporter, configuredSupportRecipient } from './export.mjs';

export function createIncidentApi({ identityDir, transport = null }) {
  let store = null, session = null, reporter = null;
  const ensure = () => {
    if (!store) {
      store = openIncidentStore(identityDir);
      session = createExportSession({ identityDir, store });
      reporter = createSupportReporter({ identityDir, transport });
    }
  };

  async function handle(req, res, url, { json, body }) {
    try { ensure(); } catch (e) { return json(res, 503, { ok: false, error: `incident store unavailable: ${e.message}` }); }
    const p = url.pathname;
    if (req.method === 'GET' && p === '/api/incidents') {
      const limit = Math.min(200, Number(url.searchParams.get('limit')) || 100);
      return json(res, 200, { ok: true, state: store.state(), incidents: store.list({ limit }), supportRecipientConfigured: configuredSupportRecipient(identityDir) });
    }
    if (req.method !== 'POST') return json(res, 404, { ok: false, error: 'not found' });
    const input = await body(req);
    if (p === '/api/incidents/collect') return json(res, 200, { ok: true, report: collectIncidents({ identityDir, store }), state: store.state() });
    if (p === '/api/incidents/export/preview') {
      try {
        const ids = Array.isArray(input.ids) ? input.ids.filter((x) => typeof x === 'string').slice(0, 500) : null;
        return json(res, 200, { ok: true, preview: session.preview({ ids, format: input.format === 'json' ? 'json' : 'markdown' }) });
      } catch (e) { return json(res, 400, { ok: false, error: e.message }); }
    }
    if (p === '/api/incidents/export/save') {
      const r = session.save({ previewId: String(input.previewId || ''), sha256: String(input.sha256 || ''), confirm: input.confirm });
      return json(res, r.saved ? 200 : 409, { ok: r.saved, ...r });
    }
    if (p === '/api/incidents/export/cancel') return json(res, 200, { ok: true, ...session.cancel(String(input.previewId || '')) });
    if (p === '/api/incidents/support/draft') {
      // Only a saved export from this installation's exports directory may be attached.
      const name = String(input.filename || '');
      if (!name || name !== path.basename(name) || !/^armor-incidents-[A-Za-z0-9TZ-]+\.(md|json)$/.test(name)) return json(res, 400, { ok: false, error: 'choose a saved incident export' });
      const file = path.join(incidentsDir(identityDir), 'exports', name);
      if (!fs.existsSync(file)) return json(res, 404, { ok: false, error: 'export not found' });
      try {
        return json(res, 200, { ok: true, draft: reporter.draft({ exportFile: file, recipient: typeof input.recipient === 'string' && input.recipient ? input.recipient : null, useConfigured: input.useConfigured === true, note: typeof input.note === 'string' ? input.note : '' }) });
      } catch (e) { return json(res, 400, { ok: false, error: e.message }); }
    }
    if (p === '/api/incidents/support/confirm') {
      const r = await reporter.confirm({ draftId: String(input.draftId || ''), confirmRecipient: input.confirmRecipient, digest: input.digest, confirm: input.confirm });
      return json(res, r.sent || r.offline ? 200 : 409, { ok: Boolean(r.sent || r.offline), ...r });
    }
    if (p === '/api/incidents/support/cancel') return json(res, 200, { ok: true, ...reporter.cancel(String(input.draftId || '')) });
    return json(res, 404, { ok: false, error: 'not found' });
  }
  return { handle };
}

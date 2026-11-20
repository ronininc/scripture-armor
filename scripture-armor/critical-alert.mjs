// Scripture Armor — critical-finding alerting (engagement-layer order 7, 2026-11-19).
//
// A PROVEN finding at CRITICAL severity notifies the engagement's contacts
// immediately, MID-RUN — it does not wait for the report. Channel: the
// registered email on the engagement. The alert is itself a receipted record.
//
// THE SEND BELONGS TO THE APP. This module builds the alert record, queues it,
// and hands it to a pluggable notifier the app injects (which sends under the
// engagement's registered contacts). The DEFAULT notifier does NOT send — it
// records that no sender was configured. Nothing here initiates outreach.

import crypto from 'node:crypto';
import { scoreAndMap } from './compliance.mjs';

export const ALERT_SCHEMA = 'scripture-armor.critical-alert/1';

/** A finding warrants an immediate alert when it is PROVEN and CVSS-Critical. */
export function isCriticalFinding(f) {
  if (!f || f.outcome !== 'PROVEN') return false;
  const rating = (f.cvss && f.cvss.rating) || scoreAndMap(f).cvss.rating;
  return rating === 'Critical' || f.severity === 'critical';
}

/** Build the receipted alert record (no send). receipt = sha256 over the canonical alert. */
export function buildAlert(finding, engagement, { at = Math.floor(Date.now() / 1000) } = {}) {
  const cvss = finding.cvss || scoreAndMap(finding).cvss;
  const core = {
    schema: ALERT_SCHEMA,
    alertId: 'alert-' + at.toString(36) + '-' + Math.random().toString(36).slice(2, 8),
    engagementId: engagement ? engagement.id : null,
    findingId: finding.id || null,
    at, severity: finding.severity || 'info',
    cvss: { vector: cvss.vector, score: cvss.score, rating: cvss.rating },
    title: finding.title || finding.id || 'finding',
    area: finding.area || null,
    channel: 'email',
    contacts: engagement && Array.isArray(engagement.contacts) ? engagement.contacts.slice(0, 10) : [],
  };
  // Deterministic over the literally-constructed core (insertion order stable);
  // not canonicalJson because CVSS scores are floats, which it rejects.
  const receipt = crypto.createHash('sha256').update(Buffer.from(JSON.stringify(core), 'utf8')).digest('hex');
  return { ...core, receipt, status: 'queued', dispatchedAt: null, delivery: null };
}

/**
 * A receipted alert queue. `notifier(alert)` is injected by the app and must
 * return { delivered:boolean, detail?, to?:[...] }. The DEFAULT notifier does
 * NOT send: it marks the alert not-sent with a reason. enqueue() records intent;
 * dispatch() runs the notifier and records the outcome on each alert.
 */
export function defaultNotifier() {
  return async (alert) => ({ delivered: false, detail: 'no email notifier configured — the app sends under the engagement contacts; this mechanism only queues', to: alert.contacts });
}
export function createAlertQueue({ notifier = defaultNotifier() } = {}) {
  const queue = [];
  const log = [];
  return Object.freeze({
    /** Enqueue an alert if the finding is critical; returns the alert or null. */
    consider(finding, engagement, opts) {
      if (!isCriticalFinding(finding)) return null;
      const alert = buildAlert(finding, engagement, opts);
      queue.push(alert);
      return alert;
    },
    pending() { return queue.filter((a) => a.status === 'queued'); },
    all() { return [...queue]; },
    deliveryLog() { return [...log]; },
    /** Run the notifier over all queued alerts; record delivery, never throw a send out of band. */
    async dispatch(now = Math.floor(Date.now() / 1000)) {
      const sent = [];
      for (const a of queue) {
        if (a.status !== 'queued') continue;
        let res;
        try { res = await notifier(a); } catch (e) { res = { delivered: false, detail: 'notifier error: ' + String(e && e.message || e).slice(0, 120) }; }
        a.status = res && res.delivered ? 'sent' : 'not-sent';
        a.dispatchedAt = now;
        a.delivery = { delivered: Boolean(res && res.delivered), detail: res && res.detail || null, to: (res && res.to) || a.contacts };
        log.push({ alertId: a.alertId, at: now, delivered: a.delivery.delivered, detail: a.delivery.detail });
        sent.push(a);
      }
      return sent;
    },
  });
}

/** Two-layer record for an alert. */
export function alertRecord(a) {
  return {
    plain: 'Critical alert: ' + a.title + ' (CVSS ' + a.cvss.score + ', ' + a.cvss.rating + ') on engagement ' + (a.engagementId || 'n/a') + '. '
      + (a.status === 'sent' ? 'Sent to the registered contacts.' : a.status === 'not-sent' ? 'Queued; the app sends to the registered contacts (' + (a.delivery && a.delivery.detail || 'pending') + ').' : 'Queued.'),
    technical: { schema: a.schema, alertId: a.alertId, engagementId: a.engagementId, findingId: a.findingId, at: a.at, cvss: a.cvss, channel: a.channel, contacts: a.contacts, receipt: a.receipt, status: a.status, dispatchedAt: a.dispatchedAt, delivery: a.delivery },
  };
}

// Scripture Armor — the Findings box (engagement-layer order 7 amendment, 2026-11-19).
//
// A standing box the user watches during the run. Every finding lands in it as
// it happens — the live list, built in real time, not assembled at report time.
// Organized by GENERALIZED AREA (plain words a non-technical user recognizes)
// and CLASSIFICATION (class, severity, outcome PROVEN / SHIELDED / SURFACE).
// Critical findings are flagged prominent the moment they land. Every line is a
// record (two-layer drill-down). When the run ends, the box's list becomes the
// run's findings record — same list, same order, nothing re-typed. Counts by
// area and classification stay visible as the list grows.

import { areaOf } from './finding-lifecycle.mjs';
import { isCriticalFinding } from './critical-alert.mjs';

export const FINDINGS_BOX_SCHEMA = 'scripture-armor.findings-box/1';
const bump = (m, k) => { if (k != null) m[k] = (m[k] || 0) + 1; };

export function createFindingsBox() {
  const lines = [];
  const counts = { byArea: {}, byClass: {}, byOutcome: {}, bySeverity: {}, total: 0, findings: 0, surfaces: 0, critical: 0 };
  function lineRecord(l) {
    const isFinding = l.outcome === 'PROVEN' || l.outcome === 'SHIELDED';
    return {
      plain: '[' + l.area + '] [' + l.outcome + '] ' + l.title + (l.critical ? ' — CRITICAL' : '') + (isFinding ? '' : ' — unproven surface, not a finding'),
      technical: { seq: l.seq, area: l.area, class: l.class, severity: l.severity, outcome: l.outcome, title: l.title, critical: l.critical, id: l.id, receipt: l.receipt || null, control: l.control || null, fix: l.fix || null, at: l.at },
    };
  }
  return Object.freeze({
    schema: FINDINGS_BOX_SCHEMA,
    /** Ingest one finding/surface as it lands. Returns the line (with its record + critical flag). */
    ingest(f, { at = Math.floor(Date.now() / 1000) } = {}) {
      const outcome = f.outcome || 'SURFACE';
      const area = f.area || areaOf(f);
      const cls = f.class || f.cat || 'exposure';
      const critical = isCriticalFinding(f);
      const line = { seq: lines.length + 1, area, class: cls, severity: f.severity || 'info', outcome, title: f.title || f.id || 'finding', critical, id: f.id || null, receipt: f.receipt || null, control: f.control || null, fix: f.fix || null, at };
      line.record = lineRecord(line);
      lines.push(line);
      counts.total++;
      bump(counts.byArea, area); bump(counts.byClass, cls); bump(counts.byOutcome, outcome); bump(counts.bySeverity, line.severity);
      if (outcome === 'PROVEN' || outcome === 'SHIELDED') counts.findings++; else counts.surfaces++;
      if (critical) counts.critical++;
      return line;
    },
    lines() { return lines.map((l) => ({ ...l })); },
    counts() { return JSON.parse(JSON.stringify(counts)); },
    /** Nested area -> class -> [lines], for the box's live rendering. */
    grouped() {
      const g = {};
      for (const l of lines) { (g[l.area] ||= {}); (g[l.area][l.class] ||= []).push(l.record); }
      return g;
    },
    criticalLines() { return lines.filter((l) => l.critical).map((l) => l.record); },
    /** At run-end: the box's list IS the run's findings record — same list, same order. */
    toRunRecord({ engagementId = null, target = null, at = Math.floor(Date.now() / 1000) } = {}) {
      return {
        schema: FINDINGS_BOX_SCHEMA, engagementId, target, at,
        counts: this.counts(),
        lines: lines.map((l) => l.record), // same order, nothing re-typed
      };
    },
  });
}

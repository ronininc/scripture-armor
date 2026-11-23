// Part 7 — Batch scanning: intake / fan-out layer
// Scripture Armor flagship build, Phase 1 (fixture-grade)
//
// Scope: this module is ONLY the intake/fan-out layer that feeds
// individual single-link jobs into the existing single-link lane.
// The shipped app takes ONE link at a time:
//   dashboard.mjs webTestResponse(input) reads input.url
//   route: POST /api/review/native-webtest
// This module does NOT run the sealed-cell web test and does NOT
// replace review-intake.mjs (which is not available on this VM).

export const MAX_LINKS = 100;

const TRAILING_PUNCT = new Set(['.', ',', ';', ':', '!', '?', ')', ']', '}', "'", '"']);

function stripTrailingPunctuation(url) {
  let out = url;
  while (out.length > 0 && TRAILING_PUNCT.has(out[out.length - 1])) {
    out = out.slice(0, -1);
  }
  return out;
}

function isHttpUrl(candidate) {
  try {
    const u = new URL(candidate);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * extractLinks(text)
 * Every http/https URL in arbitrary pasted text.
 * - strip trailing punctuation characters .,;:!?)]}'" from each URL
 * - reject non-http(s)
 * - dedupe preserving first-seen order
 * - cap at MAX_LINKS=100
 * @returns {{links: string[], truncated: boolean}}
 */
export function extractLinks(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return { links: [], truncated: false };
  }
  // Match http/https URLs up to whitespace. Other schemes (e.g. ftp://)
  // are never matched, so they are rejected by construction.
  const rawMatches = text.match(/https?:\/\/[^\s<]+/gi) || [];
  const seen = new Set();
  const unique = [];
  for (const raw of rawMatches) {
    const cleaned = stripTrailingPunctuation(raw);
    if (!cleaned || !isHttpUrl(cleaned)) continue;
    if (seen.has(cleaned)) continue;
    seen.add(cleaned);
    unique.push(cleaned);
  }
  const truncated = unique.length > MAX_LINKS;
  return { links: unique.slice(0, MAX_LINKS), truncated };
}

/**
 * parseLinkListFile(bytes, name)
 * UTF-8 decode (decode failure -> {isLinkList:false, reason}).
 * Per non-empty line: skip blank lines and lines starting with '#'.
 * A line is a link-line if, trimmed, it is exactly one http/https URL.
 * isLinkList = contentLines>=1 AND linkLines/contentLines >= 0.8
 * @returns {{isLinkList: boolean, links: string[], rejectedLines: string[], reason?: string, name?: string, contentLines?: number, linkLines?: number}}
 */
export function parseLinkListFile(bytes, name) {
  let text;
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    if (typeof bytes === 'string') {
      text = bytes;
    } else if (bytes instanceof Uint8Array) {
      text = decoder.decode(bytes);
    } else if (bytes instanceof ArrayBuffer) {
      text = decoder.decode(new Uint8Array(bytes));
    } else {
      // Last resort: coerce via Buffer if available
      text = decoder.decode(Buffer.from(bytes));
    }
  } catch (err) {
    return { isLinkList: false, reason: `utf8-decode-failure: ${err.message}`, links: [], rejectedLines: [], name };
  }

  const lines = text.split(/\r\n|\r|\n/);
  const links = [];
  const seen = new Set();
  const rejectedLines = [];
  let contentLines = 0;
  let linkLines = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) continue; // blank line
    if (trimmed.startsWith('#')) continue; // comment line
    contentLines += 1;
    // Exactly one http/https URL: no internal whitespace, valid URL, http(s) only.
    if (!/\s/.test(trimmed)) {
      const cleaned = stripTrailingPunctuation(trimmed);
      if (/^https?:\/\//i.test(cleaned) && isHttpUrl(cleaned)) {
        linkLines += 1;
        if (!seen.has(cleaned)) {
          seen.add(cleaned);
          links.push(cleaned);
        }
        continue;
      }
    }
    rejectedLines.push(rawLine);
  }

  const isLinkList = contentLines >= 1 && (linkLines / contentLines) >= 0.8;
  return { isLinkList, links, rejectedLines, name, contentLines, linkLines };
}

/**
 * createBatchJobs(links, {source})
 * One job per link, matching the shipped route's input shape.
 * jobId is `batch-<source>-<index>` with index 0-based in input order.
 */
export function createBatchJobs(links, { source } = {}) {
  const src = source || 'paste';
  return (links || []).map((url, index) => ({
    jobId: `batch-${src}-${index}`,
    url,
    source: src,
    lane: 'webtest',
    request: {
      method: 'POST',
      path: '/api/review/native-webtest',
      body: { url },
    },
  }));
}

/**
 * runBatch(jobs, runOne)
 * Sequential execution. Per-job try/catch isolation: a failing job is
 * marked {status:'failed', error} and NEVER stops the batch;
 * successes are {status:'complete', result}.
 * @returns {Promise<{results: object[], completed: number, failed: number}>}
 */
export async function runBatch(jobs, runOne) {
  const results = [];
  let completed = 0;
  let failed = 0;
  for (const job of jobs || []) {
    try {
      const result = await runOne(job);
      results.push({ ...job, status: 'complete', result });
      completed += 1;
    } catch (err) {
      const message = err && err.message ? err.message : String(err);
      results.push({ ...job, status: 'failed', error: message });
      failed += 1;
    }
  }
  return { results, completed, failed };
}

export default { MAX_LINKS, extractLinks, parseLinkListFile, createBatchJobs, runBatch };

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

function decodeText(bytes) {
  if (typeof bytes === 'string') return bytes;
  const view = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  return new TextDecoder('utf-8', {fatal:true}).decode(view);
}

function parseCsv(text) {
  const rows=[]; let row=[], field='', quoted=false;
  for(let i=0;i<=text.length;i++){
    const ch=text[i] ?? '\n';
    if(quoted && ch==='"' && text[i+1]==='"'){field+='"';i++;continue;}
    if(ch==='"'){quoted=!quoted;continue;}
    if(!quoted && (ch===',' || ch==='\n' || ch==='\r')){
      if(ch==='\r' && text[i+1]==='\n')i++;
      row.push(field);field='';
      if(ch!==','){if(row.some(value=>value.trim()))rows.push(row);row=[];}
      continue;
    }
    field+=ch;
  }
  return rows;
}

/** Parse data only. This function has no target/network capability. */
export function parseLeadList(bytes, name='leads.txt') {
  const text=decodeText(bytes), extension=name.toLowerCase().split('.').pop();
  if(extension==='json'){
    const value=JSON.parse(text); if(!Array.isArray(value))throw new Error('JSON lead lists must be an array.');
    const rows=value.map(item=>item&&typeof item==='object'&&!Array.isArray(item)?item:{value:String(item??'')});
    return {format:'json',columns:[...new Set(rows.flatMap(Object.keys))],rows};
  }
  if(extension==='csv'){
    const table=parseCsv(text); const columns=(table.shift()||[]).map(value=>value.trim());
    return {format:'csv',columns,rows:table.map(values=>Object.fromEntries(columns.map((key,index)=>[key,values[index]??''])))};
  }
  const rows=text.split(/[\n,]+/).map(value=>value.trim()).filter(Boolean).map(value=>({url:value}));
  return {format:'txt',columns:['url'],rows};
}

export function createDraftQueue(rows,{urlColumn='url',labelColumn=null,max=MAX_LINKS}={}) {
  const valid=[],duplicates=[],rejected=[],seen=new Set();
  for(const [index,row] of (rows||[]).entries()){
    const raw=String(row?.[urlColumn]??'').trim(), label=labelColumn?String(row?.[labelColumn]??'').trim():'';
    let parsed;
    try{parsed=new URL(raw);}catch{rejected.push({index,label,url:raw,reason:'Malformed URL.'});continue;}
    if(!['http:','https:'].includes(parsed.protocol)){rejected.push({index,label,url:raw,reason:'Only HTTP(S) links are accepted.'});continue;}
    if(parsed.protocol!=='https:'){rejected.push({index,label,url:raw,reason:'Out of scope: the configured defensive review lane requires public HTTPS.'});continue;}
    const host=parsed.hostname.toLowerCase();
    if(host==='localhost'||host.endsWith('.local')||host==='0.0.0.0'||host==='127.0.0.1'||host==='::1'||/^10\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\./.test(host)){
      rejected.push({index,label,url:raw,reason:'Out of scope: private or local targets are not accepted.'});continue;
    }
    const url=parsed.href;
    if(seen.has(url)){duplicates.push({index,label,url,reason:'Duplicate of an earlier row.'});continue;}
    seen.add(url);
    if(valid.length>=max){rejected.push({index,label,url,reason:`Batch limit is ${max} links.`});continue;}
    valid.push({draftId:`draft-${index}`,index,label:label||parsed.hostname,url});
  }
  return {valid,duplicates,rejected,confirmed:false};
}

export function removeDraftEntry(draft,draftId){return {...draft,valid:(draft.valid||[]).filter(row=>row.draftId!==draftId),confirmed:false};}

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

export async function runBatchSequential(jobs,runOne,{timeoutMs=150000,onProgress=()=>{}}={}){
  const results=[]; let completed=0,skipped=0,failed=0,timeouts=0;
  for(const [index,job] of (jobs||[]).entries()){
    onProgress({phase:'started',index,total:jobs.length,job});
    let timer;
    try{
      const result=await Promise.race([Promise.resolve().then(()=>runOne(job)),new Promise((_,reject)=>{timer=setTimeout(()=>{const error=new Error('Timed out.');error.code='TIMEOUT';reject(error);},timeoutMs);})]);
      clearTimeout(timer);
      const status=result?.status==='skipped'?'skipped':'completed';
      if(status==='skipped')skipped++;else completed++;
      const receipt={...job,status,result};results.push(receipt);onProgress({phase:status,index,total:jobs.length,job,receipt});
    }catch(error){clearTimeout(timer);const status=error?.code==='TIMEOUT'?'timeout':'failed';if(status==='timeout')timeouts++;else failed++;const receipt={...job,status,error:String(error?.message||error)};results.push(receipt);onProgress({phase:status,index,total:jobs.length,job,receipt});}
  }
  return {results,completed,skipped,failed,timeouts};
}

export default { MAX_LINKS, extractLinks, parseLinkListFile, parseLeadList, createDraftQueue, removeDraftEntry, createBatchJobs, runBatch, runBatchSequential };

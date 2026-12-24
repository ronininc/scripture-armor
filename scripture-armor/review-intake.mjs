// Public HTTPS intake broker. Only response bytes cross into the disconnected review worker.
import https from 'node:https';
import dns from 'node:dns/promises';
import net from 'node:net';
import crypto from 'node:crypto';
import {
  FETCH_HARD_CEILING_BYTES,
  FETCH_FLOOR_BYTES,
  SANDBOX_REVIEW_BYTES,
  clampCrawlDepth,
  clampPageBudget,
  createAdaptiveCapacity,
  planScanCapacity,
  sampleHostMetrics,
} from './scan-capacity.mjs';
import {
  DEFAULT_USER_AGENT,
  createRateLimiter,
  headersForDestination,
  normalizeRunControls,
} from './run-program-controls.mjs';

const denied=new net.BlockList();
for(const [address,prefix] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.88.99.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]])denied.addSubnet(address,prefix,'ipv4');
const v6global=new net.BlockList();v6global.addSubnet('2000::',3,'ipv6');
for(const [address,prefix]of [['2001::',23],['2001:db8::',32],['2002::',16],['3fff::',20]])denied.addSubnet(address,prefix,'ipv6');
export function isPublicAddress(address) {
  const family=net.isIP(address);
  return family===4?!denied.check(address,'ipv4'):family===6&&v6global.check(address,'ipv6')&&!denied.check(address,'ipv6');
}
export function publicReviewURL(input) {
  if(typeof input!=='string'||input.length>4096||/[\0\r\n]/.test(input))throw Error('Drop one public HTTPS link.');
  let url;try{url=new URL(input.trim());}catch{throw Error('Drop a valid HTTPS webpage or repository link.');}
  const host=url.hostname.replace(/^\[|\]$/g,'');
  if(url.protocol!=='https:'||url.username||url.password||url.port&&url.port!=='443'||host.includes('%')||!host.includes('.')&&net.isIP(host)!==6||host.endsWith('.localhost')||host.endsWith('.local')||host==='localhost'||net.isIP(host)&&!isPublicAddress(host))throw Error('Only public HTTPS destinations on port 443 are accepted.');
  url.hash='';return url;
}

export function canonicalizeReviewURL(input, base) {
  const resolved = base ? new URL(String(input), base).href : String(input);
  const url = publicReviewURL(resolved);
  url.hostname = url.hostname.toLowerCase();
  url.hash = '';
  if (url.pathname.length > 1 && url.pathname.endsWith('/')) url.pathname = url.pathname.replace(/\/+$/, '/') ;
  return url;
}

export function defaultPathPrefix(url) {
  const path = url.pathname || '/';
  if (path === '/' || path === '') return '/';
  if (path.endsWith('/')) return path;
  const slash = path.lastIndexOf('/');
  return slash <= 0 ? '/' : path.slice(0, slash + 1);
}

function normalizeHostToken(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 253 || /[\0\r\n\s/]/.test(value)) throw Error('In-scope host is invalid.');
  return value.trim().toLowerCase().replace(/^\[|\]$/g, '');
}

function normalizePathPrefix(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.length > 1024 || /[\0\r\n]/.test(value) || value.includes('..')) throw Error('In-scope path prefix is invalid.');
  return value;
}

export function buildReviewScope(start, scopeInput) {
  const origin = start.origin;
  const defaultHost = start.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const defaultPrefix = defaultPathPrefix(start);
  if (scopeInput == null || scopeInput === '') {
    return { origins: [origin], hosts: [defaultHost], pathPrefixes: [defaultPrefix] };
  }
  if (typeof scopeInput !== 'object' || Array.isArray(scopeInput)) throw Error('Scope allowlist is invalid.');
  const hosts = Array.isArray(scopeInput.hosts) && scopeInput.hosts.length ? scopeInput.hosts.map(normalizeHostToken) : [defaultHost];
  const pathPrefixes = Array.isArray(scopeInput.pathPrefixes) && scopeInput.pathPrefixes.length ? scopeInput.pathPrefixes.map(normalizePathPrefix) : [defaultPrefix];
  if (!hosts.includes(defaultHost)) hosts.unshift(defaultHost);
  const origins = Array.isArray(scopeInput.origins) && scopeInput.origins.length
    ? scopeInput.origins.map((item) => {
      const u = publicReviewURL(item);
      return u.origin;
    })
    : hosts.map((host) => 'https://' + host);
  if (!origins.includes(origin)) origins.unshift(origin);
  return { origins: [...new Set(origins)], hosts: [...new Set(hosts)], pathPrefixes: [...new Set(pathPrefixes)] };
}

export function urlInScope(url, scope) {
  let parsed;
  try { parsed = url instanceof URL ? url : publicReviewURL(String(url)); } catch { return false; }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!scope.hosts.includes(host)) return false;
  if (!scope.origins.includes(parsed.origin)) return false;
  const path = parsed.pathname || '/';
  return scope.pathPrefixes.some((prefix) => prefix === '/' || path === prefix.replace(/\/$/, '') || path.startsWith(prefix.endsWith('/') ? prefix : prefix + '/') || path === prefix);
}

export function extractHtmlLinks(html, baseUrl) {
  const text = String(html || '');
  const found = [];
  const seen = new Set();
  const re = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let match;
  while ((match = re.exec(text))) {
    const raw = (match[1] ?? match[2] ?? match[3] ?? '').trim();
    if (!raw || raw.startsWith('#') || /^(?:javascript|mailto|data|file|about):/i.test(raw)) continue;
    let canonical;
    try { canonical = canonicalizeReviewURL(raw, baseUrl).href; } catch { continue; }
    if (seen.has(canonical)) continue;
    seen.add(canonical);
    found.push(canonical);
    if (found.length >= 500) break;
  }
  return found;
}

function resolveFetchBudget(options) {
  const metrics = options.hostMetrics ? sampleHostMetrics({ snapshot: options.hostMetrics }) : sampleHostMetrics();
  const plan = planScanCapacity(metrics, {
    rps: options.rps ?? null,
    maxBytes: options.maxBytes,
    concurrency: options.concurrency,
    streamChunkBytes: options.streamChunkBytes,
  });
  return plan;
}

export async function fetchPublicBytes(input,{resolve=dns.lookup,request=https.request,maxBytes,allowPartial=false,headers,userAgent,scope,rateLimiter,requestOrigin,inScopeHosts,hostMetrics,rps,timeoutMs,adaptive=true,allowUrl=null}={}) {
  const plan = resolveFetchBudget({ maxBytes: maxBytes === undefined && adaptive === false ? FETCH_FLOOR_BYTES : maxBytes, hostMetrics, rps });
  const limit = maxBytes === undefined ? (adaptive === false ? FETCH_FLOOR_BYTES : plan.maxBytes) : maxBytes;
  if(!Number.isSafeInteger(limit)||limit<1||limit>FETCH_HARD_CEILING_BYTES)throw Error('Review limit must be between 1 byte and 256 MiB.');
  const hopTimeout = Number.isSafeInteger(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, 60000) : plan.timeoutMs;
  const controls = normalizeRunControls({ headers, userAgent, rps });
  const limiter = rateLimiter || createRateLimiter({ rps: controls.rps });
  const started=Date.now();let url=publicReviewURL(input);
  if (scope && !urlInScope(url, scope)) throw Error('The link is outside the authorized in-scope allowlist.');
  // Called for the first address and for every redirect, before it is requested.
  if (allowUrl) allowUrl(url);
  const originForHeaders = requestOrigin || url.href;
  const scopedHosts = inScopeHosts || scope?.hosts || [url.hostname.replace(/^\[|\]$/g, '').toLowerCase()];
  for(let hop=0;hop<=3;hop++) {
    if(Date.now()-started>hopTimeout)throw Error('Link intake timed out.');
    await limiter.acquire();
    const host=url.hostname.replace(/^\[|\]$/g,'');
    let dnsTimer;
    const addresses=net.isIP(host)?[{address:host,family:net.isIP(host)}]:await Promise.race([resolve(host,{all:true,verbatim:true}),new Promise((_,reject)=>{dnsTimer=setTimeout(()=>reject(Error('DNS lookup timed out.')),3000);dnsTimer.unref?.();})]).finally(()=>clearTimeout(dnsTimer));
    if(!addresses.length||addresses.length>32||addresses.some(entry=>!isPublicAddress(entry.address)))throw Error('The link resolves to a local, private or reserved address.');
    const pinned=addresses[0];
    const outgoing = {
      accept:'text/html,text/plain,application/json,application/octet-stream',
      'accept-encoding':'identity',
      'user-agent': controls.userAgent || DEFAULT_USER_AGENT,
      ...headersForDestination({ customHeaders: controls.headers, destination: url, inScopeHosts: scopedHosts, requestOrigin: originForHeaders }),
    };
    const response=await new Promise((resolveResponse,reject)=>{
      let total=0,finished=false,deadline;const chunks=[];
      const fail=error=>{if(!finished){finished=true;clearTimeout(deadline);reject(error);}};
      const req=request({protocol:'https:',hostname:host,port:443,path:url.pathname+url.search,method:'GET',agent:false,rejectUnauthorized:true,
        servername:net.isIP(host)?undefined:host,headers:outgoing,
        lookup:(_host,options,done)=>options?.all?done(null,[pinned]):done(null,pinned.address,pinned.family)},res=>{
        if([301,302,303,307,308].includes(res.statusCode)){finished=true;clearTimeout(deadline);res.destroy();if(!res.headers.location){reject(Error('Redirect location missing.'));return;}resolveResponse({redirect:res.headers.location});return;}
        if(res.statusCode<200||res.statusCode>=300){res.destroy();const statusError=Error('The public link could not be retrieved (HTTP '+res.statusCode+'). Authentication is not forwarded.');statusError.statusCode=res.statusCode;const retryAfter=Number(res.headers['retry-after']);if(Number.isFinite(retryAfter)&&retryAfter>=0)statusError.retryAfterSeconds=retryAfter;if(res.statusCode===403||res.statusCode===429)statusError.quota=true;return fail(statusError);}
        if(res.headers['content-encoding']&&res.headers['content-encoding']!=='identity'){res.destroy();return fail(Error('Compressed network responses are not accepted by this bounded intake.'));}
        const declared = Number(res.headers['content-length']);
        if (Number.isSafeInteger(declared) && declared > limit && !(allowPartial && /^text\/(?:html|plain)(?:;|$)/i.test(String(res.headers['content-type']||'')))) {
          res.destroy(); req.destroy();
          return fail(Error('This response is larger than '+Math.ceil(limit/1024/1024)+' MiB. No complete review was issued. Use a direct source-file link or submit individual files.'));
        }
        res.on('data',chunk=>{
          if(finished)return;
          const contentType=String(res.headers['content-type']||'');
          if(total+chunk.length>limit){
            if(allowPartial&&/^text\/(?:html|plain)(?:;|$)/i.test(contentType)){
              chunks.push(chunk.subarray(0,limit-total));finished=true;clearTimeout(deadline);
              resolveResponse({bytes:Buffer.concat(chunks,limit),contentType,url:url.href,truncated:true});res.destroy();req.destroy();return;
            }
            fail(Error('This response is larger than '+Math.ceil(limit/1024/1024)+' MiB. No complete review was issued. Use a direct source-file link or submit individual files.'));req.destroy();res.destroy();return;
          }
          total+=chunk.length;chunks.push(chunk);
        });
        res.on('error',()=>fail(Error('Link response interrupted.')));
        res.on('aborted',()=>fail(Error('Link response interrupted.')));
        res.on('end',()=>{if(!finished){finished=true;clearTimeout(deadline);resolveResponse({bytes:Buffer.concat(chunks),contentType:String(res.headers['content-type']||''),url:url.href});}});
      });
      deadline=setTimeout(()=>{req.destroy();fail(Error('Link intake timed out.'));},Math.max(1,hopTimeout-(Date.now()-started)));
      req.setTimeout(Math.min(5000,Math.max(1,hopTimeout-(Date.now()-started))),()=>{req.destroy();fail(Error('Link intake timed out.'));});
      req.on('error',()=>fail(Error('Public HTTPS intake failed.')));req.end();
    });
    if(response.redirect){
      if(hop===3)throw Error('Too many link redirects.');
      url=publicReviewURL(new URL(response.redirect,url).href);
      if (scope && !urlInScope(url, scope)) throw Error('Redirect left the authorized in-scope allowlist.');
      if (allowUrl) allowUrl(url);
      continue;
    }
    if(!response.bytes?.length)throw Error('The linked response was empty.');return response;
  }
  throw Error('Link intake did not complete.');
}

async function mapPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let next = 0;
  async function run() {
    while (next < items.length) {
      const index = next++;
      results[index] = await worker(items[index], index);
    }
  }
  const n = Math.max(1, Math.min(concurrency, items.length || 1));
  await Promise.all(Array.from({ length: items.length ? n : 0 }, run));
  return results;
}

function reviewSlice(bytes) {
  if (!Buffer.isBuffer(bytes)) return bytes;
  return bytes.length > SANDBOX_REVIEW_BYTES ? bytes.subarray(0, SANDBOX_REVIEW_BYTES) : bytes;
}

export async function crawlReviewPages(startUrl, options = {}) {
  const start = canonicalizeReviewURL(startUrl);
  const scope = buildReviewScope(start, options.scope);
  const maxDepth = clampCrawlDepth(options.maxDepth);
  const pageBudget = clampPageBudget(options.pageBudget);
  const controls = normalizeRunControls(options);
  const capacity = createAdaptiveCapacity({
    sample: () => options.hostMetrics
      ? sampleHostMetrics({ snapshot: typeof options.hostMetrics === 'function' ? options.hostMetrics() : options.hostMetrics })
      : sampleHostMetrics(),
    rps: controls.rps,
    maxBytes: options.maxBytes,
    concurrency: options.concurrency,
  });
  const limiter = options.rateLimiter || createRateLimiter({ rps: controls.rps });
  const fetchBytes = options.fetchBytes || ((href, fetchOpts) => fetchPublicBytes(href, fetchOpts));
  const visited = new Set();
  const queued = new Set();
  const fetched = [];
  const refused = [];
  const enqueue = [];
  const startCanon = start.href;
  enqueue.push({ url: startCanon, depth: 0 });
  queued.add(startCanon);

  while (enqueue.length && fetched.length < pageBudget) {
    capacity.refresh();
    const plan = capacity.current();
    const batch = [];
    while (enqueue.length && batch.length < plan.concurrency && fetched.length + batch.length < pageBudget) {
      const item = enqueue.shift();
      if (visited.has(item.url)) continue;
      visited.add(item.url);
      batch.push(item);
    }
    if (!batch.length) break;
    const pages = await mapPool(batch, plan.concurrency, async (item) => {
      let parsed;
      try { parsed = canonicalizeReviewURL(item.url); } catch (error) {
        refused.push({ url: item.url, reason: error.message, depth: item.depth });
        return null;
      }
      if (!urlInScope(parsed, scope)) {
        refused.push({ url: parsed.href, reason: 'out-of-scope', depth: item.depth });
        return null;
      }
      try {
        const result = await fetchBytes(parsed.href, {
          allowPartial: true,
          maxBytes: options.maxBytes ?? plan.maxBytes,
          headers: controls.headers,
          userAgent: controls.userAgent,
          scope,
          rateLimiter: limiter,
          requestOrigin: start.href,
          inScopeHosts: scope.hosts,
          rps: controls.rps,
          hostMetrics: plan.metrics,
        });
        const finalUrl = result.url ? canonicalizeReviewURL(result.url).href : parsed.href;
        if (scope && result.url) {
          const finalParsed = canonicalizeReviewURL(result.url);
          if (!urlInScope(finalParsed, scope)) {
            refused.push({ url: finalParsed.href, reason: 'redirect-out-of-scope', depth: item.depth });
            return null;
          }
        }
        return {
          url: finalUrl,
          requestedUrl: parsed.href,
          depth: item.depth,
          bytes: result.bytes,
          contentType: result.contentType || '',
          truncated: result.truncated === true,
        };
      } catch (error) {
        refused.push({ url: parsed.href, reason: error.message, depth: item.depth });
        if (item.depth === 0) throw error;
        return null;
      }
    });
    for (const page of pages) {
      if (!page) continue;
      fetched.push(page);
      if (page.depth >= maxDepth) continue;
      if (!/html/i.test(page.contentType) && !/<a\b/i.test(page.bytes.toString('utf8'))) continue;
      const html = page.bytes.toString('utf8');
      for (const link of extractHtmlLinks(html, page.url)) {
        if (queued.has(link) || visited.has(link)) continue;
        let parsed;
        try { parsed = canonicalizeReviewURL(link); } catch {
          refused.push({ url: link, reason: 'invalid-or-non-public', depth: page.depth + 1 });
          continue;
        }
        if (!urlInScope(parsed, scope)) {
          refused.push({ url: parsed.href, reason: 'out-of-scope', depth: page.depth + 1 });
          queued.add(parsed.href);
          continue;
        }
        queued.add(parsed.href);
        enqueue.push({ url: parsed.href, depth: page.depth + 1 });
      }
    }
  }

  return {
    start: startCanon,
    scope,
    maxDepth,
    pageBudget,
    fetched,
    refused,
    capacity: capacity.current(),
    controls: { userAgent: controls.userAgent, headerNames: Object.keys(controls.headers), rps: controls.rps },
  };
}

function webpageScopeText({ truncated, crawl, limitBytes }) {
  const mib = Math.ceil((limitBytes || FETCH_FLOOR_BYTES) / 1024 / 1024);
  if (crawl && crawl.fetched.length > 1) {
    const refused = crawl.refused.length ? ' ' + crawl.refused.length + ' out-of-scope or refused URL(s) were not fetched.' : '';
    const partial = truncated ? ' One or more text responses were truncated at the adaptive ' + mib + ' MiB intake limit.' : '';
    return 'In-scope multi-page review: ' + crawl.fetched.length + ' page(s) fetched within depth ' + crawl.maxDepth + ' and budget ' + crawl.pageBudget + '.' + refused + partial + ' Custom program headers were sent only to in-scope same-origin destinations.';
  }
  if (truncated) return 'Partial text review: first ' + mib + ' MiB only. The remaining response was not inspected; no complete-page safety verdict is issued. No subresources, cookies or scripts were loaded.';
  return 'Single public response; no subresources, cookies or scripts were loaded.';
}

export async function retrieveReviewLink(input,{fetchBytes=fetchPublicBytes,crawl=true,maxDepth,pageBudget,scope,headers,userAgent,rps,hostMetrics,maxBytes,concurrency}={}) {
  const url=publicReviewURL(input),match=url.hostname==='github.com'&&/^\/([A-Za-z0-9_-]+)\/([A-Za-z0-9_.-]+)\/?$/.exec(url.pathname);
  const controls = normalizeRunControls({ headers, userAgent, rps });
  const fetchOpts = { allowPartial: true, headers: controls.headers, userAgent: controls.userAgent, rps: controls.rps, hostMetrics, maxBytes };
  if(!match){
    if (crawl === false) {
      const result=await fetchBytes(url.href, fetchOpts);
      const limitBytes = maxBytes || result.bytes.length;
      return {...result,name:/html/i.test(result.contentType)?'webpage.html':'linked-content.data',source:{kind:'webpage',host:new URL(result.url).hostname,partial:result.truncated===true,scope:result.truncated?'Partial text review: first '+Math.ceil((maxBytes||FETCH_FLOOR_BYTES)/1024/1024)+' MiB only. The remaining response was not inspected; no complete-page safety verdict is issued. No subresources, cookies or scripts were loaded.':'Single public response; no subresources, cookies or scripts were loaded.'}};
    }
    const crawled = await crawlReviewPages(url.href, { fetchBytes, maxDepth, pageBudget, scope, headers: controls.headers, userAgent: controls.userAgent, rps: controls.rps, hostMetrics, maxBytes, concurrency });
    if (!crawled.fetched.length) throw Error('No in-scope page could be retrieved.');
    const landing = crawled.fetched[0];
    const anyTruncated = crawled.fetched.some((page) => page.truncated);
    const limitBytes = crawled.capacity?.maxBytes || FETCH_FLOOR_BYTES;
    return {
      bytes: landing.bytes,
      name: /html/i.test(landing.contentType) ? 'webpage.html' : 'linked-content.data',
      contentType: landing.contentType,
      url: landing.url,
      truncated: landing.truncated,
      pages: crawled.fetched.map((page) => ({ ...page, reviewBytes: reviewSlice(page.bytes) })),
      source: {
        kind: 'webpage',
        host: new URL(landing.url).hostname,
        partial: anyTruncated,
        pages: crawled.fetched.map((page) => ({ url: page.url, depth: page.depth, bytes: page.bytes.length, truncated: page.truncated })),
        crawl: { maxDepth: crawled.maxDepth, pageBudget: crawled.pageBudget, fetched: crawled.fetched.length, refused: crawled.refused.length, scope: crawled.scope },
        scope: webpageScopeText({ truncated: anyTruncated, crawl: crawled, limitBytes }),
      },
    };
  }
  const owner=match[1],repo=match[2].replace(/\.git$/,''),base=`https://api.github.com/repos/${owner}/${repo}`;
  const readJSON=async endpoint=>{const r=await fetchBytes(endpoint,{maxBytes:1024*1024, headers: controls.headers, userAgent: controls.userAgent, rps: controls.rps});return JSON.parse(r.bytes.toString('utf8'));};
  const commit=await readJSON(base+'/commits/HEAD'),sha=commit.sha,tree=commit.commit?.tree?.sha;
  if(!/^[a-f0-9]{40}$/.test(sha||'')||!/^[a-f0-9]{40}$/.test(tree||''))throw Error('Repository revision could not be pinned.');
  // Walk immutable trees separately instead of rejecting a large recursive inventory.
  // Only a display sample stays resident; the traversal stops on elapsed time.
  const files=[],pending=[{sha:tree,prefix:''}];let fileCount=0,readme=null,inventoryIncomplete=false;
  const until=Date.now()+45000;
  while(pending.length){
    if(Date.now()>=until){inventoryIncomplete=true;break;}
    const current=pending.shift();let listing;
    try{listing=await readJSON(base+'/git/trees/'+current.sha);}catch{inventoryIncomplete=true;break;}
    if(!Array.isArray(listing.tree))throw Error('Repository inventory response is invalid.');
    if(listing.truncated===true)inventoryIncomplete=true;
    for(const entry of listing.tree){
      if(typeof entry.path!=='string'||entry.path.length>1024||entry.path.split('/').includes('..')||/[\0\r\n\\]/.test(entry.path))continue;
      const full=current.prefix+entry.path;
      if(entry.type==='tree'&&/^[a-f0-9]{40}$/.test(entry.sha||'')){pending.push({sha:entry.sha,prefix:full+'/'});continue;}
      if(entry.type!=='blob'||entry.mode!=='100644')continue;
      fileCount++;const file={...entry,path:full};if(files.length<100)files.push(file);
      if(!current.prefix&&/^readme\.(md|txt|rst)$/i.test(entry.path))readme=file;
    }
  }
  let bytes=Buffer.from('No supported root README was found. Repository source files were not scanned.');
  if(readme) {
    const r=await fetchBytes(`https://raw.githubusercontent.com/${owner}/${repo}/${sha}/${readme.path.split('/').map(encodeURIComponent).join('/')}`);bytes=r.bytes;
    const blob=crypto.createHash('sha1').update(Buffer.from(`blob ${bytes.length}\0`)).update(bytes).digest('hex');
    if(blob!==readme.sha)throw Error('Repository README does not match the pinned Git blob.');
  }
  return {bytes,name:'repository-README.txt',source:{kind:'repository',repository:`${owner}/${repo}`,commit:sha,tree,
    fileCount,files:files.map(e=>({path:e.path,bytes:Number.isSafeInteger(e.size)?e.size:null})),
    inventoryLimited:inventoryIncomplete||fileCount>100,inventoryIncomplete,
    scope:(inventoryIncomplete?'Repository inventory stopped before completion. ':'')+'Pinned README review and file inventory only. This is not a scan of the whole repository or its dependencies. No checkout, install hooks, submodules or LFS downloads ran.'}};
}

export { FETCH_HARD_CEILING_BYTES, FETCH_FLOOR_BYTES, SANDBOX_REVIEW_BYTES };

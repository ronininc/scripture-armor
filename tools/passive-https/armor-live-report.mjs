import {request} from 'node:https';
import {lookup} from 'node:dns/promises';
import {isIP} from 'node:net';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline/promises';

const MAX = 8;
const policyHeaders = [
  'strict-transport-security', 'content-security-policy',
  'x-content-type-options', 'x-frame-options', 'referrer-policy',
  'permissions-policy',
];
const toInt = ip => ip.split('.').reduce((n,o) => (n * 256 + Number(o)) >>> 0, 0);
const blocked = [
  ['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],
  ['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],
  ['192.88.99.0',24],['192.168.0.0',16],['198.18.0.0',15],
  ['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',3],
];
export function publicV4(ip) {
  return isIP(ip) === 4 && !blocked.some(([net,bits]) =>
    (toInt(ip) >>> (32-bits)) === (toInt(net) >>> (32-bits)));
}
export function exactTarget(raw) {
  const u = new URL(raw);
  if (raw !== u.href || u.protocol !== 'https:' || u.port || u.username || u.password ||
      u.search || u.hash || isIP(u.hostname) || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(u.hostname))
    throw Error('Use a canonical HTTPS URL with a DNS hostname, explicit path and no query, credentials, or fragment.');
  return u;
}
function head(u, ip) {
  return new Promise((resolve,reject) => {
    const req = request({
      hostname:u.hostname, servername:u.hostname, family:4, autoSelectFamily:false,
      lookup:(_host,_options,cb) => cb(null,ip,4),
      port:443, path:u.pathname, method:'HEAD', agent:false,
      rejectUnauthorized:true, maxHeaderSize:16384,
      headers:{'User-Agent':'Scripture-Armor-Passive-Report/1','Connection':'close'},
      signal:AbortSignal.timeout(5000),
    }, res => {
      const status = res.statusCode;
      const flags = Object.fromEntries(policyHeaders.map(k=>[k,Boolean(res.headers[k])]));
      res.destroy();
      resolve({status,headerPresent:flags});
    });
    req.once('error',reject);
    req.end();
  });
}
export async function report(raw, approved, {resolveDns=lookup, requestHead=head}={}) {
  const u = exactTarget(raw);
  if (approved !== u.href) throw Error('Exact human approval is required before any network action.');
  let timer;
  const addresses = await Promise.race([
    resolveDns(u.hostname,{all:true,family:4}),
    new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('DNS timed out.')),4000);}),
  ]).finally(()=>clearTimeout(timer));
  if (!addresses.length || addresses.length > MAX || addresses.some(a=>!publicV4(a.address)))
    throw Error('Only public IPv4 destinations are supported; no request sent.');
  const result=await requestHead(u,addresses[0].address);
  return {mode:'passive-https-head',status:result.status,headerPresent:result.headerPresent,
    redirectsFollowed:false,requestBody:false,scopeExpanded:false};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length !== 3 || !process.stdin.isTTY) throw Error('Provide one URL and approve it interactively.');
    const u=exactTarget(process.argv[2]);
    const rl=createInterface({input:process.stdin,output:process.stderr});
    let approved;
    try { approved=await rl.question(`Type the exact URL to approve one HTTPS HEAD request to ${u.href}: `); }
    finally {rl.close();}
    console.log(JSON.stringify(await report(u.href,approved),null,2));
  } catch(e) {
    console.error('No live report issued. Check the URL, approval and connection.');
    process.exitCode=2;
  }
}

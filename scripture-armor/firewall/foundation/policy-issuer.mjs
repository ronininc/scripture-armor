// Reference server-side issuance. No HTTP listener, deployment, key persistence or billing changes.
import {sign} from 'node:crypto';
import {compilePolicy} from './firewall-core.mjs';
export function createPolicyIssuer({authorize, signKey, nextRevision, now=()=>Math.floor(Date.now()/1000)}) {
 if(typeof authorize!=='function'||typeof nextRevision!=='function'||signKey?.asymmetricKeyType!=='ed25519'||signKey.type!=='private')throw Error('issuer not provisioned');
 return async function issue(request,session) {
  // Trusted server authorization must bind authenticated subscription AND enrolled device.
  // Never accept membership flags/account ids/expiry from request content.
  if(!request||typeof request!=='object'||Array.isArray(request)||Object.keys(request).some(k=>!['deviceBinding','policy'].includes(k)))throw Error('invalid issuance request');
  const a=await authorize(session,request.deviceBinding);
  const at=now();
  if(a?.product!=='scripture-armor'||a.entitled!==true||a.deviceBinding!==request.deviceBinding||typeof a.deviceBinding!=='string'||!/^[A-Za-z0-9._:-]{1,128}$/.test(a.deviceBinding)||!Number.isSafeInteger(a.termEndsAt)||a.termEndsAt<=at)throw Error('membership or device not authorized');
  if(!request||Object.keys(request).some(k=>!['deviceBinding','policy'].includes(k)))throw Error('invalid issuance request');
  const draft=compilePolicy({...request.policy,revision:1});
  const revision=await nextRevision(a.deviceBinding); // atomic, durable server-side counter required
  if(!Number.isSafeInteger(revision)||revision<1)throw Error('invalid revision');
  const policy=compilePolicy({...draft,revision});
  const payload=Buffer.from(JSON.stringify({product:'scripture-armor',audience:'armor-outbound-policy/v1',deviceBinding:a.deviceBinding,issuedAt:at,entitlementEndsAt:a.termEndsAt,policy}));
  if(payload.length>512*1024)throw Error('policy too large');
  return Object.freeze({payload:payload.toString('base64'),signature:sign(null,payload,signKey).toString('base64')});
 };
}

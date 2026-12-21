import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {analyzeBoxedTree,PROFILES} from '../tools/ronin/boxed-defense/analyze.mjs';

const fixtures={
 'secret-scan':['token: fixture-only', 'boxed-plaintext-secret-key'],
 'credential-exposure':['password: fixture-only','boxed-plaintext-secret-key'],
 'sudoers':['Defaults !authenticate','boxed-sudoers-authenticate-disabled'],
 'forensic':['MDMP','boxed-forensic-artifact'],
 'sbom':['unused','boxed-sbom-manifest'],
 'attack-definition':['ATTACK_technique: sample','boxed-attack-definition'],
 'report-template':['report','boxed-report-template'],
 'lsass-indicator':['LSASS','boxed-lsass-indicator'],
 'graphql-schema':['type     Query','boxed-graphql-schema'],
 'ike-config':['conn   sample','boxed-ike-config'],
 'snmp-config':['community','boxed-snmp-config'],
};
const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'armor-specialized-eof-')));
try {
  const profiles=PROFILES.profiles.filter(p=>Object.hasOwn(fixtures,p.kind));
  assert.equal(profiles.length,32);
  const repeat='# harmless test padding only\n';
  const pad=repeat.repeat(Math.ceil(2*1024*1024/repeat.length));
  for(const p of profiles){
    const [marker, expected]=fixtures[p.kind], name=p.kind==='sbom'?'package.json':'fixture.txt';
    const fixture=path.join(root,name);
    const bytes=p.kind==='forensic'?marker+'\n'+pad:pad+marker+'\n';
    fs.writeFileSync(fixture,bytes,{mode:0o600,flag:'wx'});
    const findings=analyzeBoxedTree(root,p.id);
    assert.ok(findings.some(f=>f.id===expected),p.id+': missing '+expected);
    assert.ok(!findings.some(f=>f.id==='boxed-specialized-check-not-verified'),p.id);
    fs.unlinkSync(fixture);
  }
  const secret=profiles.find(p=>p.kind==='secret-scan');
  const f=path.join(root,'fixture.txt');
  const splitAt=256*1024;
  const pfx='x'.repeat(splitAt-3);
  fs.writeFileSync(f,pfx+'tok'+'en '+' '.repeat(2*1024*1024)+': '+' '.repeat(splitAt)+'fixture-only');
  assert.ok(analyzeBoxedTree(root,secret.id).some(r=>r.id==='boxed-plaintext-secret-key'));
  fs.writeFileSync(f,pfx+'tok'+'en '+' '.repeat(2*1024*1024)+': '+' '.repeat(splitAt));
  assert.ok(!analyzeBoxedTree(root,secret.id).some(r=>r.id==='boxed-plaintext-secret-key'));
  fs.writeFileSync(f,pad+'-----BEGIN '+'A '.repeat(splitAt)+'PRIVATE KEY-----');
  assert.ok(analyzeBoxedTree(root,secret.id).some(r=>r.id==='boxed-private-key-header'));
  const sudo=profiles.find(p=>p.kind==='sudoers');
  fs.writeFileSync(f,pad+'Defaults \\\n !authenticate\n');
  assert.ok(analyzeBoxedTree(root,sudo.id).some(r=>r.id==='boxed-sudoers-authenticate-disabled'));
  console.log('32 existing specialized profiles passed targeted large-file checks; negatives and chunk splits verified.');
}finally{ fs.rmSync(root,{recursive:true,force:true}); }

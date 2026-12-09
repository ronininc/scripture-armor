import test from 'node:test';
import assert from 'node:assert/strict';
import {findingProtectionContext, renderArmorDashboard} from '../dashboard-view.mjs';

test('defensive findings show a layer-specific next step without overstating mitigation',()=>{
  for (const layer of ['hardware','firmware','software','firewall','credentials','communication']) {
    const finding=findingProtectionContext({affectedLayer:layer},{installationFilesPresent:true,enforcementActive:true});
    assert.equal(finding.layer,layer);
    assert.match(finding.next,new RegExp(layer==='communication'?'channel':layer));
    assert.match(finding.proof,/No mitigation has been verified/);
  }
  assert.equal(findingProtectionContext({layer:'__proto__'}).layer,'Not identified');
  assert.equal(findingProtectionContext({message:'firmware looked safe',mitigated:true}).layer,'Not identified');
  const output=renderArmorDashboard({token:'fixture',termsText:'fixture',checkout:{download:'',discordMembership:''}});
  assert.match(output,/const findingProtectionContext=function findingProtectionContext/);
  assert.match(output,/renderFindings\(s\.feed\|\|\[\],s\.firewall\)/);
  assert.match(output,/Mitigation proof:/);
});

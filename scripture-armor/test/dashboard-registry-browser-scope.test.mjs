import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {renderArmorDashboard} from '../dashboard-view.mjs';

test('the emitted Check Activity pane can render in an isolated browser scope',()=>{
  const markup=renderArmorDashboard({token:'fixture',termsText:'Fixture',checkout:{download:'',discordMembership:''}});
  const js=markup.split('</main><script>')[1];
  assert.ok(js);
  const declarations=js.slice(js.indexOf('const TOOL_LABELS='),js.indexOf('const qa='));
  const body=js.slice(js.indexOf("let termKey="),js.indexOf("function renderFindings("));
  const coverage={textContent:''};
  const term={replaceChildren(){},append(){}};
  const document={querySelector:s=>s==='#terminal'?term:coverage,createElement:()=>({append(){}})};
  const context=vm.createContext({document});
  vm.runInContext(declarations+body,context);
  const fixture=vm.runInContext('({tool:TOOL_REGISTRY.tools.find(x=>x.availability==="live"&&x.inventoryOnly!==true), catalog:TOOL_REGISTRY.tools.find(x=>x.inventoryOnly===true), stage:TOOL_REGISTRY.stages[0].id})',context);
  assert.ok(fixture.tool && fixture.catalog);
  vm.runInContext('renderTerminal([])',context);
  assert.match(coverage.textContent,/No Live checks reported activity/);
  for(const state of ['completed','skipped','failed']){
    const event=id=>({type:'tool-activity',scan:'test',toolId:id,stage:fixture.stage,state});
    context.feed=[event(fixture.tool.id),event(fixture.catalog.id)];
    vm.runInContext('renderTerminal(feed)',context);
    assert.match(coverage.textContent,/^1 Live check/);
    assert.match(coverage.textContent,new RegExp('1 '+state));
  }
});

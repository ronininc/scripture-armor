import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {paintToolActivity,renderArmorDashboard,toolActivityRows} from '../dashboard-view.mjs';
import {stageStandaloneSources} from '../build-standalone.mjs';
import os from 'node:os';

const ROOT=path.resolve(new URL('..',import.meta.url).pathname);

test('tool activity is catalog-bound, current-run scoped, ordered, and not inferred from discovery',()=>{
  const feed=[
    {at:'2026-11-24T10:00:05Z',type:'tool-activity',run:'old',tool:'REA',state:'completed',status:'old'},
    {at:'2026-11-24T11:00:00Z',order:3,type:'tool-activity',run:'current',tool:'Armor Scan',state:'completed',status:'Done <literally> & safely'},
    {at:'2026-11-24T11:00:00Z',order:1,type:'tool-activity',run:'current',tool:'REA',state:'started',status:'Inspecting.'},
    {at:'2026-11-24T11:00:00Z',order:2,type:'tool-activity',run:'current',tool:'Ghidra',state:'skipped',status:'Not a binary.'},
    {at:'2026-11-24T11:00:04Z',type:'scan',run:'current',message:'A discovery is not activity.'},
    {at:'2026-11-24T11:00:05Z',type:'tool-activity',run:'current',tool:'Not In Catalog',state:'started',status:'ignored'},
    {at:'2026-11-24T11:00:06Z',type:'tool-activity',run:'current',tool:'REA',state:'running',status:'unsupported state'},
  ];
  const result=toolActivityRows(feed);
  assert.equal(result.run,'current');
  assert.deepEqual(result.rows.map(row=>[row.tool,row.state]),[['REA','started'],['Ghidra','skipped'],['Armor Scan','completed']]);
  assert.equal(result.rows[2].status,'Done <literally> & safely');
  assert.equal(result.reported,3);
  assert.deepEqual(toolActivityRows([]),{run:null,rows:[],reported:0});
});

test('terminal uses the packaged labels and inert text-only DOM rendering',()=>{
  const catalog=JSON.parse(fs.readFileSync(path.join(ROOT,'tool-catalog.json'),'utf8'));
  assert.deepEqual(catalog,['REA','Armor Scan','Ghidra','Sandbox Review','Device Protection']);
  assert.equal(new Set(catalog).size,catalog.length);
  const html=renderArmorDashboard({token:'fixture',logo:'',reportLogo:'',emblemMasks:{},termsText:'',checkout:{download:'#',discordMembership:'#'}});
  assert.match(html,/name\.textContent=item\.tool/);
  assert.match(html,/state\.textContent=item\.state\.toUpperCase/);
  assert.match(html,/term\.replaceChildren\(\)/);
  assert.match(html,/No tool activity has been reported for a scan run yet\./);
  assert.equal((html.match(/id="terminal"/g)||[]).length,1);
  assert.match(html,/data-pane="feed">SCAN<\/button>/);
  assert.match(html,/data-pane="feed"><div class="roster"[\s\S]*aria-label="Scan terminal"/);
  assert.doesNotMatch(html,/CODE TERMINAL|data-pane="terminal"/);
  const overview=html.slice(html.indexOf('data-pane="overview"'),html.indexOf('data-pane="findings"'));
  assert.doesNotMatch(overview,/id="terminal"|aria-label="Scan terminal"/);
  assert.doesNotMatch(html,/TOOL_FOR_EVENT/);
  const renderer=html.slice(html.indexOf('function renderTerminal'),html.indexOf('function renderFindings'));
  assert.doesNotMatch(renderer,/fetch\(|call\(|innerHTML|onclick|postMessage/);
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'armor-tool-catalog-package-'));
  try{
    const staged=path.join(temp,'armor');stageStandaloneSources(staged);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(staged,'tool-catalog.json'),'utf8')),catalog);
  }finally{fs.rmSync(temp,{recursive:true,force:true});}
});

test('actual terminal painter replays visible text literally and renders its empty state',()=>{
  class Element {constructor(tag){this.tag=tag;this.className='';this.textContent='';this.children=[];this.scrollTop=0;this.scrollHeight=17;}append(...items){this.children.push(...items);}replaceChildren(){this.children=[];}}
  const document={createElement:tag=>new Element(tag)},term=new Element('div'),coverage=new Element('p');
  const activity={run:'fixture',reported:2,rows:[
    {tool:'REA',state:'started',status:'Inspecting <fixture> & preserving text.'},
    {tool:'Armor Scan',state:'failed',status:'Fixture stopped safely.'},
  ]};
  paintToolActivity(document,term,coverage,activity);
  assert.deepEqual(term.children.map(line=>line.children.map(part=>part.textContent)),[
    ['REA','STARTED · Inspecting <fixture> & preserving text.'],
    ['Armor Scan','FAILED · Fixture stopped safely.'],
  ]);
  assert.equal(coverage.textContent,'2 tools reported activity this run.');
  assert.equal(term.scrollTop,17);
  paintToolActivity(document,term,coverage,activity);
  assert.equal(term.children.length,2,'refresh replay replaces rows instead of duplicating them');
  paintToolActivity(document,term,coverage,{run:null,reported:0,rows:[]});
  assert.equal(term.children.length,1);assert.equal(term.children[0].className,'tline dim');
  assert.equal(term.children[0].textContent,'No tool activity has been reported for a scan run yet.');
  assert.equal(coverage.textContent,'No tools reported activity this run.');
});

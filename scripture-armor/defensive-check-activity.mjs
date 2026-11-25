import TOOL_REGISTRY from './tool-registry.json' with {type:'json'};

const PHASE_STATE=Object.freeze({start:'started',done:'completed',skip:'skipped',fail:'failed'});
const clean=value=>String(value??'').replace(/[\r\n\t]+/g,' ').replace(/\s+/g,' ').trim().slice(0,120);

export function registryCounts(registry=TOOL_REGISTRY) {
  return {
    total:registry.tools.length,
    live:registry.tools.filter(tool=>tool.availability==='live'&&tool.inventoryOnly!==true).length,
    catalogOnly:registry.tools.filter(tool=>tool.inventoryOnly===true).length,
    unverified:registry.tools.filter(tool=>tool.availability==='unverified').length,
  };
}

export function isLiveCheck(tool,registry=TOOL_REGISTRY) {
  const entry=typeof tool==='string'?registry.tools.find(item=>item.id===tool):tool;
  return Boolean(entry&&entry.inventoryOnly!==true&&entry.availability==='live');
}

// The recorder accepts only progress emitted by an already-running defensive
// check. It cannot start a check and silently drops catalog-only or unverified
// IDs. Its report is made from the exact normalized events sent to the UI.
export function createDefensiveCheckRecorder({scan,link,label=link,registry=TOOL_REGISTRY,emit=()=>{}}) {
  if(typeof scan!=='string'||!scan||typeof link!=='string'||!link)throw Error('check activity requires a scan and link');
  const tools=new Map(registry.tools.map(tool=>[tool.id,tool])),events=[];
  const progress=event=>{
    const tool=tools.get(event?.tool),state=PHASE_STATE[event?.phase];
    if(!tool||tool.surface==='local-file'||!state||!isLiveCheck(tool,registry))return false;
    const normalized={scan,run:scan,link,linkLabel:clean(label)||link,toolId:tool.id,stage:tool.defaultStage,state,status:clean(event.detail)};
    events.push(normalized);emit(normalized);return true;
  };
  const report=()=>{
    const checks=[];
    for(const event of events){let row=checks.find(item=>item.id===event.toolId);if(!row){row={id:event.toolId,name:tools.get(event.toolId).displayName,state:event.state,status:event.status};checks.push(row);}else{row.state=event.state;row.status=event.status;}}
    return {schema:'scripture-armor.defensive-check-report/1',scan,link,label:clean(label)||link,checks,counts:{completed:checks.filter(x=>x.state==='completed').length,skipped:checks.filter(x=>x.state==='skipped').length,failed:checks.filter(x=>x.state==='failed').length}};
  };
  return {progress,report,events};
}

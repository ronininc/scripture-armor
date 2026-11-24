import fs from 'node:fs';
import path from 'node:path';
import TOOL_REGISTRY from './tool-registry.json' with {type:'json'};

export const REQUIRED_DEFENSIVE_TOOLS=Object.freeze({
  'format-inspection':{implementation:'review-worker.mjs',dependencies:['agnostic-review.mjs','review-presentation.mjs']},
  'source-scan':{implementation:'review-worker.mjs',dependencies:['scan.mjs']},
  'rea-inspection':{implementation:'review-worker.mjs',dependencies:['rea/rea.mjs','rea/rea-rules.mjs']},
});

const reasons=Object.freeze({
  archive:'Archive-only evaluation evidence; no reviewed packaged defensive implementation. Payload execution and bundling are prohibited.',
  binary:'A defensive implementation exists, but this commit has no safe installed-candidate result for the pinned Ghidra lane; it is unsupported by this acceptance roster.',
  execution:'Executes reviewed content in a sandbox and is outside this read-only defensive roster; excluded from this release proof.',
});

export function reconcileDefensiveRoster(registry=TOOL_REGISTRY) {
  const seen=new Map();
  return registry.tools.map(tool=>{
    const key=tool.displayName.toLowerCase().replace(/[^a-z0-9]+/g,' ').trim(),first=seen.get(key);seen.set(key,first||tool.id);
    if(first)return {...tool,disposition:'duplicate',reason:`Duplicates ${first}; one reviewed implementation is packaged.`};
    if(REQUIRED_DEFENSIVE_TOOLS[tool.id])return {...tool,disposition:'required',reason:'Reviewed read-only implementation with a stable event ID and safe two-link result proof.',...REQUIRED_DEFENSIVE_TOOLS[tool.id]};
    if(tool.id==='binary-analysis')return {...tool,disposition:'unsupported',reason:reasons.binary};
    if(tool.id==='execution-pass')return {...tool,disposition:'excluded',reason:reasons.execution};
    return {...tool,disposition:'excluded',reason:reasons.archive};
  });
}

export function assertRequiredDefensiveRoster(root,registry=TOOL_REGISTRY) {
  const rows=reconcileDefensiveRoster(registry),problems=[];
  for(const [id,contract] of Object.entries(REQUIRED_DEFENSIVE_TOOLS)){
    const row=rows.find(item=>item.id===id);
    if(!row||row.disposition!=='required'||row.availability!=='live')problems.push(`${id}: registry entry is missing or not Live`);
    for(const rel of [contract.implementation,...contract.dependencies])if(!fs.existsSync(path.join(root,rel)))problems.push(`${id}: packaged implementation missing ${rel}`);
  }
  const worker=fs.existsSync(path.join(root,'review-worker.mjs'))?fs.readFileSync(path.join(root,'review-worker.mjs'),'utf8'):'';
  for(const id of Object.keys(REQUIRED_DEFENSIVE_TOOLS))if(!worker.includes(`tool:'${id}'`))problems.push(`${id}: stable event ID is only a display label`);
  if(problems.length)throw Error(`required defensive roster incomplete: ${problems.join('; ')}`);
  return {schema:'scripture-armor.defensive-roster/1',counts:Object.fromEntries(['required','duplicate','unsupported','excluded'].map(kind=>[kind,rows.filter(row=>row.disposition===kind).length])),rows};
}

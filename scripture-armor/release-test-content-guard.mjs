// Inspection only. This gate does not strip, sign, notarize, or publish a bundle.
export function assertNoReleaseTests(records) {
  if (!Array.isArray(records) || records.length === 0) throw Error('release refused: bundle inventory is missing');
  let count=0;
  const sample=[];
  for(const row of records) {
    const value=row?.path;
    if(typeof value!=='string'||!value||/[\\\u0000-\u001f]/.test(value)) throw Error('release refused: invalid inventory path');
    const parts=value.split('/');
    if(parts.some(x=>!x||x==='.'||x==='..')) throw Error('release refused: unsafe inventory path');
    const file=parts.at(-1);
    const isTest=parts.slice(0,-1).some(x=>/^(?:tests?|__tests__|fixtures?|__fixtures__|testdata|coverage)$/i.test(x)) ||
      /(?:^|\.)(?:test|spec)\.(?:mjs|cjs|js|ts|tsx|jsx|py|json)$/i.test(file);
    if(isTest){count++;if(sample.length<5)sample.push(value);}
  }
  if(count) throw Error('release refused: '+count+' test or fixture files in runtime inventory ('+sample.join(', ')+')');
  return records.length;
}

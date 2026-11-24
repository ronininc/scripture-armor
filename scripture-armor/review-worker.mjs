// Fixed static-analysis worker. Its parent MUST enforce the OS sandbox; this
// program never imports, executes, renders or installs the uploaded artifact.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {inspectAgnostic} from './agnostic-review.mjs';
import {explainReview} from './review-presentation.mjs';
import {scanSourceText,scanFile,DEFAULT_POLICY} from './scan.mjs';
const [input,scratch,name]=process.argv.slice(2);
// Stage progress for the sandbox review terminal: one JSON line per
// real stage boundary on stderr (stdout carries only the result).
// The parent lanes parse these lines and forward them; a parent that
// ignores stderr loses nothing but the display.
const progress=event=>{try{process.stderr.write(JSON.stringify({armorProgress:event})+'\n');}catch{}};
try {
  if(!path.isAbsolute(input||'')||!path.isAbsolute(scratch||'')||!name||name.length>256)throw Error('invalid review request');
  const bytes=fs.readFileSync(input);
  progress({tool:'format-inspection',phase:'start'});
  const parsed=inspectAgnostic(bytes,name),findings=[];
  progress({tool:'format-inspection',phase:'done',detail:parsed.format+' · '+parsed.kind});
  if(!parsed.texts.length)progress({tool:'source-scan',phase:'skip',detail:'No readable source text was available'});
  for(const item of parsed.texts){
    progress({tool:'source-scan',phase:'start',detail:item.name});
    const report=scanSourceText(item.text,item.name,crypto.createHash('sha256').update(item.text).digest('hex'));
    for(const f of report.findings)if(findings.length<100)findings.push({rule:f.rule,severity:f.severity,title:f.rule.replace(/[-_]+/g,' '),basis:f.basis,location:f.location,detail:f.detail,excerpt:f.excerpt,...(f.explanation?{explanation:f.explanation}:{})});
    progress({tool:'source-scan',phase:'done',detail:item.name+' — '+report.findings.length+' pattern finding'+(report.findings.length===1?'':'s')});
  }
  let rea=null;
  const here=path.dirname(fileURLToPath(import.meta.url));
  const reaFile=[path.join(here,'rea','rea.mjs'),path.join(here,'..','lib','rea.mjs')].find(p=>fs.existsSync(p));
  if(reaFile){
    progress({tool:'rea-inspection',phase:'start'});
    try{
      const scanner=await import(pathToFileURL(reaFile));
      const result=scanner.inspect([input]);
      if(result.scanned>0){
        rea={verdict:result.verdict};
        progress({tool:'rea-inspection',phase:'done',detail:'verdict '+result.verdict});
      }else{
        parsed.limitations.push('REA did not read any files.');
        progress({tool:'rea-inspection',phase:'skip',detail:'REA did not read any files'});
      }
    }catch{
      parsed.limitations.push('REA inspection did not complete.');
      progress({tool:'rea-inspection',phase:'fail',detail:'did not complete'});
    }
  }
  else {parsed.limitations.push('REA inspection is unavailable.');progress({tool:'rea-inspection',phase:'skip',detail:'REA inspection is unavailable in this build'});}
  let binary=null;
  if(parsed.kind==='binary') {
    progress({tool:'binary-analysis',phase:'start'});
    try {const result=await scanFile(input,{storeDir:scratch,policy:{...DEFAULT_POLICY,scan:{...DEFAULT_POLICY.scan,timeout_s:15}}});binary=result.record;progress({tool:'binary-analysis',phase:'done',detail:'verdict '+(binary?.verdict||'unknown')});}
    catch{parsed.limitations.push('Binary analysis could not complete inside the sandbox; not marked clean.');progress({tool:'binary-analysis',phase:'fail',detail:'could not complete — not marked clean'});}
  }
  const limited=parsed.limitations.length>0;
  const result={schema:'scripture-armor.file-review/1',contentSha256:crypto.createHash('sha256').update(bytes).digest('hex'),format:parsed.format,kind:parsed.kind,
    status:limited?'limited':'reviewed_static',limitations:parsed.limitations,findings,
    ...(parsed.shortfalls&&parsed.shortfalls.length?{shortfalls:parsed.shortfalls}:{}),
    activeContent:parsed.activeContent,entries:parsed.entries??null,
    rea,binary:binary?{verdict:binary.verdict,confidence:binary.confidence??null}:null,
    commandAuthority:false,targetExecuted:false,priority:os.getPriority()};
  const presentation=explainReview(result,parsed,bytes);bytes.fill(0);
  process.stdout.write(JSON.stringify({...result,...presentation}));
}catch{process.stderr.write('Static file review failed.');process.exitCode=1;}

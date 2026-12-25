import test from 'node:test';
import assert from 'node:assert/strict';
import {buildReport,renderReport,sanitizeReport,incompleteReport,MAX_FINDINGS} from '../src/report.mjs';
import {main,parseArgs} from '../src/cli.mjs';

const A='a'.repeat(40), B='b'.repeat(64), C='c'.repeat(40), D='d'.repeat(40);
const empty={complete:true,counts:{refs:0,commits:0,blobs:0,staged:0,skipped:0},blobs:[],commits:[],refs:[],tags:[],limitations:[]};
const none=()=>({findings:[],skipped:false});
const scanners={scanContent:none,scanPath:()=>[],scanCommitMetadata:none,scanTagMetadata:none,scanWorkflow:none};
const item=(ruleId,severity='high',line=1)=>({ruleId,severity,line});
const json=report=>JSON.parse(renderReport(report,'json'));
const capture=()=>{let stdout='',stderr='';return {io:{stdout:{write:x=>stdout+=x},stderr:{write:x=>stderr+=x}},read:()=>({stdout,stderr})};};

test('report schema, fixed counts and no claims outside the examined scope',()=>{
  const report=json(buildReport(empty,scanners));
  assert.equal(report.schemaVersion,1);
  assert.equal(report.scope,'local-git-refs-and-index');
  assert.equal(report.complete,true);
  assert.deepEqual(report.counts,empty.counts);
  assert.deepEqual(report.summary,{high:0,medium:0,low:0,total:0});
  assert.equal(report.findings.length,0);
  assert.match(renderReport(report),/No suspected indicators in examined data/);
  assert.ok(report.notes.some(x=>x.includes('not proof')));
});

test('historical/index aliases deduplicate path and exact workflow rules, not object subjects',()=>{
  const repo={...empty,counts:{...empty.counts,refs:1,commits:1,blobs:2,staged:1},
    blobs:[{oid:A,bytes:Buffer.from('fixture'),paths:[
      {path:'.github/workflows/SECRET_FILE.yml',source:'history'},
      {path:'.github/workflows/SECRET_FILE.yml',source:'index'},
      {path:'SECRET_FILE.pem',source:'history'}]},
    {oid:B,bytes:Buffer.from('fixture'),paths:[{path:'.github/workflows/nested/ignored.yml',source:'history'}]}],
    commits:[{oid:C,bytes:Buffer.from('SECRET_EMAIL')}],refs:[{oid:C,name:'SECRET_REF'}],
    tags:[{oid:D,bytes:Buffer.from('SECRET_TAG')}]};
  let workflowCalls=0;
  const report=buildReport(repo,{
    scanContent:()=>({findings:[item('github-token')],skipped:false}),
    scanPath:()=>[item('path-private-key')],
    scanWorkflow:()=>{workflowCalls++;return {findings:[item('workflow-unpinned-action','medium')],skipped:false};},
    scanCommitMetadata:()=>({findings:[item('commit-non-noreply-identity','medium')],skipped:false}),
    scanTagMetadata:()=>({findings:[item('tag-non-noreply-identity','medium')],skipped:false}),
  });
  assert.equal(report.complete,true);
  assert.equal(workflowCalls,1);
  assert.equal(report.findings.filter(x=>x.subject==='workflow').length,1);
  assert.equal(report.findings.filter(x=>x.subject==='path').length,4);
  assert.equal(report.findings.filter(x=>x.subject==='tag').length,2);
  assert.ok(report.findings.some(x=>x.subject==='tag'&&x.ruleId==='tag-non-noreply-identity'));
  assert.equal(report.findings.filter(x=>x.subject==='ref').length,1);
  assert.equal(report.findings.filter(x=>x.subject==='commit').length,2);
  for(const fmt of ['markdown','json']) {
    const output=renderReport(report,fmt);
    assert.doesNotMatch(output,/SECRET_|\.github\/workflows|fixture/);
  }
});

test('scanner skips and reader limitations fail closed using only controlled codes',()=>{
  const repo={...empty,complete:false,counts:{...empty.counts,blobs:1,skipped:1},limitations:['byte_limit'],
    blobs:[{oid:A,bytes:Buffer.from('SECRET_BINARY'),paths:[]}]};
  const report=buildReport(repo,{...scanners,scanContent:()=>({findings:[],skipped:true,reason:'binary'})});
  assert.equal(report.complete,false);
  assert.equal(report.counts.skipped,2);
  assert.deepEqual(report.limitations,['binary','byte_limit']);
  assert.doesNotMatch(renderReport(report,'json'),/SECRET_BINARY/);
});

test('malformed report and scanner outputs cannot inject arbitrary sensitive strings',()=>{
  const fixture={...empty,counts:{...empty.counts,blobs:1},blobs:[{oid:A,bytes:Buffer.from('SECRET_RAW'),paths:[]}]};
  const bad=buildReport(fixture,{...scanners,scanContent:()=>({findings:[
    item('secret-value-should-not-leak'),{ruleId:'github-token',severity:'high',line:1,['se'+'cret']:'SECRET_VALUE'},
  ],skipped:true,reason:'SECRET_REASON'})});
  const malformed={...bad,notes:['SECRET_NOTE'],limitations:[...bad.limitations,'SECRET_LIMIT'],extra:'SECRET_EXTRA',
    findings:[...bad.findings,{ruleId:'github-token',severity:'high',subject:'blob',oid:'SECRET_OID'}]};
  for(const fmt of ['markdown','json']){
    const out=renderReport(malformed,fmt);
    assert.doesNotMatch(out,/SECRET_|secret-value/);
    assert.match(out,/report-invalid-input/);
  }
  assert.equal(json(malformed).complete,false);
  assert.equal(json(malformed).summary.total,1);
  assert.equal(json(buildReport({...empty,counts:{...empty.counts,blobs:1}},scanners)).complete,false);
});

test('finding limit is explicit and deterministic for identical input',()=>{
  const repo={...empty,counts:{...empty.counts,blobs:1},blobs:[{oid:A,bytes:Buffer.from('fixture'),paths:[]}]};
  const scanContent=()=>({findings:Array.from({length:MAX_FINDINGS+1},(_,i)=>item('credential-assignment','medium',i+1)),skipped:false});
  const report=buildReport(repo,{...scanners,scanContent});
  assert.equal(report.complete,false);
  assert.equal(report.findings.length,MAX_FINDINGS);
  assert.ok(report.limitations.includes('report-finding-limit'));
  assert.equal(renderReport(report,'json'),renderReport(report,'json'));
});

test('renderer never trusts raw totals, order, extras, notes or paths',()=>{
  const input={schemaVersion:1,complete:true,scope:'local-git-refs-and-index',counts:empty.counts,
    summary:{high:999},findings:[
      {ruleId:'workflow-unpinned-action',severity:'medium',subject:'workflow',oid:A,line:5,path:'SECRET_PATH'},
      {ruleId:'aws-access-id',severity:'high',subject:'blob',oid:B,line:1,value:'SECRET_VALUE'},
    ],limitations:[],notes:['SECRET_NOTE']};
  const report=sanitizeReport(input);
  assert.deepEqual(report.summary,{high:1,medium:1,low:0,total:2});
  assert.equal(report.findings[0].ruleId,'aws-access-id');
  assert.doesNotMatch(renderReport(input,'json'),/SECRET_/);
  assert.equal(renderReport(input,'json'),renderReport({...input,findings:[...input.findings].reverse()},'json'));
});

test('strict arguments require explicit repo, with standalone help/version',()=>{
  assert.deepEqual(parseArgs(['--format','json','--repo','folder with spaces']),{command:'scan',repo:'folder with spaces',format:'json'});
  assert.deepEqual(parseArgs(['--repo','.']),{command:'scan',repo:'.',format:'markdown'});
  for(const argv of [[],['--repo'],['--repo','a','--repo','b'],['--repo','a','--format','html'],['--help','--repo','a'],['--format','json'],['--repo','a\u001b'],['--repo','--help'],['--repo','a','extra']]) assert.throws(()=>parseArgs(argv));
});

test('CLI emits correct status, sanitized processing failure and no implicit scan',async()=>{
  let calls=0;
  const deps={readRepository:async()=>{calls++;return empty;},scanners};
  let cap=capture();
  assert.equal(await main([],cap.io,deps),2);
  assert.equal(calls,0);
  cap=capture(); assert.equal(await main(['--help'],cap.io,deps),0); assert.equal(calls,0);
  cap=capture(); assert.equal(await main(['--repo','sample','--format','json'],cap.io,deps),0);
  assert.equal(JSON.parse(cap.read().stdout).complete,true);
  cap=capture();
  const suspect={...empty,counts:{...empty.counts,blobs:1},blobs:[{oid:A,bytes:Buffer.from('SECRET_RAW'),paths:[]}]};
  assert.equal(await main(['--repo','sample','--format','json'],cap.io,{readRepository:async()=>suspect,
    scanners:{...scanners,scanContent:()=>({findings:[item('github-token')],skipped:false})}}),1);
  assert.equal(JSON.parse(cap.read().stdout).summary.total,1);
  cap=capture();
  assert.equal(await main(['--repo','PRIVATE_ARG','--format','json'],cap.io,{readRepository:async()=>{throw Error('PRIVATE_GIT_STDERR');},scanners}),2);
  assert.doesNotMatch(cap.read().stdout+cap.read().stderr,/PRIVATE_/);
  assert.equal(JSON.parse(cap.read().stdout).complete,false);
  assert.equal(json(incompleteReport()).complete,false);
});

test('annotated tag metadata coverage fails closed if scanner is missing',()=>{
  const repo={...empty,tags:[{oid:D,bytes:Buffer.from('SECRET_TAG_IDENTITY')}]};
  const report=buildReport(repo,{...scanners,scanTagMetadata:undefined});
  assert.equal(report.complete,false);
  assert.ok(report.limitations.includes('scanner-error'));
  assert.doesNotMatch(renderReport(report,'json'),/SECRET_TAG_IDENTITY/);
});

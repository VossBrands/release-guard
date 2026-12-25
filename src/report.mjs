// Reports are intentionally narrower than repository objects. No raw names,
// identities, matched values, snippets, commands, or diagnostics are rendered.
const SEVERITIES = new Set(['high','medium','low']);
const SUBJECTS = new Set(['blob','path','commit','tag','ref','workflow']);
const COUNT_KEYS = ['refs','commits','blobs','staged','skipped'];
const OID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
export const MAX_FINDINGS = 1000;

// Exact allowlists prevent malformed scanner output from becoming report text.
const RULE_IDS = new Set([
  'github-token','aws-access-id','google-api-key','private-key-header','openai-token',
  'stripe-secret-key','jwt-token','bearer-token','credential-assignment','credential-url',
  'path-env-file','path-auth-config','path-private-key','path-certificate-or-keystore',
  'path-credentials-file','path-database-or-dump','commit-non-noreply-identity',
  'commit-malformed-identity','tag-non-noreply-identity','tag-malformed-identity','workflow-pull-request-target','workflow-write-all',
  'workflow-write-permission','workflow-checkout-persist-credentials','workflow-unpinned-action',
]);
const LIMIT_CODES = new Set([
  'invalid-input','too-large','binary','invalid-utf8','finding-limit',
  'invalid_repository','unsafe_repository','unsupported_repository','git_failure','time_limit',
  'output_limit','commit_limit','blob_limit','path_limit','byte_limit','object_limit',
  'unsupported_entry','invalid_git_output',
  'input-invalid','input-too-large','input-binary','input-invalid-utf8','header-incomplete',
  'line-too-long','too-many-findings','report-invalid-input','report-finding-limit',
  'reader-error','reader-incomplete','scanner-skipped','scanner-error',
]);

const NOTES = Object.freeze([
  'Findings are suspected indicators for review, not confirmed leaks or vulnerabilities.',
  'Only accessible local Git refs and the index are examined; untracked files, remote logs, remote objects, and deleted or unreachable history are outside the scope.',
  'Existing ref names and annotated tag metadata are checked; an unborn symbolic HEAD name is not an existing ref and is excluded.',
  'Object IDs and line numbers are clues for local investigation. Use git log --all --find-object=<oid> or git ls-files --stage locally; do not publish matching content.',
  'Skipped or unavailable objects may also omit associated path checks. A zero-finding result is not proof that a repository is safe; detection is heuristic.',
  'Keep reports private; even object identifiers can reveal information about a repository.',
]);

function isCount(value) { return Number.isSafeInteger(value) && value >= 0; }
function validOid(value) { return typeof value === 'string' && OID.test(value); }
function compare(a,b) { return a < b ? -1 : a > b ? 1 : 0; }
function rank(value) { return ['high','medium','low'].indexOf(value); }
function sortFindings(a,b) {
  return rank(a.severity)-rank(b.severity) || compare(a.ruleId,b.ruleId) ||
    compare(a.subject,b.subject) || compare(a.oid,b.oid) || (a.line??0)-(b.line??0);
}
function findingKey(value) { return [value.ruleId,value.subject,value.oid,value.line??0].join(':'); }

function reportState(complete = true) {
  const counts = Object.fromEntries(COUNT_KEYS.map(key => [key,0]));
  const limitations = new Set();
  const findings = new Map();
  return {
    counts,limitations,findings,complete,
    incomplete(code, count = false) {
      this.complete = false;
      limitations.add(LIMIT_CODES.has(code) ? code : 'report-invalid-input');
      if (count && counts.skipped < Number.MAX_SAFE_INTEGER) counts.skipped++;
    },
    add(item) {
      if (!item || !RULE_IDS.has(item.ruleId) || !SEVERITIES.has(item.severity) ||
          !SUBJECTS.has(item.subject) || !validOid(item.oid) ||
          (item.line !== undefined && (!Number.isSafeInteger(item.line) || item.line < 1))) {
        this.incomplete('report-invalid-input',true); return;
      }
      const safe={ruleId:item.ruleId,severity:item.severity,subject:item.subject,oid:item.oid};
      if (item.line !== undefined) safe.line=item.line;
      const key=findingKey(safe), prior=findings.get(key);
      if (prior) {
        if (rank(safe.severity)<rank(prior.severity)) findings.set(key,safe);
        return;
      }
      if (findings.size >= MAX_FINDINGS) {
        if (!limitations.has('report-finding-limit')) this.incomplete('report-finding-limit',true);
        return;
      }
      findings.set(key,safe);
    },
    finish() {
      if (counts.skipped) this.complete=false;
      if (!this.complete && !limitations.size) limitations.add('reader-incomplete');
      const ordered=[...findings.values()].sort(sortFindings);
      const summary={high:0,medium:0,low:0,total:ordered.length};
      for (const finding of ordered) summary[finding.severity]++;
      return {schemaVersion:1,complete:this.complete,scope:'local-git-refs-and-index',
        counts:{...counts},summary,findings:ordered,limitations:[...limitations].sort(compare),notes:[...NOTES]};
    },
  };
}

function absorbMetadata(state, input) {
  if (!input || typeof input !== 'object') { state.incomplete('report-invalid-input',true); return; }
  if (input.complete === false) state.complete=false;
  else if (input.complete !== true) state.incomplete('report-invalid-input',true);
  let badCounts=0;
  for (const key of COUNT_KEYS) {
    if (isCount(input.counts?.[key])) state.counts[key]=input.counts[key];
    else badCounts++;
  }
  for (let n=0;n<badCounts;n++) state.incomplete('report-invalid-input',true);
  if (!Array.isArray(input.limitations)) state.incomplete('report-invalid-input',true);
  else for (const code of input.limitations) {
    if (LIMIT_CODES.has(code)) state.incomplete(code);
    else state.incomplete('report-invalid-input',true);
  }
}

function scan(state, fn, input, subject, oid, omitLine=false, pathOnly=false) {
  if (typeof fn !== 'function') { state.incomplete('scanner-error',true); return; }
  try {
    const result = fn(input);
    const findings = pathOnly ? result : result?.findings;
    if (!Array.isArray(findings)) { state.incomplete('report-invalid-input',true); return; }
    if (!pathOnly) {
      if (result.skipped === true) state.incomplete(LIMIT_CODES.has(result.reason) ? result.reason : 'scanner-skipped',true);
      else if (result.skipped !== false) state.incomplete('report-invalid-input',true);
    }
    for (const item of findings) {
      if (!item || typeof item !== 'object') { state.incomplete('report-invalid-input',true); continue; }
      state.add({ruleId:item.ruleId,severity:item.severity,subject,oid,
        line:omitLine ? undefined : item.line});
    }
  } catch { state.incomplete('scanner-error',true); }
}

/** Apply supplied, pure scanners to a validated local repository snapshot. */
export function buildReport(repository, scanners = {}) {
  const s=reportState();
  absorbMetadata(s,repository);
  function entries(key) {
    if (Array.isArray(repository?.[key])) {
      if (['refs','commits','blobs'].includes(key) && repository[key].length!==s.counts[key]) s.incomplete('report-invalid-input',true);
      return repository[key];
    }
    s.incomplete('report-invalid-input',true); return [];
  }
  for (const blob of entries('blobs')) {
    if (!validOid(blob?.oid) || !Buffer.isBuffer(blob?.bytes) || !Array.isArray(blob?.paths)) {
      s.incomplete('report-invalid-input',true); continue;
    }
    scan(s,scanners.scanContent,blob.bytes,'blob',blob.oid);
    let workflow=false;
    for (const path of blob.paths) {
      if (typeof path?.path !== 'string' || !['history','index'].includes(path.source)) {
        s.incomplete('report-invalid-input',true); continue;
      }
      scan(s,scanners.scanPath,path.path,'path',blob.oid,true,true);
      scan(s,scanners.scanContent,path.path,'path',blob.oid,true);
      workflow ||= /^\.github\/workflows\/[^/]+\.(?:yml|yaml)$/.test(path.path);
    }
    if (workflow) scan(s,scanners.scanWorkflow,blob.bytes,'workflow',blob.oid);
  }
  for (const [key,subject] of [['commits','commit'],['tags','tag'],['refs','ref']]) {
    for (const object of entries(key)) {
      if (!validOid(object?.oid) || (subject==='ref' ? typeof object.name!=='string' : !Buffer.isBuffer(object.bytes))) {
        s.incomplete('report-invalid-input',true); continue;
      }
      scan(s,scanners.scanContent,subject==='ref'?object.name:object.bytes,subject,object.oid,subject==='ref');
      if (subject==='commit') scan(s,scanners.scanCommitMetadata,object.bytes,subject,object.oid);
      if (subject==='tag') scan(s,scanners.scanTagMetadata,object.bytes,subject,object.oid);
    }
  }
  return s.finish();
}

export function incompleteReport() {
  const s=reportState(false);
  s.incomplete('reader-error',true);
  return s.finish();
}

/** Defense in depth for callers handing the renderer an arbitrary object. */
export function sanitizeReport(input) {
  const s=reportState();
  absorbMetadata(s,input);
  if (input?.schemaVersion!==1 || input?.scope!=='local-git-refs-and-index') s.incomplete('report-invalid-input',true);
  if (!Array.isArray(input?.findings)) s.incomplete('report-invalid-input',true);
  else for (const item of input.findings) s.add(item);
  return s.finish();
}

export function renderReport(input, format='markdown') {
  if (!['json','markdown'].includes(format)) throw new TypeError('Invalid report format.');
  const report=sanitizeReport(input);
  if (format==='json') return JSON.stringify(report,null,2)+'\n';
  const out=['# Voss Release Guard','','Scope: local Git refs and index only.',
    `Status: ${report.complete?'complete for examined scope':'incomplete; review limitations'}`,'',
    '## Summary','',
    `Refs: ${report.counts.refs}; commits: ${report.counts.commits}; blobs: ${report.counts.blobs}; staged entries: ${report.counts.staged}; skipped: ${report.counts.skipped}.`,
    `Suspected findings: ${report.summary.total} (high: ${report.summary.high}; medium: ${report.summary.medium}; low: ${report.summary.low}).`,
    '','## Findings',''];
  if (!report.findings.length) out.push('No suspected indicators in examined data.');
  else {
    out.push('| Severity | Rule | Subject | Object ID | Line |','| --- | --- | --- | --- | --- |');
    for (const f of report.findings) out.push(`| ${f.severity} | ${f.ruleId} | ${f.subject} | \`${f.oid}\` | ${f.line??'—'} |`);
  }
  out.push('','## Limitations','');
  if (!report.limitations.length) out.push('No additional processing limitations recorded.');
  else for (const code of report.limitations) out.push(`- ${code}`);
  out.push('', '## Notes','',...report.notes.map(note => '- '+note),'');
  return out.join('\n');
}

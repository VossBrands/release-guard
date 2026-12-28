// Static indicators only. A match never authenticates or validates a credential.
// This module neither reads files nor returns matched text.
export const MAX_SCAN_BYTES = 256 * 1024;
export const MAX_FINDINGS = 1000;

const FORMATS = [
  ['github-token','high', /(?<![\w])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{70,110})(?![\w])/],
  ['aws-access-id','high', /(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])/],
  ['google-api-key','high', /(?<![\w-])AIza[A-Za-z0-9_-]{35}(?![\w-])/],
  ['private-key-header','high', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE\x20KEY BLOCK-----/],
  ['openai-token','high', /(?<![\w-])sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,220}(?![\w-])/],
  ['stripe-secret-key','high', /(?<![\w])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}(?![\w])/],
  ['jwt-token','medium', /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,4096}\.eyJ[A-Za-z0-9_-]{5,4096}\.[A-Za-z0-9_-]{8,4096}(?![A-Za-z0-9_-])/],
];

// Generic context checks intentionally favor simple, bounded literal forms.
const BEARER = /\bBearer[ \t]+([A-Za-z0-9._~+/-]{16,512}={0,2})(?![A-Za-z0-9._~+/=-])/gi;
const ASSIGN = /(?:^|[^\w.-])(?:["']?)(?:password|passwd|pwd|secret|api[_-]?key|(?:access|auth|refresh|api|github|openai|stripe|cloudflare)[_-]?token|client[_-]?secret|private[_-]?key)(?:["']?)[ \t]*[:=][ \t]*(?:"([^"\r\n]{4,256})"|'([^'\r\n]{4,256})'|([A-Za-z0-9_~+./=@%!-]{6,256})(?=$|[ \t,;#}\]]))/gi;
const URL_CREDS = /\b(?:https?|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/([^\s/@:]{1,128}):([^\s/@]{1,256})@(?=[A-Za-z0-9\[])/gi;

function placeholder(value) {
  const s = value.trim();
  if (!s || /^(.)\1{3,}$/u.test(s)) return true;
  if (/^(?:<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|\*{4,})$/.test(s)) return true;
  if (/^(?:true|false|null|undefined|none|redacted|masked|example|sample|dummy|placeholder|changeme|change[-_ ]?me|replace[-_ ]?me|password|secret|token|your[-_ ]?(?:password|secret|token|api[-_ ]?key|access[-_ ]?token)|insert[-_ ]?(?:password|secret|token|api[-_ ]?key)|not[-_ ]?set)$/i.test(s)) return true;
  if (/^(?:example|dummy|sample|fake|placeholder)[-_ ](?:password|secret|token|api[-_ ]?key|value)$/i.test(s)) return true;
  if (/^(?:process\.env\.|import\.meta\.env\.|env\.|secrets\.)[A-Za-z_][A-Za-z0-9_.]*$/.test(s)) return true;
  return false;
}

function hasNonPlaceholder(line,pattern,indexes) {
  // matchAll clones each global regex, so repeated calls cannot carry lastIndex state.
  for(const match of line.matchAll(pattern)) {
    const values=indexes.map(i=>match[i]).filter(x=>x!==undefined);
    if(values.length && values.every(v=>!placeholder(v))) return true;
  }
  return false;
}
function skipped(reason,findings=[]) { return {findings,skipped:true,reason}; }

export function scanContent(bytes) {
  if(typeof bytes!=='string' && !Buffer.isBuffer(bytes)) return skipped('invalid-input');
  if(bytes.length>MAX_SCAN_BYTES ||
     (typeof bytes==='string' && Buffer.byteLength(bytes,'utf8')>MAX_SCAN_BYTES)) return skipped('too-large');
  let source;
  if(typeof bytes==='string') {
    if(!bytes.isWellFormed()) return skipped('invalid-utf8');
    source=bytes;
  } else {
    // Match the policy scanners' conservative text boundary: ASCII controls
    // other than tab, line feed and carriage return indicate opaque input.
    if(bytes.some(b => (b < 32 && b !== 9 && b !== 10 && b !== 13) || b === 127)) return skipped('binary');
    try { source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes); }
    catch { return skipped('invalid-utf8'); }
  }
  if(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(source)) return skipped('binary');
  const findings=[];
  let lineNumber=0;
  for(const line of source.split(/\r\n|\r|\n/)) {
    lineNumber++;
    // One indicator of each rule per line; never store the match itself.
    const rules=[];
    for(const [ruleId,severity,pattern] of FORMATS)
      if(pattern.test(line)) rules.push([ruleId,severity]);
    if(hasNonPlaceholder(line,BEARER,[1])) rules.push(['bearer-token','medium']);
    if(hasNonPlaceholder(line,ASSIGN,[1,2,3])) rules.push(['credential-assignment','medium']);
    // Both credentials in a URI must be non-placeholder to classify it here.
    if(hasNonPlaceholder(line,URL_CREDS,[1,2])) rules.push(['credential-url','medium']);
    for(const [ruleId,severity] of rules) {
      if(findings.length===MAX_FINDINGS) return skipped('finding-limit',findings);
      findings.push({ruleId,severity,line:lineNumber});
    }
  }
  return {findings,skipped:false};
}

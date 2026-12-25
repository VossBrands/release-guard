const MAX_BYTES = 256 * 1024;
const MAX_LINE_LENGTH = 16 * 1024;
const MAX_FINDINGS = 128;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const ENV_EXAMPLES = new Set(['.env.example', '.env.sample', '.env.template']);
const AUTH_FILENAMES = new Set(['.npmrc', '.pypirc', '.netrc', '_netrc', '.git-credentials', '.htpasswd']);
const fixed = (ruleId, severity) => ({ ruleId, severity });
const incomplete = (reason, findings = []) => ({ findings, skipped: true, reason });
const complete = findings => ({ findings, skipped: false });

/** Filename indicators are not proof of secret contents or a compromised key.
 * Files are identified by fixed rule IDs only, never returned as raw paths. */
export function scanPath(path) {
  if (typeof path !== 'string' || !path) return [];
  const parts = path.toLowerCase().split(/[\\/]/);
  const name = parts.at(-1);
  const parent = parts.at(-2);
  const findings = [];
  if ((name === '.env' || name.startsWith('.env.') || name === '.envrc') && !ENV_EXAMPLES.has(name)) {
    findings.push(fixed('path-env-file', 'high'));
  }
  if (AUTH_FILENAMES.has(name) || (parent === '.aws' && ['credentials', 'config'].includes(name)) ||
      (parent === '.docker' && name === 'config.json') || (parent === '.ssh' && name === 'config') ||
      (parent === '.kube' && name === 'config')) {
    findings.push(fixed('path-auth-config', 'medium'));
  }
  if (!name.endsWith('.pub') && (/(?:^|\.)key$/i.test(name) || /^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pem)?$/i.test(name) ||
      /(?:^|[-_.])private[-_.]?key(?:\.[a-z0-9]+)?$/i.test(name))) {
    findings.push(fixed('path-private-key', 'high'));
  }
  if (/\.(?:pem|p12|pfx|pkcs12|jks|keystore)$/i.test(name)) {
    findings.push(fixed('path-certificate-or-keystore', 'medium'));
  }
  if (/^(?:credentials?|secrets?|service[-_]?account|client[-_]?secret)(?:\.(?:json|ya?ml|toml|ini|txt|xml))?$/i.test(name)) {
    findings.push(fixed('path-credentials-file', 'high'));
  }
  if (/\.(?:db|sqlite3?|dump|bak)(?:\.(?:gz|bz2|xz|zip|zst))?$/i.test(name) ||
      /\.sql\.(?:gz|bz2|xz|zip|zst)$/i.test(name) || /(?:^|[-_.])(?:dump|backup|export|snapshot)(?:[-_.][a-z0-9-]+)*\.sql$/i.test(name)) {
    findings.push(fixed('path-database-or-dump', 'medium'));
  }
  return findings;
}

function asBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) return { reason: 'input-invalid' };
  if (bytes.byteLength > MAX_BYTES) return { reason: 'input-too-large' };
  return { bytes: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength) };
}

function decode(bytes) {
  // Control bytes outside ordinary tab/newline/CR make the scan incomplete.
  // Never turn a binary or malformed UTF-8 document into a passing check.
  if (bytes.some(b => b < 32 && b !== 9 && b !== 10 && b !== 13 || b === 127)) return { reason: 'input-binary' };
  let text;
  try { text = utf8.decode(bytes); } catch { return { reason: 'input-invalid-utf8' }; }
  const lines = text.split('\n');
  if (lines.some(line => line.length > MAX_LINE_LENGTH)) return { reason: 'line-too-long' };
  return { lines };
}

function ordered(findings) {
  return findings.sort((a, b) => a.line - b.line || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));
}

// Both annotated tag and commit objects delimit their metadata headers at the
// first blank line. Only parse known identity fields, not messages/signatures.
function scanIdentityMetadata(raw, labels, malformedRule, nonNoreplyRule) {
  const input = asBytes(raw);
  if (input.reason) return incomplete(input.reason);
  const boundary = input.bytes.indexOf('\n\n');
  if (boundary < 0) return incomplete('header-incomplete');
  const header = decode(input.bytes.subarray(0, boundary));
  if (header.reason) return incomplete(header.reason);
  const lines = header.lines;
  const findings = new Map();
  const seen = new Set();
  const note = (ruleId, line) => {
    const existing = findings.get(ruleId);
    if (!existing || line < existing.line) findings.set(ruleId, { ...fixed(ruleId, 'medium'), line });
  };
  for (const [index, line] of lines.entries()) {
    const label = /^(author|committer|tagger)(?:\s|$)/.exec(line)?.[1];
    if (!labels.includes(label)) continue; // continuation lines and other headers are not identities
    const number = index + 1;
    if (seen.has(label)) note(malformedRule, number);
    seen.add(label);
    const match = /^(?:author|committer|tagger) ([^<>\r\n]+) <([^<>\s]+)> (-?\d+) ([+-](?:[01][0-9]|2[0-3])[0-5][0-9])$/.exec(line);
    if (!match || !match[1].trim()) {
      note(malformedRule, number);
      continue;
    }
    const email = match[2];
    // Minimal syntactic classification only; no DNS, mailbox verification,
    // ownership or personal-vs-company inference.
    if (!/^[^@\s]+@[^@\s]+\.[^@\s.]+$/.test(email)) {
      note(malformedRule, number);
      continue;
    }
    if (!/^[^@\s]+@users\.noreply\.github\.com$/i.test(email) && !/^noreply@github\.com$/i.test(email)) {
      note(nonNoreplyRule, number);
    }
  }
  // Missing fields have no source line; line 1 identifies the object header
  // as a whole. Deduplicate per rule even if multiple identities trigger it.
  if (labels.some(label => !seen.has(label))) note(malformedRule, 1);
  return complete(ordered([...findings.values()]));
}

/** Inspect only the raw commit header. Non-GitHub-noreply identity is a
 * review cue, not proof of personal information or an exposed credential. */
export function scanCommitMetadata(raw) {
  return scanIdentityMetadata(raw, ['author', 'committer'], 'commit-malformed-identity', 'commit-non-noreply-identity');
}

/** Inspect only the raw annotated tag header. Lightweight tags have no tag
 * object or tagger metadata; callers should not run this check on them. */
export function scanTagMetadata(raw) {
  return scanIdentityMetadata(raw, ['tagger'], 'tag-malformed-identity', 'tag-non-noreply-identity');
}

// Line-based workflow cues only. Skip obvious block scalars and comments;
// YAML tags, aliases, folded constructs and runtime semantics are not parsed.
function uncomment(raw) {
  let quote = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote === '"' && ch === '\\') { i++; continue; }
    if (quote === "'" && ch === "'" && raw[i + 1] === "'") { i++; continue; }
    if (quote) { if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) return raw.slice(0, i).trimEnd();
  }
  return raw.trimEnd();
}
function scalar(value) {
  const text = value.trim();
  if (text.length >= 2 && (text[0] === '"' || text[0] === "'") && text.at(-1) === text[0]) return text.slice(1, -1);
  return text;
}
function keyValue(line) {
  const match = /^(?:([a-zA-Z0-9_-]+)|'([a-zA-Z0-9_-]+)'|"([a-zA-Z0-9_-]+)")\s*:\s*(.*)$/.exec(line);
  return match ? { key: match[1] ?? match[2] ?? match[3], value: match[4] } : null;
}
const eventCue = value => /(?:^|[\s\[{,])['"]?pull_request_target['"]?(?=\s*(?:$|[:,}\]]))/.test(value);
const flowWrite = value => /(?:^|[,{])\s*['"]?[a-zA-Z0-9_-]+['"]?\s*:\s*['"]?write['"]?\s*(?=[,}])/.test(value);
const flowCredentials = value => /(?:^|[,{])\s*['"]?persist-credentials['"]?\s*:\s*['"]?true['"]?\s*(?=[,}])/i.test(value);
const actionReference = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*)@([^\s]+)$/;
const sha = /^[0-9a-f]{40}$/i;

/** Scan common, single-line YAML workflow patterns. Findings are hints for
 * manual review, not a complete analysis of GitHub Actions security. */
export function scanWorkflow(raw) {
  const input = asBytes(raw);
  if (input.reason) return incomplete(input.reason);
  const decoded = decode(input.bytes);
  if (decoded.reason) return incomplete(decoded.reason);
  const findings = [];
  const keys = new Set();
  let overflow = false;
  const note = (ruleId, severity, line) => {
    const key = `${ruleId}:${line}`;
    if (keys.has(key)) return;
    if (findings.length >= MAX_FINDINGS) { overflow = true; return; }
    keys.add(key);
    findings.push({ ...fixed(ruleId, severity), line });
  };
  let blockIndent = null;
  let onIndent = null;
  let permissionsIndent = null;
  let stepsIndent = null;
  let step = null;
  const flushStep = () => {
    if (step?.checkout && step.persistLine) note('workflow-checkout-persist-credentials', 'medium', step.persistLine);
    step = null;
  };
  for (const [index, source] of decoded.lines.entries()) {
    if (overflow) break;
    const number = index + 1;
    const line = uncomment(source.replace(/\r$/, ''));
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    let text = line.trimStart();
    if (blockIndent !== null) {
      if (indent > blockIndent) continue;
      blockIndent = null;
    }
    const item = /^-\s+/.test(text);
    if (onIndent !== null && (indent > onIndent || (indent === onIndent && item))) {
      if (eventCue(item ? text.replace(/^-\s+/, '') : text)) note('workflow-pull-request-target', 'high', number);
    } else onIndent = null;
    if (permissionsIndent !== null && indent > permissionsIndent) {
      const kv = keyValue(text);
      if (kv && scalar(kv.value) === 'write') note('workflow-write-permission', 'medium', number);
    } else permissionsIndent = null;
    if (stepsIndent !== null && (indent > stepsIndent || (indent === stepsIndent && item))) {
      if (item && (!step || indent <= step.indent)) {
        flushStep();
        step = { indent, checkout: false, persistLine: null, withIndent: null };
      }
    } else if (stepsIndent !== null) {
      flushStep();
      stepsIndent = null;
    }
    const logicalIndent = item ? indent + 2 : indent;
    if (item) text = text.replace(/^-\s+/, '');
    const kv = keyValue(text);
    if (!kv) continue;
    const { key, value } = kv;
    const trimmed = value.trim();
    if (/^[|>](?:[1-9][+-]?|[+-][1-9]?|)$/.test(trimmed)) {
      blockIndent = logicalIndent;
      continue;
    }
    if (key === 'on' && indent === 0 && !item) {
      if (eventCue(trimmed)) note('workflow-pull-request-target', 'high', number);
      if (!trimmed) onIndent = indent;
    }
    if (key === 'permissions') {
      if (scalar(trimmed) === 'write-all') note('workflow-write-all', 'high', number);
      if (trimmed.startsWith('{') && flowWrite(trimmed)) note('workflow-write-permission', 'medium', number);
      if (!trimmed) permissionsIndent = logicalIndent;
    }
    if (key === 'steps' && !trimmed) {
      flushStep();
      stepsIndent = logicalIndent;
    }
    if (step && step.withIndent !== null && logicalIndent <= step.withIndent) step.withIndent = null;
    if (key === 'uses') {
      const target = scalar(trimmed);
      const ref = target.startsWith('./') || target.startsWith('../') ? null : actionReference.exec(target);
      if (ref) {
        if (!sha.test(ref[2])) note('workflow-unpinned-action', 'medium', number);
        if (step && ref[1].toLowerCase() === 'actions/checkout') step.checkout = true;
      }
    }
    if (step && key === 'with') {
      if (!trimmed) step.withIndent = logicalIndent;
      if (trimmed.startsWith('{') && flowCredentials(trimmed) && step.persistLine === null) step.persistLine = number;
    }
    if (step && key === 'persist-credentials' && step.withIndent !== null && logicalIndent > step.withIndent &&
        scalar(trimmed).toLowerCase() === 'true' && step.persistLine === null) step.persistLine = number;
  }
  flushStep();
  const result = ordered(findings);
  return overflow ? incomplete('too-many-findings', result) : complete(result);
}

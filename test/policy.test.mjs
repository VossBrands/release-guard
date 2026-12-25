import test from 'node:test';
import assert from 'node:assert/strict';
import { scanPath, scanCommitMetadata, scanTagMetadata, scanWorkflow } from '../src/policy.mjs';

const buf = text => Buffer.from(text, 'utf8');
const ids = findings => findings.map(finding => finding.ruleId);
const workflow = text => scanWorkflow(buf(text));
const commit = (author, committer, extra = '', message = 'synthetic message') => buf(
  `tree ${'a'.repeat(40)}\n${author}\n${committer}\n${extra ? extra + '\n' : ''}\n${message}\n`
);
const identity = (kind, email) => `${kind} Synthetic Name <${email}> 1700000000 +0000`;

test('sensitive path indicators are case-insensitive and never reveal the path', () => {
  for (const [path, id, severity] of [
    ['nested/.ENV', 'path-env-file', 'high'], ['nested/.env.local', 'path-env-file', 'high'],
    ['nested/.envrc', 'path-env-file', 'high'], ['config/credentials.json', 'path-credentials-file', 'high'],
    ['x/service_account.yaml', 'path-credentials-file', 'high'], ['x/private.key', 'path-private-key', 'high'],
    ['.ssh/id_ed25519', 'path-private-key', 'high'], ['cert/site.pem', 'path-certificate-or-keystore', 'medium'],
    ['web/.npmrc', 'path-auth-config', 'medium'], ['.aws/credentials', 'path-auth-config', 'medium'],
    ['.docker/config.json', 'path-auth-config', 'medium'], ['database/dump.sql', 'path-database-or-dump', 'medium'],
    ['state/data.sqlite3', 'path-database-or-dump', 'medium'], ['tmp/archive.sql.gz', 'path-database-or-dump', 'medium'],
    ['config\\secrets.toml','path-credentials-file','high'], ['synthetic-private-name/backup_202601.sql','path-database-or-dump','medium']
  ]) {
    const findings = scanPath(path);
    assert.ok(findings.some(finding => finding.ruleId === id && finding.severity === severity));
    assert.ok(!JSON.stringify(findings).includes(path));
    for (const f of findings) assert.deepEqual(Object.keys(f).sort(), ['ruleId','severity']);
  }
});

test('common legitimate files and explicit env examples do not trigger path indicators', () => {
  for (const path of [
    '.gitignore','README.md','src/env.mjs','docs/.env.example','.env.sample','.env.template',
    'tests/credentials.test.mjs','migrations/001.sql','.ssh/id_rsa.pub','docs/private-key.pub',
    'docs/security.md','config/config.json','assets/certificate.crt','empty/.gitkeep', 'src/backup.sql.mjs',
  ]) assert.deepEqual(scanPath(path), []);
});

test('both GitHub noreply formats and the GitHub web committer are accepted', () => {
  const raw = commit(identity('author','123456+example[bot]@users.noreply.github.com'), identity('committer','noreply@github.com'));
  assert.deepEqual(scanCommitMetadata(raw), {findings:[], skipped:false});
  assert.deepEqual(scanCommitMetadata(commit(identity('author','example@users.noreply.github.com'), identity('committer','example@users.noreply.github.com'))), {findings:[],skipped:false});
});

test('author and committer non-noreply are classified once per commit without reproducing identity values', () => {
  const synthetic = 'synthetic-corporate-address@example.test';
  const raw = commit(identity('author',synthetic), identity('committer',synthetic));
  const result = scanCommitMetadata(raw);
  assert.deepEqual(result, {findings:[{ruleId:'commit-non-noreply-identity',severity:'medium',line:2}],skipped:false});
  assert.ok(!JSON.stringify(result).includes(synthetic));
  const other = scanCommitMetadata(commit(identity('author','example@users.noreply.github.com'),identity('committer',synthetic)));
  assert.equal(other.findings[0].line,3);
  const lookalike = scanCommitMetadata(commit(identity('author','noreply@github.com.example.test'),identity('committer','noreply@github.com')));
  assert.deepEqual(ids(lookalike.findings), ['commit-non-noreply-identity']);
});

test('missing, duplicate and malformed commit identity fields receive a fixed finding', () => {
  for (const raw of [
    commit('author malformed', identity('committer','noreply@github.com')),
    commit(identity('author','missing-at'),identity('committer','noreply@github.com')),
    commit('author Synthetic <fixture@example.test> invalid-date +0000',identity('committer','noreply@github.com')),
    commit('author Synthetic <fixture@example.test> 1700000000 +9999',identity('committer','noreply@github.com')),
    commit(identity('author','noreply@github.com'),identity('committer','noreply@github.com'),identity('author','noreply@github.com')),
    buf('tree ' + 'a'.repeat(40) + '\n\nmessage')
  ]) {
    const result = scanCommitMetadata(raw);
    assert.deepEqual(ids(result.findings), ['commit-malformed-identity']);
    assert.equal(result.skipped,false);
    assert.ok(result.findings[0].line > 0);
  }
});

test('commit body and signature continuation lines do not become identity findings', () => {
  const raw = commit(identity('author','noreply@github.com'),identity('committer','noreply@github.com'),
    'gpgsig -----BEGIN SIGNATURE-----\n author Synthetic <fixture@example.test> 1700000000 +0000\n -----END SIGNATURE-----',
    'committer Synthetic <fixture@example.test> 1700000000 +0000');
  assert.deepEqual(scanCommitMetadata(raw), {findings:[],skipped:false});
  const bodyBytes = Buffer.concat([raw,Buffer.from([0xff,0])]);
  assert.deepEqual(scanCommitMetadata(bodyBytes), {findings:[],skipped:false});
});

test('incomplete scans are explicit and bounded, never treated as passes', () => {
  for (const scan of [scanCommitMetadata,scanWorkflow]) {
    assert.deepEqual(scan('text'), {findings:[],skipped:true,reason:'input-invalid'});
    assert.deepEqual(scan(Buffer.alloc(256*1024+1)), {findings:[],skipped:true,reason:'input-too-large'});
  }
  assert.deepEqual(scanCommitMetadata(buf('tree no delimiter')), {findings:[],skipped:true,reason:'header-incomplete'});
  assert.deepEqual(scanCommitMetadata(Buffer.concat([Buffer.from([0xff]),buf('\n\n')])), {findings:[],skipped:true,reason:'input-invalid-utf8'});
  assert.deepEqual(scanCommitMetadata(Buffer.concat([Buffer.from([0]),buf('\n\n')])), {findings:[],skipped:true,reason:'input-binary'});
  assert.deepEqual(scanWorkflow(Buffer.from([0xff])), {findings:[],skipped:true,reason:'input-invalid-utf8'});
  assert.deepEqual(scanWorkflow(Buffer.from([0])), {findings:[],skipped:true,reason:'input-binary'});
  assert.deepEqual(scanWorkflow(buf('x'.repeat(16*1024+1))), {findings:[],skipped:true,reason:'line-too-long'});
});

test('workflow identifies common dangerous triggers and permissions with line numbers', () => {
  const result = workflow([
    'name: Synthetic',
    'on: [push, pull_request_target] # review',
    'permissions: write-all',
    'jobs:',
    '  review:',
    '    permissions:',
    '      contents: write',
    '      id-token: write',
    '      issues: read',
    '    runs-on: ubuntu-latest'
  ].join('\n'));
  assert.deepEqual(result, {findings:[
    {ruleId:'workflow-pull-request-target',severity:'high',line:2},
    {ruleId:'workflow-write-all',severity:'high',line:3},
    {ruleId:'workflow-write-permission',severity:'medium',line:7},
    {ruleId:'workflow-write-permission',severity:'medium',line:8}
  ],skipped:false});
  for (const trigger of ['on: pull_request_target','"on": [push, "pull_request_target"]','on:\n  pull_request_target:','on:\n- pull_request_target','on: {pull_request_target: {}}']) {
    assert.ok(ids(workflow(trigger).findings).includes('workflow-pull-request-target'));
  }
  assert.deepEqual(ids(workflow('permissions: {contents: write, issues: read}').findings), ['workflow-write-permission']);
});

test('workflow identifies unpinned action references and explicit checkout credential persistence', () => {
  const result = workflow([
    'jobs:', '  review:', '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:', '          persist-credentials: true',
    '      - name: Another checkout',
    `        uses: 'actions/checkout@${'a'.repeat(40)}'`,
    '        with: {persist-credentials: "true"}',
    '      - uses: owner/repo/path@main',
    '        with:', '          persist-credentials: true',
    '      - uses: ./local-action@fixture',
    '      - uses: docker://alpine:3',
    '      - uses: owner/repo@'+ 'b'.repeat(40),
  ].join('\n'));
  assert.deepEqual(result, {findings:[
    {ruleId:'workflow-unpinned-action',severity:'medium',line:4},
    {ruleId:'workflow-checkout-persist-credentials',severity:'medium',line:6},
    {ruleId:'workflow-checkout-persist-credentials',severity:'medium',line:9},
    {ruleId:'workflow-unpinned-action',severity:'medium',line:10}
  ],skipped:false});
});

test('workflow skips comments and obvious shell block text; pinned read-only workflow has no findings', () => {
  const text = [
    'name: Synthetic', '# on: pull_request_target', 'on: [push, pull_request]',
    'permissions:', '  contents: read', 'jobs:', '  review:', '    steps:',
    `      - uses: actions/checkout@${'a'.repeat(40)} # comment`, '        with:',
    '          persist-credentials: false', '      - run: |',
    '          echo "permissions: write-all"', '          uses: actions/checkout@main',
    '          permissions: write-all', '      - run: >-', '          uses: actions/checkout@v4',
    `      - uses: actions/setup-node@${'b'.repeat(40)}`
  ].join('\n');
  assert.deepEqual(workflow(text),{findings:[],skipped:false});
});

test('workflow caps findings; limitations stay explicit, no source line content returned', () => {
  const raw = Array.from({length:140},(_,i)=>`uses: owner/repo@synthetic-${i}`).join('\n');
  const result = workflow(raw);
  assert.equal(result.skipped,true);
  assert.equal(result.reason,'too-many-findings');
  assert.equal(result.findings.length,128);
  assert.ok(!JSON.stringify(result).includes('synthetic-'));
});


const annotatedTag = (tagger = '', message = 'synthetic message') => buf(
  `object ${'a'.repeat(40)}\ntype commit\ntag synthetic-tag\n${tagger ? tagger+'\n' : ''}\n${message}\n`
);

test('annotated tagger classifications are header-only and suppress identity values', () => {
  for (const email of ['1234+fixture@users.noreply.github.com','fixture@users.noreply.github.com','noreply@github.com']) {
    assert.deepEqual(scanTagMetadata(annotatedTag(identity('tagger',email))), {findings:[],skipped:false});
  }
  const email = 'synthetic-corporate-address@example.test';
  const result = scanTagMetadata(annotatedTag(identity('tagger',email)));
  assert.deepEqual(result,{findings:[{ruleId:'tag-non-noreply-identity',severity:'medium',line:4}],skipped:false});
  assert.ok(!JSON.stringify(result).includes(email));
  const headerOnly = annotatedTag(identity('tagger','noreply@github.com'), `tagger Example <${email}> 1700000000 +0000`);
  assert.deepEqual(scanTagMetadata(Buffer.concat([headerOnly,Buffer.from([0xff,0])])),{findings:[],skipped:false});
});

test('missing, malformed and duplicate annotated taggers are warnings, not inferred leaks', () => {
  for (const tagger of ['', 'tagger malformed', 'tagger Synthetic <not-an-email> 1700000000 +0000',
    identity('tagger','noreply@github.com')+'\n'+identity('tagger','noreply@github.com')]) {
    const result = scanTagMetadata(annotatedTag(tagger));
    assert.deepEqual(ids(result.findings), ['tag-malformed-identity']);
    assert.equal(result.findings[0].severity,'medium');
    assert.equal(result.skipped,false);
  }
  assert.deepEqual(scanTagMetadata(annotatedTag()).findings,[{ruleId:'tag-malformed-identity',severity:'medium',line:1}]);
});

test('unreadable and oversized annotated tag headers are explicitly incomplete', () => {
  assert.deepEqual(scanTagMetadata('text'),{findings:[],skipped:true,reason:'input-invalid'});
  assert.deepEqual(scanTagMetadata(Buffer.alloc(256*1024+1)),{findings:[],skipped:true,reason:'input-too-large'});
  assert.deepEqual(scanTagMetadata(buf('object no delimiter')),{findings:[],skipped:true,reason:'header-incomplete'});
  assert.deepEqual(scanTagMetadata(Buffer.concat([Buffer.from([0xff]),buf('\n\n')])),{findings:[],skipped:true,reason:'input-invalid-utf8'});
  assert.deepEqual(scanTagMetadata(Buffer.concat([Buffer.from([0]),buf('\n\n')])),{findings:[],skipped:true,reason:'input-binary'});
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, appendFile, rename, rm, realpath, readFile, symlink } from 'node:fs/promises';
import { delimiter, dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { readRepository, resolveGitExecutable } from '../src/git-reader.mjs';

function git(root, args, input) {
  return execFileSync('git', ['-c', 'user.name=Synthetic Fixture', '-c', 'user.email=fixture@example.test',
    '-c', 'commit.gpgSign=false', '-c', 'tag.gpgSign=false', '-c', 'core.hooksPath=/dev/null', ...args], {
    cwd: root, input, encoding: 'utf8', stdio: ['pipe','pipe','pipe'],
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0' },
  }).trim();
}
async function fixture(t) {
  const base = await mkdtemp(join(await realpath(tmpdir()), 'voss-release-reader-'));
  t.after(() => rm(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const root = join(base, 'repo with spaces');
  await mkdir(root);
  git(root, ['init', '-q']);
  return { base, root };
}
async function populate(root) {
  await writeFile(join(root, 'old.txt'), 'historical fixture\n');
  git(root, ['add', '--', 'old.txt']);
  git(root, ['commit','-qm','first synthetic commit']);
  await rename(join(root, 'old.txt'), join(root, 'renamed.txt'));
  git(root, ['add', '-A']);
  git(root, ['commit','-qm','rename synthetic fixture']);
  git(root, ['tag','-am','synthetic tag annotation','v0.1.0']);
  git(root, ['branch','historical-branch','HEAD~1']);
  await writeFile(join(root, 'staged.txt'), 'only in index\n');
  git(root, ['add','--','staged.txt']);
  await writeFile(join(root, 'untracked.txt'), 'excluded working file\n');
}
test('reads refs, raw commits/annotated tag, renamed history and staged-only blobs read-only', { timeout: 30_000 }, async (t) => {
  const { root } = await fixture(t);
  await populate(root);
  const indexBefore = await readFile(join(root, '.git','index'));
  const result = await readRepository(root);
  assert.equal(result.complete, true, JSON.stringify(result.limitations));
  assert.equal(result.counts.commits, 2);
  assert.equal(result.counts.staged, 2);
  assert.equal(result.tags.length, 1);
  assert.ok(result.tags[0].bytes.includes('synthetic tag annotation'));
  assert.ok(result.commits.some((c) => c.bytes.includes('first synthetic commit')));
  assert.ok(result.refs.some((r) => r.name === 'HEAD'));
  assert.ok(result.refs.some((r) => r.name === 'refs/tags/v0.1.0'));
  const old = result.blobs.find((b) => b.bytes.includes('historical fixture'));
  assert.deepEqual(old.paths.map((p) => p.source + ':' + p.path).sort(), ['history:old.txt','history:renamed.txt','index:renamed.txt']);
  assert.ok(result.blobs.some((b) => b.paths.some((p) => p.path === 'staged.txt' && p.source === 'index')));
  assert.ok(!result.blobs.some((b) => b.bytes.includes('excluded working file')));
  assert.deepEqual(await readFile(join(root,'.git','index')), indexBefore);
});

test('unborn HEAD with staged file is a complete local snapshot', async (t) => {
  const { root } = await fixture(t);
  await writeFile(join(root,'fixture.txt'),'stage');
  git(root,['add','--','fixture.txt']);
  const result = await readRepository(root);
  assert.equal(result.complete,true, JSON.stringify(result.limitations));
  assert.equal(result.counts.commits,0);
  assert.equal(result.counts.staged,1);
  assert.equal(result.counts.blobs,1);
});

test('direct blob and tree references are enumerated, and annotated tag chain is captured', async (t) => {
  const { root } = await fixture(t);
  await populate(root);
  const blob = git(root,['hash-object','-w','--stdin'],'direct ref synthetic blob');
  git(root,['update-ref','refs/tags/blob-fixture',blob]);
  const tree = git(root,['rev-parse','HEAD^{tree}']);
  git(root,['update-ref','refs/tags/tree-fixture',tree]);
  git(root,['tag','-am','second synthetic tag','outer-tag','v0.1.0']);
  const result = await readRepository(root);
  assert.equal(result.complete,true,JSON.stringify(result.limitations));
  assert.equal(result.tags.length,2);
  assert.equal(result.blobs.find((b)=>b.oid===blob).bytes.toString(),'direct ref synthetic blob');
});

test('limits fail closed with explicit fixed codes and no raw diagnostics', async (t) => {
  const { root } = await fixture(t);
  await populate(root);
  for (const [options, code] of [
    [{ commits:1 },'commit_limit'], [{blobs:1},'blob_limit'], [{paths:1},'path_limit'],
    [{objectBytes:4},'byte_limit'], [{objects:2},'object_limit'],
  ]) {
    const result=await readRepository(root,options);
    assert.equal(result.complete,false);
    assert.ok(result.limitations.includes(code),JSON.stringify(result.limitations));
  }
});

test('rejects config includes, alternate object stores, shallow and promisor metadata', async (t) => {
  const { root, base } = await fixture(t);
  await populate(root);
  const configPath=join(root,'.git','config');
  const initial=await readFile(configPath);
  await writeFile(join(base,'include.cfg'),'[core]\n bare = true\n');
  await appendFile(configPath,'\n[include]\n path = ../include.cfg\n');
  let result=await readRepository(root);
  assert.equal(result.complete,false);
  assert.ok(result.limitations.includes('unsupported_repository'));
  await writeFile(configPath,initial);
  for (const path of [join(root,'.git','objects','info','alternates'),join(root,'.git','shallow'),join(root,'.git','objects','pack','fixture.promisor'),join(root,'.git','commondir')]) {
    await writeFile(path,'synthetic path');
    result=await readRepository(root);
    assert.equal(result.complete,false);
    assert.ok(result.limitations.includes('unsupported_repository'));
    await rm(path);
  }
});

test('malicious raw paths, bare directories and symlinked Git metadata are refused', async (t) => {
  const { root, base } = await fixture(t);
  for (const path of [null,'//server/share',root+'/../other',base]) {
    const result=await readRepository(path);
    assert.equal(result.complete,false);
    assert.ok(result.limitations.every((v)=>/^[a-z_]+$/.test(v)));
  }
  try { await symlink(join(root,'.git','config'),join(root,'.git','config-link'),'file'); }
  catch (error) {
    if (!['EPERM','EACCES','ENOSYS','ENOTSUP','EOPNOTSUPP'].includes(error.code)) throw error;
    t.skip('Symlink creation unavailable.'); return;
  }
  const result=await readRepository(root);
  assert.equal(result.complete,false);
  assert.ok(result.limitations.includes('unsafe_repository'));
});

test('submodule gitlinks are unsupported and prevent clean verdict', async(t)=>{
  const {root}=await fixture(t);
  await populate(root);
  const oid=git(root,['rev-parse','HEAD']);
  git(root,['update-index','--add','--cacheinfo','160000,'+oid+',submodule']);
  const result=await readRepository(root);
  assert.equal(result.complete,false);
  assert.ok(result.limitations.includes('unsupported_entry'));
});

test('tracked symlink mode scans link text only and marks special entry incomplete', async (t) => {
  const { root } = await fixture(t);
  const oid = git(root, ['hash-object','-w','--stdin'], 'not-followed-fixture-target');
  git(root, ['update-index','--add','--cacheinfo','120000,'+oid+',synthetic-link']);
  git(root, ['commit','-qm','special mode fixture']);
  const result = await readRepository(root);
  assert.equal(result.complete, false);
  assert.ok(result.limitations.includes('unsupported_entry'));
  assert.equal(result.blobs.find((b) => b.oid === oid).bytes.toString(), 'not-followed-fixture-target');
});

test('detached HEAD history is included even without a matching branch', async (t) => {
  const { root } = await fixture(t);
  await populate(root);
  git(root, ['reset','--hard','HEAD']);
  git(root, ['checkout','--detach','-q']);
  await writeFile(join(root,'detached.txt'),'detached synthetic content');
  git(root,['add','--','detached.txt']);
  git(root,['commit','-qm','detached synthetic commit']);
  const oid = git(root,['rev-parse','HEAD']);
  const result = await readRepository(root);
  assert.equal(result.complete,true,JSON.stringify(result.limitations));
  assert.ok(result.commits.some((c)=>c.oid===oid));
  assert.ok(result.refs.some((r)=>r.name==='HEAD' && r.oid===oid));
  assert.ok(result.blobs.some((b)=>b.paths.some((p)=>p.path==='detached.txt')));
});
test('Git resolution ignores empty/relative and repo-local PATH executables', async(t)=>{
  const {root}=await fixture(t);
  const fake=join(root,process.platform==='win32'?'git.exe':'git');
  await writeFile(fake,'synthetic non-executable fixture',{mode:0o755});
  await assert.rejects(resolveGitExecutable(root,['','.',root].join(delimiter)),/git_failure/);
  const trusted=await resolveGitExecutable(root);
  const selected=await resolveGitExecutable(root,['.',root,dirname(trusted)].join(delimiter));
  assert.equal(selected,trusted);
});

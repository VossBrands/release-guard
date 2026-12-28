import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, writeFile, readFile, rm, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const entry = fileURLToPath(new URL('../src/cli.mjs', import.meta.url));
const syntheticToken = ['gh', 'p', '_', 'X'.repeat(36)].join('');
const privateFilename = 'fixture-only-sensitive-name.txt';
const fixtureEmail = ['release-fixture', '@', 'example.test'].join('');

function child(executable, args, cwd, env = process.env) {
  const result = spawnSync(executable, args, {
    cwd, env, encoding: 'utf8', timeout: 20_000, maxBuffer: 2 * 1024 * 1024,
    windowsHide:true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal,null,'Child interrupted unexpectedly');
  return result;
}

async function fixture(t) {
  const dir = await mkdtemp(path.join(await realpath(os.tmpdir()),'voss-guard-test-'));
  t.after(() => rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100}));
  const repo = path.join(dir,'normal checkout & fixture');
  const template = path.join(dir,'empty-template');
  const config = path.join(dir,'empty-config');
  await mkdir(repo);
  await mkdir(template);
  await writeFile(config,'');
  // Git test helpers never inherit config-injected commands or existing repo
  // selections. No network, user configuration edits or global changes.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key])=>!/^GIT_/i.test(key)));
  Object.assign(env,{GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:config,GIT_TERMINAL_PROMPT:'0',GIT_OPTIONAL_LOCKS:'0'});
  const invoke = (...args) => {
    const result=child('git',['-c','user.name=Release Fixture','-c','user.email=12345+fixture@users.noreply.github.com',
      '-c','commit.gpgSign=false',...args],repo,env);
    assert.equal(result.status,0,result.stderr.slice(0,300));
    return result.stdout;
  };
  invoke('init','--initial-branch=main','--template',template);
  return {repo,invoke,env};
}

async function put(repo,relative,value) {
  const leaf = path.join(repo,...relative.split('/'));
  await mkdir(path.dirname(leaf),{recursive:true});
  await writeFile(leaf,value);
}

function run(repo,format='json',extra=[],env=process.env) {
  return child(process.execPath,[entry,'--repo',repo,'--format',format,...extra],repo,env);
}

function assertExit(result,expected) {
  assert.equal(result.status,expected,'CLI unexpected exit (output withheld)');
}

function parse(result) {
  assert.ok(result.stdout.length,'Expected bounded JSON report');
  return JSON.parse(result.stdout);
}

function noLeaks(result,fragments) {
  const output=result.stdout+result.stderr;
  for (const fragment of fragments) {
    assert.ok(!output.includes(fragment),'Report exposed raw fixture evidence');
  }
}

async function snapshot({repo,invoke}) {
  const index=await readFile(path.join(repo,'.git','index'));
  const config=await readFile(path.join(repo,'.git','config'));
  return {
    head:invoke('rev-parse','HEAD').trim(),
    refs:invoke('show-ref'),
    status:invoke('status','--porcelain=v1','-z','--untracked-files=all'),
    indexHash:createHash('sha256').update(index).digest('hex'),
    configHash:createHash('sha256').update(config).digest('hex'),
  };
}

test('actual CLI clean normal checkout completes and does not treat .gitignore entries as tracked secrets', async t => {
  const f=await fixture(t);
  await put(f.repo,'README.md','# Synthetic clean repository\n');
  await put(f.repo,'.gitignore','.env\ncredentials.json\nprivate.pem\n');
  f.invoke('add','README.md','.gitignore');
  f.invoke('commit','-m','Initial synthetic fixture');
  // Untracked/ignored data is explicitly outside this local ref/index scan.
  await put(f.repo,'.env',syntheticToken+'\n');
  const before=await snapshot(f);
  const result=run(f.repo);
  assertExit(result,0);
  const report=parse(result);
  assert.equal(report.schemaVersion,1);
  assert.equal(report.scope,'local-git-refs-and-index');
  assert.equal(report.complete,true);
  assert.equal(report.summary.total,0);
  assert.equal(report.findings.length,0);
  assert.equal(report.counts.skipped,0);
  assert.ok(report.counts.commits>=1);
  const markdown=run(f.repo,'markdown');
  assertExit(markdown,0);
  assert.match(markdown.stdout,/^# Voss Release Guard/);
  noLeaks(result,[f.repo,syntheticToken]);
  noLeaks(markdown,[f.repo,syntheticToken]);
  assert.deepEqual(await snapshot(f),before);
});

test('real Git history and staged entries reveal synthetic indicators without echoing evidence', async t => {
  const f=await fixture(t);
  await put(f.repo,privateFilename,syntheticToken+'\n');
  await put(f.repo,'README.md','# Synthetic fixture\n');
  f.invoke('add',privateFilename,'README.md');
  f.invoke('commit','-m','Initial synthetic fixture');
  const removedOid=f.invoke('rev-parse','HEAD:'+privateFilename).trim();
  f.invoke('rm',privateFilename);
  f.invoke('commit','-m','Remove synthetic fixture');
  const stagedToken=['gh','p','_','Y'.repeat(36)].join('');
  const stagedName='.env.fixture';
  await put(f.repo,stagedName,stagedToken+'\n');
  f.invoke('add',stagedName);
  const stagedOid=f.invoke('rev-parse',':'+stagedName).trim();
  const before=await snapshot(f);
  for (const format of ['json','markdown']) {
    const result=run(f.repo,format);
    assertExit(result,1);
    noLeaks(result,[f.repo,privateFilename,stagedToken,syntheticToken,stagedName]);
    if(format==='json'){
      const report=parse(result);
      assert.equal(report.complete,true);
      assert.ok(report.summary.high>=2);
      const findings=report.findings;
      assert.ok(findings.some(x=>x.ruleId==='github-token'&&x.oid===removedOid),'Removed history indicator is missing');
      assert.ok(findings.some(x=>x.ruleId==='github-token'&&x.oid===stagedOid),'Staged-only indicator is missing');
      assert.ok(findings.some(x=>x.ruleId==='path-env-file'),'Tracked sensitive filename indicator is missing');
    }
  }
  assert.deepEqual(await snapshot(f),before);
});

test('author metadata and risky workflow indicators report only rules and object identifiers', async t => {
  const f=await fixture(t);
  const workflow='.github/workflows/fixture-release.yml';
  await put(f.repo,workflow,'name: Fixture\non: pull_request_target\npermissions: write-all\njobs: {}\n');
  f.invoke('add',workflow);
  f.invoke('-c','user.email='+fixtureEmail,'commit','-m','Synthetic workflow fixture');
  const before=await snapshot(f);
  for (const format of ['json','markdown']) {
    const result=run(f.repo,format);
    assertExit(result,1);
    noLeaks(result,[f.repo,fixtureEmail,workflow,'name: Fixture','permissions: write-all']);
    if(format==='json'){
      const found=parse(result).findings;
      assert.ok(found.some(x=>x.ruleId==='commit-non-noreply-identity'));
      assert.ok(found.some(x=>x.ruleId==='workflow-pull-request-target'));
      assert.ok(found.some(x=>x.ruleId==='workflow-write-all'));
    }
  }
  assert.deepEqual(await snapshot(f),before);
});

test('binary and oversized tracked objects fail closed with incomplete coverage', async t => {
  const f=await fixture(t);
  await put(f.repo,'README.md','# Synthetic fixture\n');
  await put(f.repo,'opaque-data.bin',Buffer.from([0,255,0,17]));
  await put(f.repo,'large-data.txt','Z'.repeat(256*1024+1));
  f.invoke('add','README.md','opaque-data.bin','large-data.txt');
  f.invoke('commit','-m','Synthetic unreadable fixture');
  const before=await snapshot(f);
  const result=run(f.repo);
  assertExit(result,2);
  const report=parse(result);
  assert.equal(report.complete,false);
  assert.ok(report.counts.skipped>=1);
  assert.ok(report.limitations.length>=1);
  noLeaks(result,[f.repo,'opaque-data.bin','large-data.txt','Z'.repeat(128)]);
  const markdown=run(f.repo,'markdown');
  assertExit(markdown,2);
  noLeaks(markdown,[f.repo,'opaque-data.bin','large-data.txt','Z'.repeat(128)]);
  assert.deepEqual(await snapshot(f),before);
});

test('tracked UTF-8-decodable control-byte binary without NUL fails closed', async t => {
  const f=await fixture(t);
  const file='synthetic-control-only.bin';
  await put(f.repo,file,Buffer.from([1,2,3,127]));
  f.invoke('add',file);
  f.invoke('commit','-m','Synthetic control-byte fixture');
  const before=await snapshot(f);
  const result=run(f.repo);
  assertExit(result,2);
  const report=parse(result);
  assert.equal(report.complete,false);
  assert.equal(report.counts.blobs,1);
  assert.equal(report.counts.skipped,1);
  assert.equal(report.summary.total,0);
  assert.deepEqual(report.limitations,['binary']);
  const rawControls=String.fromCharCode(1,2,3,127);
  noLeaks(result,[f.repo,file,rawControls]);
  const markdown=run(f.repo,'markdown');
  assertExit(markdown,2);
  assert.match(markdown.stdout,/Status: incomplete; review limitations/);
  assert.match(markdown.stdout,/^- binary$/m);
  noLeaks(markdown,[f.repo,file,rawControls]);
  assert.deepEqual(await snapshot(f),before);
});

test('unsupported repository and malformed arguments return 2 without exposing raw input', async t => {
  const f=await fixture(t);
  // Bare repositories are deliberately outside the supported normal checkout scope.
  const bare=path.join(path.dirname(f.repo),'fixture-bare.git');
  f.invoke('init','--bare',bare);
  const result=run(bare);
  assertExit(result,2);
  noLeaks(result,[bare]);
  const bad=child(process.execPath,[entry,'--repo',f.repo,'--unknown','fixture-raw-argument'],f.repo);
  assertExit(bad,2);
  noLeaks(bad,[f.repo,'fixture-raw-argument']);
  const duplicate=child(process.execPath,[entry,'--repo',f.repo,'--repo',f.repo],f.repo);
  assertExit(duplicate,2);
  noLeaks(duplicate,[f.repo]);
  const nonrepo=path.dirname(f.repo);
  const unsupported=child(process.execPath,[entry,'--repo',nonrepo,'--format','json'],nonrepo);
  assertExit(unsupported,2);
  noLeaks(unsupported,[nonrepo]);
});

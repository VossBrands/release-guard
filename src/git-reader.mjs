import { spawn } from 'node:child_process';
import { access, lstat, opendir, realpath } from 'node:fs/promises';
import { constants } from 'node:fs';
import { delimiter, dirname, isAbsolute, join, parse, relative, resolve } from 'node:path';

const MAX = Object.freeze({
  commits: 500, blobs: 5000, paths: 20_000, bytes: 16 * 1024 * 1024,
  objectBytes: 256 * 1024, timeMs: 30_000, refs: 5000, objects: 30_000,
});
const OID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const LIMITATIONS = new Set(['invalid_repository', 'unsafe_repository', 'unsupported_repository',
  'git_failure', 'time_limit', 'output_limit', 'commit_limit', 'blob_limit', 'path_limit',
  'byte_limit', 'object_limit', 'unsupported_entry', 'invalid_git_output']);
class ReaderError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const fail = (code) => { throw new ReaderError(code); };
function safeLimits(overrides) {
  return Object.fromEntries(Object.entries(MAX).map(([k, v]) => [
    k, Number.isSafeInteger(overrides?.[k]) && overrides[k] > 0 ? Math.min(v, overrides[k]) : v,
  ]));
}

function localPath(raw) {
  const validate = (value) => {
    if (typeof value !== 'string' || !value || value.length > 4096 || /[\u0000-\u001f\u007f-\u009f]/u.test(value) ||
        /^[\\/]{2}/.test(value)) fail('invalid_repository');
    if (process.platform === 'win32') {
      const rest = value.replace(/^[a-z]:[\\/]/i, '');
      if (rest.includes(':') || /^[\\/]/.test(rest)) fail('invalid_repository');
      for (const segment of rest.split(/[\\/]/)) {
        if (!segment || segment === '.' || segment === '..') continue;
        if (/[<>:"|?*]/.test(segment) || /[ .]$/.test(segment) ||
            /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]|conin\$|conout\$|clock\$)(?:\.|$)/i.test(segment)) fail('invalid_repository');
      }
    } else if (value.includes('\\') || value.includes(':')) fail('invalid_repository');
    if (value.split(process.platform === 'win32' ? /[\\/]/ : '/').includes('..')) fail('invalid_repository');
  };
  validate(raw);
  const path = resolve(raw);
  validate(path);
  if (path === parse(path).root) fail('invalid_repository');
  return path;
}

async function directoryChain(path, deadline) {
  let cursor = path;
  while (true) {
    if (Date.now() >= deadline) fail('time_limit');
    const info = await lstat(cursor);
    if (!info.isDirectory() || info.isSymbolicLink()) fail('unsafe_repository');
    const parent = dirname(cursor);
    if (parent === cursor) return;
    cursor = parent;
  }
}

async function checkGitDirectory(root, limits, deadline) {
  await directoryChain(root, deadline);
  const gitDir = join(root, '.git');
  const info = await lstat(gitDir);
  if (!info.isDirectory() || info.isSymbolicLink()) fail('unsupported_repository');
  // Do not let Git follow arbitrary symlinked metadata, linked object stores,
  // worktree metadata, grafts, or partial/shallow history.
  const stack = [{ dir: gitDir, relative: '' }];
  let seen = 0;
  const denied = new Set(['commondir', 'shallow', 'config.worktree', 'worktrees',
    'objects/info/alternates', 'objects/info/http-alternates', 'info/grafts']);
  while (stack.length) {
    if (Date.now() >= deadline) fail('time_limit');
    const { dir, relative } = stack.pop();
    const directory = await opendir(dir);
    for await (const entry of directory) {
      if (Date.now() >= deadline) fail('time_limit');
      if (++seen > limits.objects) fail('object_limit');
      const name = relative ? relative + '/' + entry.name : entry.name;
      const normalized = name.toLowerCase();
      const file = join(dir, entry.name);
      if (denied.has(normalized) || /^objects\/pack\/.*\.promisor$/i.test(name)) fail('unsupported_repository');
      const st = await lstat(file);
      if (st.isSymbolicLink() || (!st.isDirectory() && !st.isFile())) fail('unsafe_repository');
      if (st.isFile() && st.nlink !== 1) fail('unsafe_repository');
      if (st.isDirectory()) stack.push({ dir: file, relative: name });
      if (normalized === 'config' && st.size > 256 * 1024) fail('byte_limit');
    }
  }
  for (const file of ['HEAD', 'config']) {
    const st = await lstat(join(gitDir, file));
    if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || st.size > 256 * 1024) fail('unsafe_repository');
  }
}

function below(root, candidate) {
  const rel = relative(root, candidate);
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + (process.platform === 'win32' ? '\\' : '/')));
}

/** Resolve only an existing host executable from absolute PATH entries.
 * Host PATH is trusted input; repo-local and relative entries are ignored. */
export async function resolveGitExecutable(root, pathValue = process.env.PATH ?? process.env.Path ?? '', deadline = Date.now() + MAX.timeMs) {
  const canonicalRoot = await realpath(root);
  const executable = process.platform === 'win32' ? 'git.exe' : 'git';
  for (const raw of pathValue.split(delimiter)) {
    if (Date.now() >= deadline) fail('time_limit');
    if (!raw || !isAbsolute(raw) || /^[\\/]{2}/.test(raw) ||
        (process.platform === 'win32' && !/^[a-z]:[\\/]/i.test(raw))) continue;
    const candidate = join(raw, executable);
    if (below(canonicalRoot, candidate)) continue;
    try {
      const target = await realpath(candidate);
      if (below(canonicalRoot, target)) continue;
      const info = await lstat(target);
      if (!info.isFile() || info.isSymbolicLink()) continue;
      await access(target, constants.X_OK);
      return target;
    } catch { /* Not an eligible existing executable; try the next entry. */ }
  }
  fail('git_failure');
}

function gitEnvironment(executable) {
  const env = Object.create(null);
  const allowed = new Set(['PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR']);
  for (const [name, value] of Object.entries(process.env)) {
    if (allowed.has(name.toUpperCase()) && typeof value === 'string') env[name] = value;
  }
  return Object.assign(env, {
    PATH: dirname(executable), LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_COUNT: '0', GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0',
    GIT_OPTIONAL_LOCKS: '0', GIT_NO_REPLACE_OBJECTS: '1', GIT_ATTR_NOSYSTEM: '1',
    GIT_TRACE: '0', GIT_TRACE_PACKET: '0', GIT_TRACE_PERFORMANCE: '0',
    GIT_PAGER: 'cat', GIT_EDITOR: 'false', GIT_PROTOCOL_FROM_USER: '0', GIT_ALLOW_PROTOCOL: '',
  });
}

function runGit(executable, root, args, deadline, cap, input = null, allowFailure = false, configOnly = false) {
  return new Promise((done, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return reject(new ReaderError('time_limit'));
    let child, timer, cleanupTimer, settled = false, stopping = null, size = 0;
    const chunks = [];
    const finish = (err, output) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer); clearTimeout(cleanupTimer);
      if (err) reject(new ReaderError(err)); else done(output);
    };
    const stop = (reason) => {
      if (settled || stopping) return;
      stopping = reason; clearTimeout(timer);
      if (child?.pid) {
        if (process.platform !== 'win32') try { process.kill(-child.pid, 'SIGKILL'); } catch {}
        try { child.kill('SIGKILL'); } catch {}
      }
      child?.stdin?.destroy(); child?.stdout?.destroy(); child?.stderr?.destroy();
      if (!child?.pid) return finish(reason);
      cleanupTimer = setTimeout(() => { child.unref(); finish(reason); }, 1000);
    };
    try {
      // Inspect raw local config outside repository discovery, with includes
      // disabled, before any command receives the actual repository directory.
      const env = gitEnvironment(executable);
      if (configOnly) env.GIT_DIR = '/dev/null';
      const prefix = configOnly ? ['--no-pager'] :
        ['--no-pager', '--no-replace-objects', '--git-dir=.git', '--work-tree=.',
          '-c', 'protocol.allow=never', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false'];
      child = spawn(executable, [...prefix, ...args], {
        cwd: configOnly ? parse(root).root : root, env, shell: false, windowsHide: true,
        detached: process.platform !== 'win32', stdio: [input === null ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      });
      child.stdout.on('data', (chunk) => {
        if (settled || stopping) return;
        size += chunk.length;
        if (size > cap) return stop('output_limit');
        chunks.push(chunk);
      });
      child.stderr.on('data', (chunk) => {
        if (settled || stopping) return;
        size += chunk.length;
        if (size > cap) stop('output_limit');
      });
      for (const stream of [child.stdin, child.stdout, child.stderr]) stream?.on('error', () => stop('git_failure'));
      child.once('error', () => stop('git_failure'));
      child.once('close', (code, signal) => {
        if (stopping) return finish(stopping);
        if (code !== 0 || signal) return allowFailure && code === 1 && !signal
          ? finish(null, null) : finish('git_failure');
        finish(null, Buffer.concat(chunks));
      });
      timer = setTimeout(() => stop('time_limit'), remaining);
      if (input !== null) child.stdin.end(input);
    } catch { stop('git_failure'); }
  });
}
function string(bytes) {
  try { return utf8.decode(bytes); } catch { fail('invalid_git_output'); }
}
function lines(bytes) {
  const s = string(bytes);
  if (!s) return [];
  if (!s.endsWith('\n')) fail('invalid_git_output');
  return s.slice(0, -1).split('\n');
}
function records(bytes) {
  const result = [];
  let begin = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) { result.push(bytes.subarray(begin, i)); begin = i + 1; }
  }
  if (begin !== bytes.length) fail('invalid_git_output');
  return result;
}

export async function readRepository(repo, options = {}) {
  const limits = safeLimits(options);
  const deadline = Date.now() + limits.timeMs;
  const result = {
    complete: true, counts: { refs: 0, commits: 0, blobs: 0, staged: 0, skipped: 0 },
    blobs: [], commits: [], tags: [], refs: [], limitations: [],
  };
  const mark = (code) => {
    result.complete = false;
    result.counts.skipped++;
    if (!result.limitations.includes(code)) result.limitations.push(code);
  };
  let root, executable, usedBytes = 0, pathCount = 0;
  const blobPaths = new Map(), commitObjects = new Set(), tagObjects = new Set(), treeObjects = new Set();
  const git = (args, cap = limits.bytes, input = null, allowFailure = false) => runGit(executable, root, args, deadline, cap, input, allowFailure);
  function addBlob(oid, path, source) {
    if (!OID.test(oid)) fail('invalid_git_output');
    if (!blobPaths.has(oid)) {
      if (blobPaths.size >= limits.blobs) { mark('blob_limit'); return; }
      blobPaths.set(oid, new Map());
    }
    if (path === undefined) return;
    // Count all observations, not merely deduplicated output path associations.
    if (++pathCount > limits.paths) fail('path_limit');
    const key = source + '\0' + path;
    blobPaths.get(oid).set(key, { path, source });
  }
  async function readTree(oid) {
    if (!OID.test(oid)) fail('invalid_git_output');
    const entries = records(await git(['ls-tree', '-r', '-z', oid]));
    for (const item of entries) {
      const decoded = string(item);
      const m = /^(\d{6}) (\w+) ([a-f0-9]+)\t([\s\S]+)$/.exec(decoded);
      if (!m || !OID.test(m[3])) fail('invalid_git_output');
      if (m[2] !== 'blob' || !['100644', '100755', '120000'].includes(m[1])) { mark('unsupported_entry'); continue; }
      // Symlink *tracked blob* is link target text, never followed; flag
      // special entries as incomplete rather than implying their targets audited.
      if (m[1] === '120000') mark('unsupported_entry');
      addBlob(m[3], m[4], 'history');
    }
  }
  async function infoMany(oids) {
    if (!oids.length) return [];
    const values = lines(await git(['cat-file', '--batch-check'], Math.min(limits.bytes, 2 * 1024 * 1024), Buffer.from(oids.join('\n') + '\n')));
    if (values.length !== oids.length) fail('invalid_git_output');
    return values.map((line, i) => {
      const m = /^([a-f0-9]+) (blob|commit|tag|tree) (\d+)$/.exec(line);
      if (!m || m[1] !== oids[i]) { mark('unsupported_entry'); return null; }
      const size = Number(m[3]);
      if (!Number.isSafeInteger(size) || size < 0) fail('invalid_git_output');
      return { oid: m[1], type: m[2], size };
    }).filter(Boolean);
  }
  async function readMany(entries) {
    const eligible = [];
    for (const entry of entries) {
      if (entry.size > limits.objectBytes) { mark('byte_limit'); continue; }
      if (usedBytes + entry.size > limits.bytes) { mark('byte_limit'); continue; }
      usedBytes += entry.size;
      eligible.push(entry);
    }
    if (!eligible.length) return [];
    const expected = eligible.reduce((sum, entry) => sum + entry.size + 150, 0);
    const raw = await git(['cat-file', '--batch'], Math.min(MAX.bytes + MAX.objects * 150, expected + 1024), Buffer.from(eligible.map((e) => e.oid).join('\n') + '\n'));
    let cursor = 0;
    const found = [];
    for (const entry of eligible) {
      const end = raw.indexOf(10, cursor);
      if (end < 0) fail('invalid_git_output');
      const header = string(raw.subarray(cursor, end));
      if (header !== `${entry.oid} ${entry.type} ${entry.size}`) fail('invalid_git_output');
      cursor = end + 1;
      if (cursor + entry.size >= raw.length || raw[cursor + entry.size] !== 10) fail('invalid_git_output');
      const bytes = Buffer.from(raw.subarray(cursor, cursor + entry.size));
      cursor += entry.size + 1;
      found.push({ oid: entry.oid, type: entry.type, bytes });
    }
    if (cursor !== raw.length) fail('invalid_git_output');
    return found;
  }
  try {
    root = localPath(repo);
    await checkGitDirectory(root, limits, deadline);
    executable = await resolveGitExecutable(root, undefined, deadline);
    const config = records(await runGit(executable, root, ['config', '--file', join(root, '.git', 'config'), '--no-includes', '--null', '--list'], deadline, 256 * 1024, null, false, true));
    for (const field of config) {
      const value = string(field);
      const cut = value.indexOf('\n');
      const key = (cut === -1 ? value : value.slice(0, cut)).toLowerCase();
      const val = cut === -1 ? '' : value.slice(cut + 1).toLowerCase();
      if (/^include(?:if)?\./.test(key) || /^extensions\.(?!objectformat$)/.test(key) ||
          /^remote\..*\.promisor$/.test(key) || ['core.worktree','core.fsmonitor','core.alternaterefscommand'].includes(key) ||
          (key === 'core.bare' && !['false','no','off','0'].includes(val))) fail('unsupported_repository');
    }
    const refs = lines(await git(['for-each-ref', '--format=%(objectname)%09%(refname)', '--count=' + (limits.refs + 1)]));
    if (refs.length > limits.refs) fail('object_limit');
    for (const row of refs) {
      const m = /^([a-f0-9]+)\t(refs\/[^\t\r\n]+)$/.exec(row);
      if (!m || !OID.test(m[1])) fail('invalid_git_output');
      result.refs.push({ oid: m[1], name: m[2] });
    }
    const head = await git(['rev-parse', '--verify', '--quiet', 'HEAD'], 1024, null, true);
    if (head) {
      const [oid, ...extra] = lines(head);
      if (!OID.test(oid) || extra.length) fail('invalid_git_output');
      result.refs.push({ oid, name: 'HEAD' });
    } else {
      // Unborn HEAD is valid only if symbolic to an absent branch.
      const symbolic = lines(await git(['symbolic-ref', '-q', 'HEAD'], 4096));
      if (symbolic.length !== 1 || !symbolic[0].startsWith('refs/heads/') ||
          result.refs.some((ref) => ref.name === symbolic[0])) fail('invalid_git_output');
    }
    result.counts.refs = result.refs.length;
    const commits = lines(await git(['rev-list', '--all', '--max-count=' + (limits.commits + 1), ...(head ? ['HEAD'] : [])]));
    if (commits.length > limits.commits) mark('commit_limit');
    for (const oid of commits.slice(0, limits.commits)) {
      if (!OID.test(oid)) fail('invalid_git_output');
      commitObjects.add(oid);
    }
    // Traverse non-commit ref targets and annotated tag chains. Refs may
    // legitimately point directly to a blob or tree.
    let frontier = [...new Set(result.refs.map((r) => r.oid))];
    const seen = new Set();
    while (frontier.length) {
      if (seen.size + frontier.length > limits.objects) fail('object_limit');
      const fresh = frontier.filter((oid) => !seen.has(oid)); frontier = [];
      if (!fresh.length) break;
      for (const oid of fresh) seen.add(oid);
      const info = await infoMany(fresh);
      const tagInfo = [];
      for (const entry of info) {
        if (entry.type === 'tag') tagInfo.push(entry);
        else if (entry.type === 'blob') addBlob(entry.oid);
        else if (entry.type === 'tree') treeObjects.add(entry.oid);
        else if (!commitObjects.has(entry.oid) && commits.length <= limits.commits) fail('invalid_git_output');
      }
      for (const entry of await readMany(tagInfo)) {
        if (tagObjects.has(entry.oid)) continue;
        tagObjects.add(entry.oid);
        result.tags.push({ oid: entry.oid, bytes: entry.bytes });
        const first = entry.bytes.indexOf(10);
        if (first < 0) fail('invalid_git_output');
        const m = /^object ([a-f0-9]+)$/.exec(string(entry.bytes.subarray(0, first)));
        if (!m || !OID.test(m[1])) fail('invalid_git_output');
        if (!seen.has(m[1])) frontier.push(m[1]);
      }
      frontier = [...new Set(frontier)];
    }
    for (const oid of [...commitObjects, ...treeObjects]) await readTree(oid);
    for (const item of records(await git(['ls-files', '--stage', '-z']))) {
      const m = /^(\d{6}) ([a-f0-9]+) ([0-3])\t([\s\S]+)$/.exec(string(item));
      if (!m || !OID.test(m[2])) fail('invalid_git_output');
      result.counts.staged++;
      if (m[3] !== '0' || !['100644','100755','120000'].includes(m[1]) || /^0+$/.test(m[2])) {
        mark('unsupported_entry'); continue;
      }
      if (m[1] === '120000') mark('unsupported_entry');
      addBlob(m[2], m[4], 'index');
    }
    const commitInfo = await infoMany([...commitObjects]);
    for (const entry of await readMany(commitInfo)) {
      if (entry.type !== 'commit') { mark('invalid_git_output'); continue; }
      result.commits.push({ oid: entry.oid, bytes: entry.bytes });
    }
    const blobInfo = await infoMany([...blobPaths.keys()]);
    for (const entry of await readMany(blobInfo)) {
      if (entry.type !== 'blob') { mark('invalid_git_output'); continue; }
      result.blobs.push({ oid: entry.oid, bytes: entry.bytes, paths: [...blobPaths.get(entry.oid).values()] });
    }
  } catch (error) {
    mark(error instanceof ReaderError && LIMITATIONS.has(error.code) ? error.code :
      ['ENOENT','ENOTDIR','EACCES','EPERM'].includes(error?.code) ? 'invalid_repository' : 'git_failure');
  }
  result.counts.refs = result.refs.length;
  result.counts.commits = result.commits.length;
  result.counts.blobs = result.blobs.length;
  return result;
}

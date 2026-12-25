#!/usr/bin/env node
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildReport, incompleteReport, renderReport, sanitizeReport } from './report.mjs';

export const VERSION='0.1.0';
const HELP=`Voss Release Guard ${VERSION}

Usage:
  node src/cli.mjs --repo <local-repository> [--format json|markdown]
  node src/cli.mjs --help
  node src/cli.mjs --version

Read accessible local Git refs and index for suspected privacy and release
indicators. An explicit repository directory is required. No network,
repository mutation, or shell evaluation is performed by this CLI.

Keep reports private. Findings are suspected indicators, not confirmed leaks.
Exit 0: complete examination of supported scope; no suspected findings.
Exit 1: complete examination of supported scope; suspected findings to review.
Exit 2: incomplete examination, invalid arguments, or processing failure.
`;

class UsageError extends Error {}
const invalid = () => { throw new UsageError('Invalid command arguments. An explicit --repo directory is required for a scan. Use --help.'); };

export function parseArgs(argv) {
  if (!Array.isArray(argv) || argv.length>4 || argv.some(x=>typeof x!=='string')) invalid();
  if (argv.length===1 && argv[0]==='--help') return {command:'help'};
  if (argv.length===1 && argv[0]==='--version') return {command:'version'};
  const options = new Map();
  for (let i=0;i<argv.length;i+=2) {
    const key=argv[i], value=argv[i+1];
    if (!['--repo','--format'].includes(key) || options.has(key) ||
        typeof value!=='string' || !value.trim() || value.length>4096 ||
        value.startsWith('-') || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) invalid();
    options.set(key,value);
  }
  const repo=options.get('--repo'), format=options.get('--format')??'markdown';
  if (!repo || !['markdown','json'].includes(format)) invalid();
  return {command:'scan',repo,format};
}

/** Dependency argument is for controlled local tests only. */
export async function main(argv=process.argv.slice(2),io={stdout:process.stdout,stderr:process.stderr},dependencies) {
  let options;
  try { options=parseArgs(argv); }
  catch { io.stderr.write('Voss Release Guard: invalid arguments. Use --help.\n'); return 2; }
  if (options.command==='help') { io.stdout.write(HELP); return 0; }
  if (options.command==='version') { io.stdout.write(VERSION+'\n'); return 0; }
  let report;
  try {
    const reader=dependencies?.readRepository ?? (await import('./git-reader.mjs')).readRepository;
    const scanners=dependencies?.scanners ?? {
      ...await import('./detectors.mjs'),
      ...await import('./policy.mjs'),
    };
    report=buildReport(await reader(options.repo),scanners);
  } catch {
    // Any native/Git exception may include local identifiers or command output.
    report=incompleteReport();
  }
  try {
    const safe=sanitizeReport(report);
    io.stdout.write(renderReport(safe,options.format));
    return !safe.complete ? 2 : safe.summary.total ? 1 : 0;
  } catch {
    io.stderr.write('Voss Release Guard: report processing failed.\n');
    return 2;
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href===import.meta.url) {
  process.exitCode=await main();
}

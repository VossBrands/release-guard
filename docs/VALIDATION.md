# Validation

Release Guard reports bounded, heuristic indicators from the selected local
Git refs, reachable history and index. A complete run means the supported
scan finished within its limits; it is not evidence that no secret exists.
An incomplete run requires further review.

## Reproduce the local tests

From a trusted Release Guard checkout with Node.js and Git already available:

```sh
npm test
node --test test/integration.test.mjs
node src/cli.mjs --help
```

Observed locally on Linux, Node.js v24.24.0, Git 2.56.1:

| Test | Observed result |
| --- | --- |
| Full `npm test` | 45 passed, 0 failed, 0 skipped |
| Actual CLI integration suite | 5 passed, 0 failed, 0 skipped |

The integration suite creates disposable normal Git repositories. All sensitive
evidence is fictitious fixture data, assembled only inside the temporary test
repository, not a real credential or customer record. It exercises:

- A normal clean repository with legitimate ignore rules and a deliberately
  ignored synthetic file: no findings, exit 0. The ignored working-tree file
  is outside the supported ref/index scan.
- A synthetic token removed in a later commit and a separate staged-only token:
  history and index indicators both detected, exit 1, tracked sensitive path
  indicator present. The report identifies the two Git object IDs without
  returning raw paths or fixture values.
- Synthetic commit email identity and workflow policy indicators: exit 1, with
  no raw email, workflow path or YAML snippet in either report format.
- Binary and oversized tracked objects: complete=false, nonzero skipped
  count and explicit limitations, exit 2.
- Unsupported bare repositories, invalid repository paths and invalid or
  duplicate CLI arguments: exit 2 without echoing raw user-supplied values.

Before and after each valid-repository scan the integration tests compare
Git HEAD, refs, status, index hash and local config hash. Both JSON and Markdown
are checked for raw fixture evidence leakage. Tests use only local Git operations;
no remote fetch, credential validation, installation or GitHub mutation occurs.

## Actual public-repository interoperability

The candidate CLI also executed read-only, offline scans of clean local clones
at these exact public source revisions:

| Repository and commit | Refs / commits / unique blobs / index entries | Complete | High / medium / low | Exit |
| --- | ---: | --- | ---: | ---: |
| [Agent Skills](https://github.com/VossBrands/agent-skills/tree/3975f02da130c6fab81e3539cb0d4e1bc63c6cc4) | 4 / 5 / 43 / 39 | yes | 0 / 2 / 0 | 1 |
| [Site Audit](https://github.com/VossBrands/site-audit/tree/1e60d42fbf1df60cb28f97dbfd90e09ce6cdd5ff) | 4 / 6 / 48 / 37 | yes | 1 / 5 / 0 | 1 |
| [Launch Kit](https://github.com/VossBrands/launch-kit/tree/f96fd4f6ed92ba12f143647c888bab60c38a027a) | 4 / 3 / 22 / 22 | yes | 0 / 0 / 0 | 0 |
| [CLI](https://github.com/VossBrands/cli/tree/524326beb66c3b7bf09cd64f1e2a1dfa596ef8f7) | 4 / 4 / 21 / 20 | yes | 0 / 1 / 0 | 1 |
| [Public profile](https://github.com/VossBrands/.github/tree/bb88dd5e286f50e7a6ac9e55ae63e4f4a69993a3) | 4 / 3 / 1 / 1 | yes | 0 / 0 / 0 | 0 |

All five reports recorded zero skips and no limitation codes. Their HEAD,
refs and Git status remained unchanged. Refs include the scanner's explicit
HEAD reference; index entries include tracked stage-zero files, not just files
changed since HEAD.

The two Agent Skills findings are assignment-shaped indicators in validator
source code with regex/code and placeholder/redaction context. All six Site
Audit findings are in test files with surrounding synthetic fixture or
placeholder context. The latter rule counts are one token-format indicator,
one bearer indicator, one assignment indicator and three URL-credential
indicators. This classification comes from the public fixture or source
context, not from authenticating a credential. No matched values, file paths,
or evidence snippets are reproduced here. These are review candidates;
none is established to be an active credential. The CLI repository returned
one assignment-shaped indicator in a test file with explicit synthetic context.
Launch Kit and the public profile returned no matched indicators for the
inspected scope and limits.

## Limits and outstanding checks

- The tested local checkout and refs do not represent GitHub issues, comments,
  releases, assets, Actions logs, caches, deleted remote refs or every clone.
  The scan does not include unstaged/untracked/ignored working-tree data,
  Git LFS payloads or unreachable Git objects.
- A heuristic match is not an authenticated credential, and a zero result
  does not prove there are none. Investigate matches using their protected
  local source context; never transmit a matching value to validate it.
- The scan does not certify production security, permissions, source licensing,
  dependency supply-chain safety or hosted repository visibility.
- The initial Linux validation did not establish behavior on macOS.
  Evaluate platform and exact revision CI evidence separately.

## Independent candidate self-check

A disposable synthetic Git snapshot containing the 24 candidate files completed
without skips or findings after constructing a synthetic test property at runtime.
The detector itself was unchanged; the negative test retains the same runtime
meaning. This check describes only the candidate and implemented rule families.

## Native Windows verification

Node v26.13.1, Git 2.56.1.windows.1: 44 of 45 tests passed, with one explicit skip for unavailable symbolic-link fixture creation. Linux exercised all 45 with no skips. The five authorized public Voss worktrees completed on native Windows with the same per-repository findings, zero skips and unchanged HEAD/status; local ref counts varied because the worktrees also retain additional local or remote-tracking refs. No detected value or path was printed.

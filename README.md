# Voss Release Guard

**Bounded, local Git release-hygiene checks** for developers preparing code for
review or public distribution. Release Guard identifies suspected credential
shapes, sensitive filenames, selected commit authorship patterns, and simple
workflow configuration risks without returning the matched contents.

This is an independent, dependency-free source tool from Voss Labs, not a
complete secret scanner, vulnerability audit, compliance assessment, adversarial
sandbox, credential validation service, or publishing system.

## Requirements

- An existing Node.js version 22 or later.
- An existing Git command-line executable.
- Explicit authorization to inspect a reviewed, supported local Git checkout.

Run directly from source; no installation of dependencies, tokens, accounts or
external services are required by this scanner. It does not clone or fetch
repositories, access a remote API, contact credential providers, modify Git
state, or publish anything.

## Quick start

From a reviewed Release Guard checkout:

```sh
node src/cli.mjs --help
node src/cli.mjs --version
node src/cli.mjs --repo '/path/to/reviewed-repository' --format markdown
```

Windows PowerShell:

```powershell
node src/cli.mjs --repo 'C:\work\reviewed-repository' --format json
```

Only supply an authorized normal local Git checkout. There is no implicit
repository or default current-directory scan. The path must be a supported,
ordinary local repository, not a remote URL. These path examples are fictional.
Use a trusted host PATH with absolute entries and an ordinary local filesystem with no concurrent hostile mutation. Git is resolved to an existing absolute executable outside the selected repository; relative PATH entries and repository-local executables are not used. The tool is not a sandbox.

## What gets inspected?

- Git history and objects available locally and reachable from the local refs
  and HEAD, within the traversal and resource limits.
- Staged index entries, without reading unstaged working-tree files or
  untracked contents. A tracked symbolic-link target is scanned as raw Git blob text without following the link, but coverage is marked incomplete.
- Selected bounded UTF-8 text including blobs, commit and tag metadata/text, and local ref names; tracked paths are used as input to filename heuristics. Commit author/committer and annotated-tag tagger identity metadata support advisory rules. Findings do not reproduce those raw values.

An unborn symbolic HEAD has no existing target ref/object to scan; its target name is excluded, but staged index entries remain in scope. Locally cached remote-tracking refs are not an authoritative view of remote branches. The scanner does not fetch missing objects or inspect Git hosting
service data. It does not audit remote or deleted refs, unreachable objects,
reflogs, logs, issue/PR comments, release assets, caches, production services,
other repositories, or every Git representation. Bare repositories, shallow
history, linked worktrees, submodules, alternates and promisor/partial-clone
object stores are outside the ordinary supported scope and may produce a
rejection or incomplete result.

## Rule families and limitations

| Family | Example purpose | Limitations |
| --- | --- | --- |
| Credential-shaped text | Match selected recognized token/key shapes and literal credential context | A match is not a real/valid credential; other shapes can be missed |
| Sensitive tracked paths | Detect selected filename patterns commonly associated with credentials | Names alone do not establish sensitive contents; ignore rules are not secrets |
| Git identity metadata | Advise on author/committer/tagger metadata that differs from GitHub noreply conventions | A personal address or public attribution can be intentional; no identity validity judgment |
| Workflow configuration | Flag selected simple potentially risky automation patterns | Text heuristics, not full YAML parsing, runtime analysis, or a vulnerability audit |

Indicators can be false positives, including synthetic test fixtures and
legitimate public metadata. High, medium and low severity describe relative
review priority, not evidence of actual credential validity, compromise or
exploitability. Unrecognized credential families, split/encoded text, unusual
formats, hidden records, skipped inputs and inaccessible history may be missed.

## Reports and exit codes

Markdown is the default human-readable format. Use `--format json` when
processing a report locally. Reports expose controlled rule identifiers,
subject types, relevant full Git object IDs and line numbers where available,
not raw secret values, filenames, paths, email addresses, or snippets.

**Keep reports private.** Even a full object identifier can enable an
authorized operator to locate sensitive source material. Do not publish raw
reports to public issues, CI logs or external tools.

| Exit code | Meaning |
| --- | --- |
| 0 | Scan completed within scope and reported no suspected findings. Not a safety guarantee. |
| 1 | Scan completed within scope and detected suspected findings. Review privately. |
| 2 | Invalid arguments, unsupported scope, operational error, incomplete scan, skipped data, or exceeded resource bounds. Never treat as clean. |

Incomplete coverage takes precedence over a finding-only exit status. A
successful scan does not imply that unreachable data or all possible secret
types were inspected. See [Usage](docs/USAGE.md) for private triage and exact
commands. See [Security](SECURITY.md) before handling any suspected exposure.

## Bounds and independent review

The scanner limits reachable commits and blobs, historical/staged paths,
aggregate and per-file bytes, and Git subprocess time/output. Unsupported binary
or invalid UTF-8 data, skipped records, unreadable inputs, exceeded limits
or incomplete coverage must not be reported as clean. See
[Architecture](docs/ARCHITECTURE.md) for scope and resource limits.

The included tests use disposable synthetic Git repositories; no real
credentials or production history are required. Run:

```sh
npm test
```

Local tests and CI only establish behavior of the tested revision and
environment. Review real release candidates and the surrounding publication
surfaces separately. Do not test suspected credentials or automatically rotate
them, erase history, or publish source on the strength of this report.

## Project information

- [Usage](docs/USAGE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Validation](docs/VALIDATION.md)
- [Security](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [MIT License](LICENSE)

The project uses original source and documentation created for Voss Labs with
AI-assisted development and independent review. Git and Node.js are external
prerequisites with their own licenses. GitHub Actions are pinned external
services, not bundled source. No third-party runtime packages are included.
The package is marked private to prevent accidental registry publication.
The license grants no unrelated proprietary rights or trademark rights.

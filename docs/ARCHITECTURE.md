# Architecture

## ADR-001 — Bounded local Git release-hygiene scanner

**Decision:** Use Node.js 22+ standard APIs and an existing Git executable to
inspect explicitly authorized local Git objects, apply bounded static
heuristics, and return reports that do not reproduce raw matched data.

### Context

Release review must cover more than the current working-tree text. Previously
committed but still reachable data and staged changes may be relevant.
However, blindly traversing arbitrary filesystem content, executing repository
code, contacting remote providers, or validating credential values increases
privacy, integrity and operational risks. This tool chooses a smaller local,
read-only evaluation scope with explicit incomplete outcomes.

### Data flow

1. Validate explicit command, repository path and output format.
2. Verify supported normal Git checkout layout before reading local repository
   metadata with bounded streaming directory traversal. Resolve Git as an existing host executable from absolute trusted PATH entries, ignoring relative entries and repository-local executables. Use read-only Git operations with bounded subprocess output/time.
3. Enumerate supported reachable local refs/HEAD and staged index, including
   relevant commit, tree, tag and blob objects within count/size limits. An unborn symbolic HEAD target name has no existing ref/object and is excluded; staged entries are still examined.
4. Analyze bounded textual content and selected metadata using controlled
   static rules. Deduplicate where appropriate while preserving the defined scope.
5. Render only a limited report schema with rule identifiers, severity, subject
   types, full OIDs and line information. Do not expose source text, raw
   filename/path, metadata address, or untrusted diagnostics.
6. Return an exit status that distinguishes complete zero-indicator scans,
   complete scans with suspected findings, and incomplete/invalid scans.

### Resource limits

| Resource | Maximum |
| --- | --- |
| Reachable commits | 500 |
| Unique blobs | 5,000 |
| Paths considered across history and staged index | 20,000 |
| Aggregate inspected object bytes | 16 MiB |
| Individual object bytes | 256 KiB |
| Local refs | 5,000 |
| Metadata entries / traversal objects | 30,000 |
| Reader deadline | 30 seconds overall |
| Git subprocess output | Bounded per operation |
| Report findings | 1,000 |

Any skipped, unreadable, unsupported, malformed or over-limit input cannot
produce a clean complete report. If traversal cannot establish the supported
scope or output cannot be safely delivered, the result is incomplete (exit 2).
Binary or invalid UTF-8 data is not treated as safely scanned text. The heuristic conservatively treats ASCII control bytes other than tab, line feed and carriage return (including DEL) as binary, even when the bytes decode as UTF-8. A tracked symbolic-link target is scanned as raw Git blob text, never followed as a filesystem link, and marks coverage incomplete.

### Trust boundary and exclusions

Only selected Git history and index data are in scope. Do not read unstaged
working-tree changes or untracked files. The required ordinary local Git
checkout is not a malicious-filesystem sandbox. Linked worktrees, shallow and
partial history, bare repositories, submodules, alternates/promisor stores or
unavailable local objects are outside the complete supported scope and may
produce rejection/incomplete coverage. Use a trusted Git executable and filesystem
without concurrent hostile writes. Operating system mounts and executable
behavior are outside the scanner's isolation guarantees.

The scanner does not fetch missing data, resolve remote services, use provider
credentials, exercise suspected secrets, invoke repository hooks or execute
repository code. It does not modify index/history/working tree, remote refs,
credentials or account settings. It cannot assess previously unreachable or
deleted data, remote-only objects, caches or Git-hosted metadata outside the
inspected object graph.

### Rule and report contracts

Rules are narrow, local indicators, not facts about credential validity or
security status. A token-shaped match may be synthetic. A sensitive path
may contain only documentation. Non-noreply commit author/committer and annotated tagger metadata are advisories about
potential exposure, not proof of identifying a person or ownership. Workflow
text patterns do not implement a complete YAML interpreter or security analysis.

No raw secret, path, email address, source snippet, matched text, or arbitrary
Git diagnostics belongs in the output. Full object IDs and line numbers are
controlled location evidence intended for authorized private manual triage.
Reports remain confidential even with minimized values. Invalid, unsupported or
incomplete evidence must override a zero-indicator status.

### Alternatives and trade-offs

- Comprehensive scanners may recognize more credential providers, binary
  formats and historical representations; they may require dependencies and a
  broader operating boundary.
- Remote API queries and credential verification can increase exposure,
  permissions and side effects. They are outside this project's scope.
- A bounded static local scan reduces data exposure and complexity, but cannot
  eliminate false positives or false negatives. The report must not certify
  repository safety.

### Verification

Run synthetic regression tests with an existing Git and Node.js runtime.
Test reachable historical content, staged-only content, excluded worktree
changes, unsafe paths, unsupported layouts, resource bounds, failure
propagation, raw-value suppression and deterministic report shape. Test the
actual CLI entrypoint and verify reports visually and structurally. CI uses
official immutable action versions, read-only permissions, no persisted
checkout credentials, no dependency installation and no release operation.

Synthetic credential examples must be assembled from fragments at runtime; do
not commit complete credential-shaped payloads. Check the exact revision and
observed result before making a release claim. See [usage](USAGE.md) and
[security](../SECURITY.md).

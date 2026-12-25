# Usage and safe triage

Release Guard scans a specifically selected, authorized existing local Git
checkout. Use a reviewed copy of the scanner and an existing Node.js 22+ and
Git executable resolved from trusted absolute host PATH entries, not repository-local or relative PATH entries. There is no package installation or remote connection needed.

## Reproduce command help

```sh
node src/cli.mjs --help
node src/cli.mjs --version
```

Commands shown here use fictional paths and identifiers. Never select a
repository simply because it exists on your computer: you must have permission
to inspect it and handle its output.

## Scan and save output

POSIX shell:

```sh
node src/cli.mjs --repo '/path/to/reviewed-repository' --format markdown
```

PowerShell:

```powershell
node src/cli.mjs --repo 'C:\work\reviewed-repository' --format json
```

To save a report, use a new filename in a local private directory outside the
scanned repository; avoid paths inside public repositories or synchronized
folders. Redirect only after choosing the location yourself. The following are
illustrative commands, not instructions to create the example directories:

```sh
node src/cli.mjs --repo '/path/to/reviewed-repository' --format json > '/path/to/private/release-report.json'
result=$?
printf 'Scan exit status: %s\n' "$result"
```

PowerShell:

```powershell
node src/cli.mjs --repo 'C:\work\reviewed-repository' --format json > 'C:\private\release-report.json'
$LASTEXITCODE
```

Shell redirection can create or overwrite a file before the scanner completes.
Do not replace prior evidence inadvertently. A missing, empty or malformed
report is not a clean scan. Check process status before relying on a saved report:

| Status | Interpretation |
| --- | --- |
| 0 | Complete under the supported local scope, no suspected indicators. No guarantee of safety. |
| 1 | Complete under the supported scope, with suspected indicators. |
| 2 | Invalid command, unsupported repository, error, skipped input or incomplete coverage. |

Treat all reports as private, including zero-finding reports. The scanner
omits matched values and source paths, but full object IDs and line numbers may
still identify sensitive material.

## Understand findings before following up

Use the reported rule ID and severity as context for private manual review.
No scanned token is validated against a provider; a regex match can be a
fictional or expired value. A sensitive filename is not proof that the file
contains a secret. Commit author/committer and annotated-tag tagger names or contact metadata may have intentional public authorship. Workflow heuristics detect selected patterns, not actual exploitability.

The scanner never reproduces secret text, source snippets, names or addresses
in reports. To correlate a relevant blob ID with local Git history, a reviewed
developer can inspect the metadata in a private terminal. For example:

```sh
git -C '/path/to/reviewed-repository' log --all HEAD --find-object='<blob-oid>' --format='%H' --no-patch
git -C '/path/to/reviewed-repository' ls-files --stage
```

Replace the entire `<blob-oid>` placeholder (including angle brackets) with
the full hexadecimal blob ID supplied by the report. The first command can
help identify commits that change the object's occurrence count; it is not a
complete enumeration of every commit that contains the object. The second
lists staged metadata, including paths: inspect privately and do not share that
output. The commands do not print matched secret contents. They may reveal
private object IDs or metadata, so avoid public logs. Do not use a raw blob or
history display command to paste sensitive values into a public report.

When a real credential exposure is suspected, stop publishing the affected
material and consult its authorized owner privately. If confirmation is
required, the owner should use official credential-management channels.
Do not send the credential to a checker, attempt logging in with it, or submit
it in an issue. Any revocation, rotation, history rewrite or access change is a
separate authorized action. Removing a secret from the current branch cannot
erase prior copies, caches or logs.

## Coverage gaps

The scan examines Git data already present locally, including supported reachable
history and the staged index. Unstaged changes and untracked files are not
scanned. Unborn symbolic HEAD target names are not existing refs and are excluded, while the staged index remains in scope. Tracked symbolic-link targets are scanned as raw Git blob text without following the link, and such entries mark coverage incomplete. A complete scan is only complete within this declared scope. It does
not prove that remote history, previously removed refs, dangling objects,
unreachable data, issue descriptions, PR comments, GitHub Actions logs, assets,
packages, CDN caches or other services contain no sensitive information.
Shallow, linked, bare, alternate, partial/promisor and submodule layouts may be
rejected or incomplete. Binary and malformed UTF-8 inputs are not safely
interpreted as normal text; incomplete coverage returns status 2.

Do not deliberately evade a safety or resource limit. If a repository cannot
be safely examined in supported scope, perform a separate authorized review
with appropriate tools and confidentiality controls. Never reinterpret
incomplete coverage as no findings.

## Development verification

Run `npm test` from the source checkout using the existing Git and Node
executables. Tests construct synthetic repositories locally and must never
require real secrets or production data. See [Architecture](ARCHITECTURE.md)
and [Security](../SECURITY.md) for the intended boundaries.

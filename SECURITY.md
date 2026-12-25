# Security

## Authorization and scope

Release Guard is a local, read-only scanner for a selected Git repository.
Only scan an existing normal local checkout that you are authorized to inspect.
Do not scan other people's repositories, private company projects or external
systems merely because they are reachable. The caller supplies and reviews the
repository explicitly. This tool does not discover other repositories, access
remote hosts, fetch missing objects, check credential validity, rotate or revoke
tokens, amend history, delete data, commit, push or publish.

The intended scan scope is Git objects reachable from local refs and HEAD, and
the staged index. Unstaged working-tree changes and untracked files are not
inspected. A tracked symlink contributes its raw Git blob target text, is never followed, and marks coverage incomplete. An unborn symbolic HEAD target name is not an existing ref/object and is excluded; staged entries remain in scope. Local refs may include branches, tags, stash or locally cached
remote-tracking refs depending on available repository metadata. They do not
represent every currently remote, previously deleted or inaccessible ref.
Unsupported layouts, incomplete history, and linked/external object stores may
be rejected or reported incomplete.

The scanner uses existing Git and Node.js standard APIs. Git is resolved to an absolute trusted host executable from absolute PATH entries, never from the selected repository or a relative PATH entry. The caller is responsible for trusting the host PATH. It is not a sandbox,
host isolation boundary, antivirus, or malicious-repository execution defense.
Use a reviewed normal local checkout with ordinary filesystem paths, trusted Git
executable, and no concurrent hostile modification. Filesystem mounts and
operating-system security behavior are not provided by this scanner. Do not
point it at untrusted special paths or independently mutable shared repositories.

## Findings and reports

Credential-shaped strings, sensitivity hints, authorship metadata and workflow
patterns are suspected indicators only. They do not prove secret validity,
compromise, identity, exploitability or compliance. High, medium and low
severity labels prioritize review; no live verification is performed. Regex
detection can miss unusual encodings, split or obfuscated values, unsupported
formats and unknown providers. Legitimate examples may match. A zero-finding
result is not a guarantee of release safety.

Report output deliberately omits raw secret values, filenames, paths, email
addresses and source snippets. Even object identifiers and line numbers may
locate sensitive material, so treat all reports as confidential. Do not post them
to public issues, CI logs, support chats or external services. Carefully inspect
the relevant object locally using Git metadata first; avoid printing its content
into logs or copying raw matches.

If a suspected credential is real, stop publication of affected material and
notify the authorized credential owner through an appropriate private route.
A credential exposed previously may require authorized revocation or rotation
regardless of whether it is removed from the current revision. Do not test
credentials, automatically rewrite or force-push history, delete evidence, or
change third-party access based solely on this scanner's output.

Unsupported data, skipped files, missing objects, size/time/count limits or
incomplete reports must be treated as incomplete, not clean. Conduct separate
review of release notes, PR comments, remote CI logs, artifacts, cached objects,
attached files and other materials outside the local scan.

## Vulnerability reporting

Use an authorized private maintainer route. If available, verify and use
GitHub private vulnerability reporting for the scanner itself. Provide the
affected revision, environment, observed behavior, and a minimal synthetic
reproduction. Never include real credentials, raw repository reports,
production data, or exploitable details in public issues.

The project is licensed under MIT without warranty.

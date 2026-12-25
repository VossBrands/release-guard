# Contributing

Voss Release Guard is a bounded, read-only local Git scanner. It reports
suspected release-hygiene indicators and incomplete coverage, not validated
secrets or proof that a repository is safe to publish.

## Development

Use an existing Node.js 22+ runtime and Git executable. From a reviewed
Release Guard checkout:

```sh
node src/cli.mjs --help
node src/cli.mjs --version
npm test
```

No package installation is needed. Tests create disposable synthetic local Git
repositories, never inspect real customer history, and never contact a remote.
Build token-shaped fixtures in memory from clearly synthetic fragments; do not
commit complete credential-like strings, real names/addresses, private paths,
hostnames or sensitive identifiers.

## Engineering expectations

- Require explicit scope for a reviewed normal Git checkout; never scan another
  repository or the current directory implicitly.
- Read only supported reachable local Git records and staged index entries.
  Do not read working-tree or untracked contents, fetch objects, run hooks,
  mutate refs or validate credentials with external providers.
- Preserve bounded subprocess and object traversal behavior. Unsupported,
  skipped, unreadable or partially scanned evidence must not yield a clean
  report.
- Use stable rule IDs, controlled categories and severities. Findings must avoid
  exposing raw matched text, filenames, email addresses, paths, commit messages,
  remote references or error details.
- Keep reports private; object IDs and line numbers can still help identify
  sensitive material locally.
- State known false-positive and false-negative behavior; do not represent
  heuristics as proof of credential validity, exploitability, identity ownership
  or legally required action.
- Exercise the actual CLI, invalid syntax, unsupported Git layouts and
  incomplete conditions in synthetic tests. Record actual commands, exact
  versions and results.
- Record provenance of new rules. Review changes to the trust boundary,
  dependencies or supported Git representations independently.

Open a focused pull request with context, scope, verification and remaining
limitations. See [Security](SECURITY.md) and [Code of conduct](CODE_OF_CONDUCT.md).
Never paste real scanner output or secrets into a public issue or PR.

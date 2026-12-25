## Context

What release-hygiene problem does this solve?

## Scope

-

## Verification

- Exact commands and versions:
- Observed tests, including negative paths:
- Remaining scope and false-positive limitations:

## Checklist

- [ ] No Git worktree/untracked-content scanning, remote operation, credential validation or repository mutation.
- [ ] All scoped local refs and staged entries are accounted for; incomplete evidence cannot produce a clean scan.
- [ ] Bounds and unsupported repository forms fail closed.
- [ ] Findings use controlled rule IDs, subject types, object IDs and line numbers, not matched values, filenames, metadata addresses or snippets.
- [ ] Test fixtures are synthetic; token shapes are assembled from fragments at runtime, never committed as complete credential-like strings.
- [ ] Documentation distinguishes suspected indicators from confirmed valid credentials or complete assurance.
- [ ] No private repository information, source secrets, production records or raw security output are included.

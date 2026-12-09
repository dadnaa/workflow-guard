# Workflow Guard

A small defensive static analyzer for GitHub Actions workflows. It highlights four common hardening gaps: missing explicit permissions, writable or wildcard permissions, actions not pinned to a full commit SHA, and untrusted GitHub event data interpolated directly into shell commands. It also warns when `pull_request_target` checks out a pull request's head commit.

> This is a learning and review aid, not a replacement for code review or a complete security scanner. Findings need human triage; not every flagged pattern is exploitable in every context.

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
workflow-guard examples/vulnerable.yml
```

The sample intentionally contains findings, so the command exits with status 1. Scan a repository's workflows and print machine-readable JSON with:

```bash
workflow-guard .github/workflows --format json
```

Pass one YAML file or a directory (searched recursively). The CLI exits 1 when it finds issues and 2 for invalid input or YAML; it exits 0 when no findings are present. Redirect JSON to a file if you want to archive a report:

```bash
workflow-guard .github/workflows --format json > workflow-report.json
```

## Checks

| ID | What it reports | Suggested mitigation |
| --- | --- | --- |
| WFG001 | Workflow has no top-level `permissions` declaration | Declare the minimum required token permissions; grant job-specific permissions where needed. |
| WFG002 | A third-party action uses a tag or branch instead of a 40-character commit SHA | Pin `uses:` to a reviewed full commit SHA and document the corresponding release. |
| WFG003 | An untrusted event value is interpolated directly into a `run:` script | Pass the value through an environment variable and quote/validate it in the script. |
| WFG004 | `pull_request_target` checks out the pull request head revision | Avoid running untrusted code in a privileged workflow; redesign the trigger/job boundary. |

The analyzer intentionally keeps the rules small and explainable. It uses safe YAML parsing and reports malformed YAML rather than silently skipping it. It does not evaluate expressions, expand reusable workflows, or prove that a workflow is safe.

## Development

```bash
python -m pip install -e '.[test]'
pytest
```

The GitHub Actions CI workflow runs the test suite on pushes and pull requests.

## Resume example

After running the tool against real workflows and recording evidence, adapt this to your measured results:

> Built a Python static analyzer for GitHub Actions that flags excessive token permissions, mutable action references, and shell-injection-prone expressions; added automated tests and CI.

Only claim detection counts or impact you have actually measured. See [SECURITY.md](SECURITY.md) for responsible-use guidance.

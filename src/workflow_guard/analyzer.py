"""Static checks for common GitHub Actions workflow hardening issues."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_UNTRUSTED_EXPRESSION = re.compile(
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body))\s*\}\}"
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    location: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def load_workflow(path: Path) -> Any:
    """Load YAML safely, raising a useful error for malformed input."""
    with path.open(encoding="utf-8") as workflow_file:
        return yaml.safe_load(workflow_file)


def _steps(document: Any):
    if not isinstance(document, dict):
        return
    jobs = document.get("jobs", {})
    if not isinstance(jobs, dict):
        return
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps", [])
        if isinstance(steps, list):
            for index, step in enumerate(steps):
                if isinstance(step, dict):
                    yield job_name, index, step


def _action_is_pinned(reference: str) -> bool:
    if reference.startswith("./") or reference.startswith("docker://"):
        return True
    if "@" not in reference:
        return False
    return bool(_SHA.fullmatch(reference.rsplit("@", 1)[1]))


def analyze(document: Any, file: str = "<input>") -> list[Finding]:
    """Return deterministic findings for one parsed workflow document."""
    if not isinstance(document, dict):
        return []

    findings: list[Finding] = []
    if "permissions" not in document:
        findings.append(Finding(
            "WFG001", "medium", "Workflow does not declare explicit token permissions.",
            file, "permissions",
        ))

    permissions = document.get("permissions")
    if isinstance(permissions, str) and permissions.lower() == "write-all":
        findings.append(Finding(
            "WFG001", "high", "Workflow grants write-all token permissions.", file, "permissions",
        ))
    elif isinstance(permissions, dict):
        for scope, access in permissions.items():
            if str(access).lower() == "write":
                findings.append(Finding(
                    "WFG001", "medium", f"Permission '{scope}' grants write access.",
                    file, f"permissions.{scope}",
                ))

    event = document.get("on", document.get(True, {}))
    if isinstance(event, str):
        is_pr_target = event == "pull_request_target"
    elif isinstance(event, dict):
        is_pr_target = "pull_request_target" in event
    elif isinstance(event, list):
        is_pr_target = "pull_request_target" in event
    else:
        is_pr_target = False

    for job_name, index, step in _steps(document) or ():
        location = f"jobs.{job_name}.steps[{index}]"
        uses = step.get("uses")
        if isinstance(uses, str):
            if not _action_is_pinned(uses):
                findings.append(Finding(
                    "WFG002", "medium", f"Action '{uses}' is not pinned to a full commit SHA.",
                    file, f"{location}.uses",
                ))
            if is_pr_target and uses.startswith("actions/checkout@"):
                with_value = step.get("with", {})
                if isinstance(with_value, dict):
                    ref = str(with_value.get("ref", ""))
                    if "github.event.pull_request.head" in ref or "github.head_ref" in ref:
                        findings.append(Finding(
                            "WFG004", "high",
                            "pull_request_target checks out an untrusted pull request head.",
                            file, f"{location}.with.ref",
                        ))

        run = step.get("run")
        if isinstance(run, str) and _UNTRUSTED_EXPRESSION.search(run):
            findings.append(Finding(
                "WFG003", "high",
                "Untrusted GitHub event data is interpolated directly into a shell script.",
                file, f"{location}.run",
            ))

    return findings

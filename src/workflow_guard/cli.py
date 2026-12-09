"""Command-line interface for Workflow Guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from workflow_guard.analyzer import Finding, analyze, load_workflow


def _files(path: Path) -> list[Path]:
    if path.is_file():
        if path.suffix.lower() not in {".yml", ".yaml"}:
            raise ValueError(f"Not a YAML file: {path}")
        return [path]
    if path.is_dir():
        return sorted(
            item for item in path.rglob("*")
            if item.is_file() and item.suffix.lower() in {".yml", ".yaml"}
        )
    raise ValueError(f"Path does not exist: {path}")


def _format_text(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."
    return "\n".join(
        f"{item.file}: {item.location}: [{item.rule_id}] {item.severity.upper()}: {item.message}"
        for item in findings
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="workflow-guard",
        description="Check GitHub Actions YAML for a few common security hardening gaps.",
    )
    parser.add_argument("path", type=Path, help="A workflow YAML file or directory to scan")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    try:
        paths = _files(args.path)
        findings: list[Finding] = []
        for path in paths:
            document = load_workflow(path)
            if not isinstance(document, dict):
                raise ValueError(f"Expected a YAML mapping in {path}")
            findings.extend(analyze(document, str(path)))
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"workflow-guard: {error}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps([item.to_dict() for item in findings], indent=2))
    else:
        print(_format_text(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())

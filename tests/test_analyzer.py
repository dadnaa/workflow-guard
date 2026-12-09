from workflow_guard.analyzer import analyze


def test_reports_missing_permissions():
    findings = analyze({"jobs": {}})
    assert [finding.rule_id for finding in findings] == ["WFG001"]


def test_reports_write_all_permissions():
    findings = analyze({"permissions": "write-all", "jobs": {}})
    assert [(finding.rule_id, finding.severity) for finding in findings] == [("WFG001", "high")]


def test_reports_tag_pinned_action():
    document = {
        "permissions": {"contents": "read"},
        "jobs": {"build": {"steps": [{"uses": "actions/checkout@v4"}]}},
    }
    findings = analyze(document)
    assert [finding.rule_id for finding in findings] == ["WFG002"]


def test_accepts_commit_pinned_action():
    document = {
        "permissions": {"contents": "read"},
        "jobs": {"build": {"steps": [{"uses": "actions/checkout@" + "a" * 40}]}},
    }
    assert analyze(document) == []


def test_reports_untrusted_expression_in_shell():
    document = {
        "permissions": {"contents": "read"},
        "jobs": {"build": {"steps": [{"run": "echo '${{ github.event.issue.title }}'"}]}},
    }
    findings = analyze(document)
    assert [finding.rule_id for finding in findings] == ["WFG003"]


def test_does_not_flag_expression_passed_through_environment():
    document = {
        "permissions": {"contents": "read"},
        "jobs": {"build": {"steps": [{
            "env": {"ISSUE_TITLE": "${{ github.event.issue.title }}"},
            "run": "printf '%s\\n' \"$ISSUE_TITLE\"",
        }]}},
    }
    assert analyze(document) == []


def test_reports_untrusted_pull_request_checkout_under_target_trigger():
    document = {
        "on": {"pull_request_target": {"types": ["opened"]}},
        "permissions": {"contents": "read"},
        "jobs": {"inspect": {"steps": [{
            "uses": "actions/checkout@" + "b" * 40,
            "with": {"ref": "${{ github.event.pull_request.head.sha }}"},
        }]}},
    }
    findings = analyze(document)
    assert [finding.rule_id for finding in findings] == ["WFG004"]

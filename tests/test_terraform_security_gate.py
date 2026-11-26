import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]

GATE_SCRIPT = (
    PROJECT_ROOT / "scripts" / "terraform_security_gate.py"
)

RESOURCE = "docker_container.flask_app"


@pytest.fixture
def valid_report():
    return {
        "summary": {
            "passed": 7,
            "failed": 0,
            "skipped": 0,
            "parsing_errors": 0,
            "resource_count": 3,
        },
        "results": {
            "passed_checks": [
                {
                    "check_id": f"CKV_CUSTOM_DOCKER_{i}",
                    "resource": RESOURCE,
                }
                for i in range(1, 8)
            ],
            "failed_checks": [],
            "skipped_checks": [],
        },
    }


def run_gate(tmp_path, report=None, raw=None):

    report_dir = tmp_path / "security-reports"
    report_dir.mkdir()

    report_path = (
        report_dir / "checkov-terraform-report.json"
    )

    if raw is not None:
        report_path.write_text(raw)

    elif report is not None:
        report_path.write_text(json.dumps(report))

    return subprocess.run(
        [sys.executable, str(GATE_SCRIPT)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )


def test_valid_report(tmp_path, valid_report):
    result = run_gate(tmp_path, valid_report)

    assert result.returncode == 0
    assert "PASSED" in result.stdout


def test_failed_policy(tmp_path, valid_report):
    report = copy.deepcopy(valid_report)

    failed = report["results"]["passed_checks"].pop()

    report["results"]["failed_checks"].append(failed)

    report["summary"]["passed"] = 6
    report["summary"]["failed"] = 1

    result = run_gate(tmp_path, report)

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_missing_policy(tmp_path, valid_report):
    report = copy.deepcopy(valid_report)

    report["results"]["passed_checks"].pop()
    report["summary"]["passed"] = 6

    result = run_gate(tmp_path, report)

    assert result.returncode == 1
    assert "Missing required policies" in result.stdout


def test_skipped_policy(tmp_path, valid_report):
    report = copy.deepcopy(valid_report)

    skipped = report["results"]["passed_checks"].pop()

    report["results"]["skipped_checks"].append(skipped)

    report["summary"]["passed"] = 6
    report["summary"]["skipped"] = 1

    result = run_gate(tmp_path, report)

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_parsing_error(tmp_path, valid_report):
    report = copy.deepcopy(valid_report)

    report["summary"]["parsing_errors"] = 1

    result = run_gate(tmp_path, report)

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_zero_policy_coverage(tmp_path, valid_report):
    report = copy.deepcopy(valid_report)

    report["summary"]["passed"] = 0
    report["results"]["passed_checks"] = []

    result = run_gate(tmp_path, report)

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_wrong_resource(tmp_path, valid_report):
    report = copy.deepcopy(valid_report)

    for check in report["results"]["passed_checks"]:
        check["resource"] = "docker_container.other"

    result = run_gate(tmp_path, report)

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_missing_report(tmp_path):
    result = run_gate(tmp_path)

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_invalid_json(tmp_path):
    result = run_gate(
        tmp_path,
        raw="{invalid JSON",
    )

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout


def test_empty_report(tmp_path):
    result = run_gate(tmp_path, {})

    assert result.returncode == 1
    assert "BLOCKED" in result.stdout
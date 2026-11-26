import json
import sys
from pathlib import Path


REPORT_PATH = Path(
    "security-reports/checkov-terraform-report.json"
)

EXPECTED_RESOURCE = "docker_container.flask_app"

REQUIRED_POLICIES = {
    "CKV_CUSTOM_DOCKER_1": "No privileged containers",
    "CKV_CUSTOM_DOCKER_2": "Non-root execution",
    "CKV_CUSTOM_DOCKER_3": "Localhost port binding",
    "CKV_CUSTOM_DOCKER_4": "Memory limit enforcement",
    "CKV_CUSTOM_DOCKER_5": "Container health check",
    "CKV_CUSTOM_DOCKER_6": "Privilege escalation prevention",
    "CKV_CUSTOM_DOCKER_7": "Drop Linux capabilities",
}


def fail(message):
    print(f"\n[FAIL] {message}")
    print("Terraform security gate BLOCKED")
    sys.exit(1)


def main():

    print("=" * 60)
    print("TERRAFORM SECURITY COVERAGE GATE")
    print("=" * 60)

    if not REPORT_PATH.is_file():
        fail("Checkov security report is missing")

    try:
        with REPORT_PATH.open() as file:
            report = json.load(file)

    except (OSError, ValueError) as error:
        fail(f"Unable to read security report: {error}")

    if not isinstance(report, dict):
        fail("Unexpected report structure")

    summary = report.get("summary")
    results = report.get("results")

    if not isinstance(summary, dict):
        fail("Missing or invalid report summary")

    if not isinstance(results, dict):
        fail("Missing or invalid scan results")

    for field in ("passed", "failed", "skipped",
                  "parsing_errors", "resource_count"):

        value = summary.get(field)

        if type(value) is not int or value < 0:
            fail(f"Invalid summary field: {field}")

    if summary["failed"] != 0:
        fail("Failed security policies detected")

    if summary["skipped"] != 0:
        fail("Skipped security policies detected")

    if summary["parsing_errors"] != 0:
        fail("Terraform parsing errors detected")

    if summary["resource_count"] < 1:
        fail("No infrastructure resources scanned")

    passed_checks = results.get("passed_checks")
    failed_checks = results.get("failed_checks")
    skipped_checks = results.get("skipped_checks")

    if not all(
        isinstance(checks, list)
        for checks in (
            passed_checks,
            failed_checks,
            skipped_checks,
        )
    ):
        fail("Invalid policy result lists")

    if failed_checks or skipped_checks:
        fail("Failed or skipped policy records detected")

    if summary["passed"] != len(passed_checks):
        fail("Report summary does not match scan records")

    if not all(
        isinstance(check, dict)
        for check in passed_checks
    ):
        fail("Invalid passed policy record")

    passed_ids = {
        check.get("check_id")
        for check in passed_checks
        if check.get("resource") == EXPECTED_RESOURCE
        and isinstance(check.get("check_id"), str)
    }

    missing_policies = set(REQUIRED_POLICIES) - passed_ids

    print(f"\nResource: {EXPECTED_RESOURCE}")
    print("\nPolicy verification:\n")

    for policy_id, description in REQUIRED_POLICIES.items():

        if policy_id in passed_ids:
            print(f"[PASS] {policy_id} - {description}")
        else:
            print(f"[FAIL] {policy_id} - {description}")

    if missing_policies:
        fail(
            "Missing required policies: "
            + ", ".join(sorted(missing_policies))
        )

    print("\n" + "=" * 60)
    print(f"Required policies: {len(REQUIRED_POLICIES)}")
    print(
        "Verified policies:",
        len(set(REQUIRED_POLICIES) & passed_ids)
    )
    print("Failed policies: 0")
    print("Skipped policies: 0")
    print("Parsing errors: 0")
    print("Required policy coverage: 100%")
    print("\nTerraform security gate PASSED")
    print("=" * 60)

    sys.exit(0)


if __name__ == "__main__":
    main()
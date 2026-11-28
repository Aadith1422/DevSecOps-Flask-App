import json
import os
import re
import sys
from collections import Counter


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_findings(report, expected_id):
    require(
        re.fullmatch(r"sha256:[0-9a-f]{64}", expected_id),
        "Invalid expected image identity"
    )

    require(isinstance(report, dict), "Invalid report")

    require(
        report.get("ArtifactType") == "container_image",
        "Expected container image report"
    )

    metadata = report.get("Metadata")

    require(isinstance(metadata, dict), "Missing image metadata")

    require(
        metadata.get("ImageID") == expected_id,
        "Scan report image identity mismatch"
    )

    results = report.get("Results")

    require(
        isinstance(results, list) and bool(results),
        "Missing scan results"
    )

    findings = set()
    scanned_types = set()

    for result in results:
        require(isinstance(result, dict), "Invalid scan result")

        scanned_types.add(result.get("Type"))

        vulnerabilities = result.get("Vulnerabilities")

        if vulnerabilities is None:
            vulnerabilities = []

        require(
            isinstance(vulnerabilities, list),
            "Invalid vulnerability list"
        )

        for vuln in vulnerabilities:
            require(
                isinstance(vuln, dict),
                "Invalid vulnerability entry"
            )

            fields = (
                vuln.get("VulnerabilityID"),
                vuln.get("PkgName"),
                vuln.get("Severity")
            )

            require(
                all(isinstance(v, str) and v for v in fields),
                "Missing vulnerability information"
            )

            require(
                fields[2] in ("HIGH", "CRITICAL"),
                "Unexpected vulnerability severity"
            )

            findings.add(fields)

    require(
        {"debian", "python-pkg"}.issubset(scanned_types),
        "Required OS or Python scan coverage missing"
    )

    return findings


def evaluate(candidate, baseline=None):
    counts = Counter(item[2] for item in candidate)

    print("Candidate High findings:", counts["HIGH"])
    print("Candidate Critical findings:", counts["CRITICAL"])

    require(
        counts["CRITICAL"] == 0,
        "Critical vulnerability detected"
    )

    if baseline is not None:
        baseline_counts = Counter(item[2] for item in baseline)

        print("Baseline High findings:", baseline_counts["HIGH"])
        print("Baseline Critical findings:", baseline_counts["CRITICAL"])

        additional = candidate - baseline

        print("Additional rollback findings:", len(additional))

        for finding in sorted(additional):
            print(*finding)

        require(
            not additional,
            "Rollback introduces additional vulnerabilities"
        )

    return True


def main(argv):
    try:
        require(
            len(argv) in (1, 2),
            "Expected candidate and optional baseline image ID"
        )

        candidate = load_findings(
            json.load(sys.stdin),
            argv[0]
        )

        baseline = None

        if len(argv) == 2:
            with os.fdopen(3) as source:
                baseline = load_findings(
                    json.load(source),
                    argv[1]
                )

        evaluate(candidate, baseline)

    except (ValueError, OSError, TypeError) as error:
        print("Release security gate FAILED:", error)
        return 1

    print("Scan report image identity: VERIFIED")
    print("Release security gate: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

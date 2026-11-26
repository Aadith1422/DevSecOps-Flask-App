import json
import sys


EXPECTED_SITE = "http://devsecops-flask-staging:5000"

RISK_LEVELS = {
    "0": "Informational",
    "1": "Low",
    "2": "Medium",
    "3": "High"
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_report(report):

    require(
        isinstance(report, dict),
        "Invalid report structure"
    )

    sites = report.get("site")

    require(
        isinstance(sites, list) and bool(sites),
        "Missing scanned sites"
    )

    counts = {
        name: 0 for name in RISK_LEVELS.values()
    }

    for site in sites:

        require(
            isinstance(site, dict),
            "Invalid site structure"
        )

        require(
            site.get("@name") == EXPECTED_SITE,
            "Unexpected scan target"
        )

        alerts = site.get("alerts")

        require(
            isinstance(alerts, list),
            "Missing or invalid alert list"
        )

        for alert in alerts:

            require(
                isinstance(alert, dict),
                "Invalid alert structure"
            )

            risk = alert.get("riskcode")

            require(
                isinstance(risk, str)
                and risk in RISK_LEVELS,
                "Unknown alert severity"
            )

            counts[RISK_LEVELS[risk]] += 1

    return counts


def main():

    try:
        report = json.load(sys.stdin)
        counts = validate_report(report)

    except (OSError, ValueError):
        print("DAST SECURITY GATE FAILED: Invalid scan report")
        return 1

    print("=" * 50)
    print("OWASP ZAP DAST SECURITY GATE")
    print("=" * 50)

    for severity in ("High", "Medium", "Low", "Informational"):
        print(f"{severity}: {counts[severity]}")

    print("-" * 50)

    if counts["High"]:
        print("DAST SECURITY GATE FAILED")
        print("Deployment blocked by security findings")
        return 1

    if counts["Medium"]:
        print("WARNING: Medium-risk findings require review")

    if counts["Low"]:
        print("WARNING: Low-risk findings require review")

    print("DAST SECURITY GATE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

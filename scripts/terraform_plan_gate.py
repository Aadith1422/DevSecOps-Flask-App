
import json
import re
import sys


APP = "docker_container.flask_app"
NETWORK = "docker_network.flask_network"
VOLUME = "docker_volume.flask_data"
IMAGE = "data.docker_image.flask_image"

REQUIRED = {APP, NETWORK, VOLUME}
ALLOWED = REQUIRED | {IMAGE}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_plan(plan, expected_image):

    require(
        isinstance(plan, dict),
        "Invalid plan structure"
    )

    require(
        isinstance(expected_image, str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image),
        "Invalid candidate image ID"
    )

    version = plan.get("format_version")

    require(
        isinstance(version, str) and version.startswith("1."),
        "Unsupported plan format"
    )

    require(
        plan.get("errored") is False,
        "Terraform plan contains errors"
    )

    require(
        plan.get("complete") is True,
        "Terraform plan is incomplete"
    )

    require(
        plan.get("resource_drift", []) == [],
        "Infrastructure drift detected"
    )

    require(
        plan.get("deferred_changes", []) == [],
        "Deferred changes are not permitted"
    )

    changes = plan.get("resource_changes")

    require(
        isinstance(changes, list) and bool(changes),
        "Missing resource changes"
    )

    seen = set()
    replacement = False

    for resource in changes:

        require(
            isinstance(resource, dict),
            "Invalid resource entry"
        )

        address = resource.get("address")

        require(
            isinstance(address, str) and address in ALLOWED,
            "Unexpected resource in plan"
        )

        require(
            address not in seen,
            "Duplicate resource entry"
        )

        seen.add(address)

        require(
            not resource.get("deposed")
            and not resource.get("previous_address"),
            "Unexpected resource move or deposed instance"
        )

        expected_mode = "data" if address == IMAGE else "managed"

        require(
            resource.get("mode") == expected_mode,
            "Unexpected resource mode"
        )

        change = resource.get("change")

        require(
            isinstance(change, dict),
            "Invalid change structure"
        )

        require(
            change.get("importing") is None,
            "Resource import is not permitted"
        )

        actions = change.get("actions")

        if address == APP:

            require(
                actions in (["no-op"], ["delete", "create"]),
                "Unsafe application container action"
            )

            after = change.get("after")

            require(
                isinstance(after, dict)
                and after.get("image") == expected_image,
                "Candidate image identity mismatch"
            )

            replacement = actions == ["delete", "create"]

        else:

            require(
                actions == ["no-op"],
                "Unexpected change to protected resource"
            )

    require(
        REQUIRED.issubset(seen),
        "Required infrastructure resources missing"
    )

    require(
        isinstance(plan.get("applyable"), bool),
        "Missing plan applicability status"
    )

    if replacement:

        require(
            plan["applyable"],
            "Replacement plan is not applyable"
        )

        return "REPLACE_APPLICATION"

    return "NO_CHANGES"


def main(argv):

    if len(argv) != 1:
        print("Usage: terraform_plan_gate.py IMAGE_ID < PLAN_JSON")
        return 1

    try:
        plan = json.load(sys.stdin)

    except (OSError, ValueError):
        print("Terraform plan rejected: unreadable or invalid JSON")
        return 1

    try:
        decision = validate_plan(plan, argv[0])

    except ValueError as error:
        print(f"Terraform plan rejected: {error}")
        return 1

    print("==========================================")
    print("TERRAFORM SAVED PLAN SECURITY GATE")
    print("==========================================")
    print("Candidate image identity: VERIFIED")
    print("Docker network: PROTECTED")
    print("Persistent volume: PROTECTED")
    print("Decision:", decision)
    print("Terraform plan security gate PASSED")
    print("==========================================")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

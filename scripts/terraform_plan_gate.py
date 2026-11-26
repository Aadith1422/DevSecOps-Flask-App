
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


def has_unknown(value):
    if isinstance(value, dict):
        return any(has_unknown(item) for item in value.values())

    if isinstance(value, list):
        return any(has_unknown(item) for item in value)

    return value is not False


def single_block(values, name):
    blocks = values.get(name)

    require(
        isinstance(blocks, list)
        and len(blocks) == 1
        and isinstance(blocks[0], dict),
        "Invalid planned block: " + name
    )

    return blocks[0]


def validate_container_security(change):
    after = change["after"]
    unknown = change.get("after_unknown")

    require(
        isinstance(unknown, dict),
        "Missing planned unknown-value metadata"
    )

    expected = {
        "name": "devsecops-terraform-test",
        "user": "appuser",
        "restart": "unless-stopped",
        "privileged": False,
        "security_opts": ["no-new-privileges:true"],
        "memory": 512,
        "memory_swap": 1024,
        "cpu_shares": 512
    }

    critical_fields = set(expected) | {
        "image", "capabilities", "ports",
        "networks_advanced", "volumes",
        "healthcheck", "mounts", "devices"
    }

    for field in critical_fields:
        require(
            not has_unknown(unknown.get(field, False)),
            "Unknown security-critical value: " + field
        )

    for field, value in expected.items():
        require(
            field in after
            and type(after[field]) is type(value)
            and after[field] == value,
            "Unsafe container setting: " + field
        )

    capabilities = single_block(after, "capabilities")

    require(
        capabilities.get("drop") == ["ALL"]
        and capabilities.get("add") in (None, []),
        "Unsafe Linux capabilities"
    )

    port = single_block(after, "ports")

    require(
        port.get("internal") == 5000
        and port.get("external") == 5052
        and port.get("ip") == "127.0.0.1"
        and port.get("protocol") == "tcp",
        "Unsafe container port configuration"
    )

    network = single_block(after, "networks_advanced")

    require(
        network.get("name") == "devsecops-terraform-network",
        "Unexpected Docker network"
    )

    volume = single_block(after, "volumes")

    require(
        volume.get("volume_name") == "devsecops-terraform-data"
        and volume.get("container_path") == "/app/instance"
        and volume.get("read_only") is False
        and volume.get("host_path") in (None, "")
        and volume.get("from_container") in (None, ""),
        "Unsafe persistent volume attachment"
    )

    health = single_block(after, "healthcheck")

    require(
        health.get("test") == [
            "CMD",
            "python",
            "-c",
            "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)"
        ]
        and health.get("interval") == "30s"
        and health.get("timeout") == "5s"
        and health.get("retries") == 3
        and health.get("start_period") == "30s",
        "Invalid container health check"
    )

    for field in ("mounts", "devices"):
        require(
            after.get(field) in (None, []),
            "Unexpected container setting: " + field
        )


def validate_protected_resource(address, change):
    before = change.get("before")
    after = change.get("after")

    require(
        isinstance(before, dict)
        and isinstance(after, dict)
        and json.dumps(before, sort_keys=True)
        == json.dumps(after, sort_keys=True),
        "Protected resource attributes changed"
    )

    require(
        change.get("before_identity") == change.get("after_identity"),
        "Protected resource identity changed"
    )

    require(
        not has_unknown(change.get("after_unknown", {})),
        "Unknown protected resource values"
    )

    expected = {
        NETWORK: {
            "name": "devsecops-terraform-network",
            "driver": "bridge"
        },
        VOLUME: {
            "name": "devsecops-terraform-data",
            "driver": "local"
        }
    }

    for field, value in expected[address].items():
        require(
            after.get(field) == value,
            "Unexpected protected resource configuration"
        )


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

    require(
        plan.get("action_invocations", []) == [],
        "Unexpected action invocations"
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

            validate_container_security(change)

            replacement = actions == ["delete", "create"]

        else:

            require(
                actions == ["no-op"],
                "Unexpected change to protected resource"
            )

            if address in (NETWORK, VOLUME):
                validate_protected_resource(address, change)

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

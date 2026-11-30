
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


def valid_dynamic_mac(value):
    if not isinstance(value, str):
        return False

    if not re.fullmatch(
        r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",
        value
    ):
        return False

    first_octet = int(value[:2], 16)

    # Locally administered and unicast.
    return (first_octet & 3) == 2


def validate_dynamic_mac_drift(before, after):
    expected_network = "devsecops-terraform-network"

    network = single_block(after, "networks_advanced")

    require(
        network.get("name") == expected_network
        and network.get("mac_address") == "",
        "Dynamic MAC drift rejected: static or unexpected network configuration"
    )

    old = single_block(before, "network_data")
    new = single_block(after, "network_data")

    expected_fields = {
        "gateway",
        "global_ipv6_address",
        "global_ipv6_prefix_length",
        "ip_address",
        "ip_prefix_length",
        "ipv6_gateway",
        "mac_address",
        "network_name"
    }

    require(
        old.keys() == new.keys() == expected_fields,
        "Dynamic MAC drift rejected: unexpected network metadata"
    )

    require(
        old["network_name"] == new["network_name"]
        == expected_network,
        "Dynamic MAC drift rejected: network identity changed"
    )

    require(
        valid_dynamic_mac(old["mac_address"])
        and valid_dynamic_mac(new["mac_address"])
        and old["mac_address"].lower()
        != new["mac_address"].lower(),
        "Dynamic MAC drift rejected: invalid MAC transition"
    )

    require(
        all(
            json.dumps(old[key], sort_keys=True)
            == json.dumps(new[key], sort_keys=True)
            for key in expected_fields - {"mac_address"}
        ),
        "Dynamic MAC drift rejected: additional network attributes changed"
    )


def validate_normalization_drift(drift):
    """Accept approved empty normalizations and dynamic MAC-only drift."""
    require(isinstance(drift, list), "Invalid infrastructure drift metadata")
    if not drift:
        return None

    require(
        len(drift) == 1 and isinstance(drift[0], dict),
        "Infrastructure drift detected: unexpected resources"
    )
    resource = drift[0]
    require(
        resource.get("address") == APP
        and resource.get("mode") == "managed"
        and resource.get("type", "docker_container") == "docker_container"
        and resource.get("name", "flask_app") == "flask_app"
        and not any(key in resource for key in (
            "module_address", "index", "deposed", "previous_address"
        )),
        "Infrastructure drift detected: unexpected resource identity"
    )

    change = resource.get("change")
    require(
        isinstance(change, dict)
        and change.get("actions") == ["update"]
        and change.get("importing") is None
        and not change.get("replace_paths")
        and change.get("before_identity") == change.get("after_identity")
        and not has_unknown(change.get("after_unknown", {})),
        "Infrastructure drift detected: unexpected change metadata"
    )
    before = change.get("before")
    after = change.get("after")
    require(
        isinstance(before, dict) and isinstance(after, dict)
        and before.keys() == after.keys(),
        "Infrastructure drift detected: invalid attributes"
    )
    allowed = {
        "dns": [], "dns_opts": [], "dns_search": [], "group_add": [],
        "log_opts": {}, "storage_opts": {}, "sysctls": {}, "tmpfs": {},
    }
    changed = {
        key for key in before
        if json.dumps(before[key], sort_keys=True)
        != json.dumps(after[key], sort_keys=True)
    }
    require(
        bool(changed)
        and changed.issubset(set(allowed) | {"network_data"}),
        "Infrastructure drift detected: not an approved empty normalization"
    )

    normalized = changed - {"network_data"}

    require(
        all(before[key] is None
            and type(after[key]) is type(allowed[key])
            and after[key] == allowed[key]
            for key in normalized),
        "Infrastructure drift detected: not an approved empty normalization"
    )

    if "network_data" in changed:
        validate_dynamic_mac_drift(before, after)
    require(
        isinstance(after.get("id"), str)
        and bool(re.fullmatch(r"[0-9a-f]{64}", after["id"]))
        and isinstance(after.get("image"), str)
        and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", after["image"])),
        "Infrastructure drift detected: invalid container or image identity"
    )
    validate_container_security({"after": after, "after_unknown": {}})
    return after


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

    refreshed_container = validate_normalization_drift(
        plan.get("resource_drift", [])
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

            if refreshed_container is not None:
                require(
                    json.dumps(change.get("before"), sort_keys=True)
                    == json.dumps(refreshed_container, sort_keys=True),
                    "Infrastructure drift detected: refreshed state mismatch"
                )
                if actions == ["no-op"]:
                    require(
                        json.dumps(after, sort_keys=True)
                        == json.dumps(refreshed_container, sort_keys=True),
                        "Infrastructure drift detected: inconsistent no-op"
                    )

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

    if len(argv) not in (1, 2) or (len(argv) == 2 and argv[1] not in ("candidate", "true", "false")):
        print("Usage: terraform_plan_gate.py IMAGE_ID [candidate|true|false] < PLAN_JSON")
        return 1

    try:
        plan = json.load(sys.stdin)

    except (OSError, ValueError):
        print("Terraform plan rejected: unreadable or invalid JSON")
        return 1

    try:
        decision = validate_plan(plan, argv[0])
        if len(argv) == 2:
            from docker_log_policy import validate_logging_plan
            validate_logging_plan(plan, argv[1])
            print("Docker native logging policy: VERIFIED")

    except ValueError as error:
        print(f"Terraform plan rejected: {error}")
        return 1

    print("==========================================")
    print("TERRAFORM SAVED PLAN SECURITY GATE")
    print("==========================================")
    print("Candidate image identity: VERIFIED")
    print("Docker network: PROTECTED")
    print("Persistent volume: PROTECTED")
    if plan.get("resource_drift"):
        drift = plan["resource_drift"][0]["change"]
        before = drift["before"]
        after = drift["after"]

        if any(
            json.dumps(before[key], sort_keys=True)
            != json.dumps(after[key], sort_keys=True)
            for key in before if key != "network_data"
        ):
            print("Known Docker empty-value normalization: VERIFIED")

        if before.get("network_data") != after.get("network_data"):
            print("Dynamic Docker MAC address drift: VERIFIED")
    print("Unauthorized infrastructure drift: NONE DETECTED")
    print("Decision:", decision)
    print("Terraform plan security gate PASSED")
    print("==========================================")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

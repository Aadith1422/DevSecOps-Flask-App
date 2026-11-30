
import json
from copy import deepcopy
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.terraform_plan_gate import validate_plan


APP = "docker_container.flask_app"
NETWORK = "docker_network.flask_network"
VOLUME = "docker_volume.flask_data"
IMAGE = "data.docker_image.flask_image"

CANDIDATE = "sha256:" + "a" * 64


def secure_container():
    return {
        "image": CANDIDATE,
        "name": "devsecops-terraform-test",
        "user": "appuser",
        "restart": "unless-stopped",
        "privileged": False,
        "security_opts": ["no-new-privileges:true"],
        "memory": 512,
        "memory_swap": 1024,
        "cpu_shares": 512,
        "capabilities": [
            {"drop": ["ALL"], "add": []}
        ],
        "ports": [{
            "internal": 5000,
            "external": 5052,
            "ip": "127.0.0.1",
            "protocol": "tcp"
        }],
        "networks_advanced": [{
            "name": "devsecops-terraform-network"
        }],
        "volumes": [{
            "volume_name": "devsecops-terraform-data",
            "container_path": "/app/instance",
            "read_only": False,
            "host_path": "",
            "from_container": ""
        }],
        "healthcheck": [{
            "test": [
                "CMD",
                "python",
                "-c",
                "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)"
            ],
            "interval": "30s",
            "timeout": "5s",
            "retries": 3,
            "start_period": "30s"
        }],
        "mounts": [],
        "devices": []
    }


def resource(address, actions, after=None):

    defaults = {
        NETWORK: {
            "name": "devsecops-terraform-network",
            "driver": "bridge"
        },
        VOLUME: {
            "name": "devsecops-terraform-data",
            "driver": "local"
        }
    }

    if after is None:
        after = defaults.get(address, {})

    return {
        "address": address,
        "mode": "data" if address == IMAGE else "managed",
        "change": {
            "actions": actions,
            "before": deepcopy(after),
            "after": after,
            "after_unknown": {}
        },
    }


def valid_plan():

    return {
        "format_version": "1.2",
        "errored": False,
        "complete": True,
        "applyable": True,
        "resource_drift": [],
        "resource_changes": [
            resource(APP, ["delete", "create"], secure_container()),
            resource(NETWORK, ["no-op"]),
            resource(VOLUME, ["no-op"]),
        ],
    }


def test_valid_replacement():

    assert validate_plan(
        valid_plan(), CANDIDATE
    ) == "REPLACE_APPLICATION"


def test_no_changes():

    plan = valid_plan()
    plan["resource_changes"][0]["change"]["actions"] = ["no-op"]
    plan["applyable"] = False

    assert validate_plan(plan, CANDIDATE) == "NO_CHANGES"


def test_expected_image_data_source():

    plan = valid_plan()
    plan["resource_changes"].append(
        resource(IMAGE, ["no-op"])
    )

    assert validate_plan(
        plan, CANDIDATE
    ) == "REPLACE_APPLICATION"


@pytest.mark.parametrize("index,actions", [
    (0, ["delete"]),
    (0, ["create"]),
    (0, ["update"]),
    (1, ["delete"]),
    (1, ["update"]),
    (1, ["delete", "create"]),
    (2, ["delete"]),
    (2, ["update"]),
    (2, ["delete", "create"]),
])
def test_unsafe_actions(index, actions):

    plan = valid_plan()
    plan["resource_changes"][index]["change"]["actions"] = actions

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("key,value", [
    ("format_version", "2.0"),
    ("errored", True),
    ("complete", False),
    ("applyable", False),
    ("applyable", None),
    ("resource_drift", [{}]),
    ("deferred_changes", [{}]),
    ("resource_changes", []),
    ("resource_changes", None),
])
def test_invalid_plan_properties(key, value):

    plan = valid_plan()
    plan[key] = value

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_wrong_image():

    plan = valid_plan()
    plan["resource_changes"][0]["change"]["after"]["image"] = (
        "sha256:" + "b" * 64
    )

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_invalid_expected_image():

    with pytest.raises(ValueError):
        validate_plan(valid_plan(), "invalid")


def test_invalid_plan_structure():

    with pytest.raises(ValueError):
        validate_plan([], CANDIDATE)


def test_unknown_resource():

    plan = valid_plan()
    plan["resource_changes"].append(
        resource("docker_container.unexpected", ["create"])
    )

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_missing_resource():

    plan = valid_plan()
    plan["resource_changes"].pop()

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_duplicate_resource():

    plan = valid_plan()
    plan["resource_changes"].append(
        resource(VOLUME, ["no-op"])
    )

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("key,value", [
    ("mode", "data"),
    ("deposed", "old-instance"),
    ("previous_address", "docker_container.previous"),
    ("change", None),
])
def test_invalid_resource_metadata(key, value):

    plan = valid_plan()
    plan["resource_changes"][0][key] = value

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_resource_import():

    plan = valid_plan()
    plan["resource_changes"][0]["change"]["importing"] = {
        "id": "unexpected"
    }

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_invalid_resource_entry():

    plan = valid_plan()
    plan["resource_changes"].append(None)

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "terraform_plan_gate.py"
)


def run_gate(*args, payload=""):

    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=payload,
        capture_output=True,
        text=True,
    )


def test_cli_success():

    result = run_gate(
        CANDIDATE,
        payload=json.dumps(valid_plan())
    )

    assert result.returncode == 0
    assert "PASSED" in result.stdout


def test_cli_missing_input():

    result = run_gate(CANDIDATE)

    assert result.returncode == 1


def test_cli_invalid_json():

    result = run_gate(
        CANDIDATE,
        payload="invalid JSON"
    )

    assert result.returncode == 1


def test_cli_rejected_plan():

    plan = valid_plan()
    plan["complete"] = False

    result = run_gate(
        CANDIDATE,
        payload=json.dumps(plan)
    )

    assert result.returncode == 1
    assert "rejected" in result.stdout


def test_cli_missing_arguments():

    assert run_gate().returncode == 1


def test_cli_rejects_legacy_path_argument():

    result = run_gate(
        "unexpected-file.json",
        CANDIDATE,
        payload=json.dumps(valid_plan())
    )

    assert result.returncode == 1
    assert "Usage:" in result.stdout


def test_cli_unreadable_input(monkeypatch):

    from scripts.terraform_plan_gate import main

    class UnreadableInput:

        def read(self, *args):
            raise OSError("Input unavailable")

    monkeypatch.setattr(sys, "stdin", UnreadableInput())

    assert main([CANDIDATE]) == 1


@pytest.mark.parametrize("field,value", [
    ("name", "unexpected-container"),
    ("user", "root"),
    ("restart", "no"),
    ("privileged", True),
    ("security_opts", []),
    ("memory", 0),
    ("memory_swap", -1),
    ("cpu_shares", 0),
    ("capabilities", [{"drop": []}]),
    ("capabilities", [{"drop": ["ALL"], "add": ["SYS_ADMIN"]}]),
    ("ports", []),
    ("ports", [{"internal": 5000, "external": 5052,
                "ip": "0.0.0.0", "protocol": "tcp"}]),
    ("networks_advanced", [{"name": "unexpected-network"}]),
    ("volumes", [{"volume_name": "unexpected-volume",
                  "container_path": "/app/instance",
                  "read_only": False}]),
    ("volumes", []),
    ("healthcheck", []),
    ("mounts", [{"source": "/host"}]),
    ("devices", [{"host_path": "/dev/example"}]),
])
def test_unsafe_container_configuration(field, value):
    plan = valid_plan()

    plan["resource_changes"][0]["change"]["after"][field] = value

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("field", [
    "user", "privileged", "memory", "security_opts",
    "ports", "volumes", "healthcheck", "image"
])
def test_unknown_security_configuration(field):
    plan = valid_plan()

    plan["resource_changes"][0]["change"]["after_unknown"][field] = True

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_nested_unknown_value():
    plan = valid_plan()

    plan["resource_changes"][0]["change"]["after_unknown"]["ports"] = [
        {"ip": True}
    ]

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_known_nested_metadata():
    plan = valid_plan()

    plan["resource_changes"][0]["change"]["after_unknown"]["ports"] = [
        {"ip": False}
    ]

    assert validate_plan(plan, CANDIDATE) == "REPLACE_APPLICATION"


def test_missing_security_attribute():
    plan = valid_plan()

    del plan["resource_changes"][0]["change"]["after"]["user"]

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_missing_unknown_metadata():
    plan = valid_plan()

    del plan["resource_changes"][0]["change"]["after_unknown"]

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("index", [1, 2])
def test_protected_resource_attributes_changed(index):
    plan = valid_plan()

    plan["resource_changes"][index]["change"]["after"]["name"] = "changed"

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_protected_resource_identity_changed():
    plan = valid_plan()

    plan["resource_changes"][1]["change"]["before_identity"] = {"id": "old"}
    plan["resource_changes"][1]["change"]["after_identity"] = {"id": "new"}

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_unknown_protected_resource():
    plan = valid_plan()

    plan["resource_changes"][2]["change"]["after_unknown"] = {"name": True}

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_unexpected_protected_resource_configuration():
    plan = valid_plan()

    change = plan["resource_changes"][2]["change"]

    change["before"]["driver"] = "unexpected"
    change["after"]["driver"] = "unexpected"

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_unexpected_action_invocation():
    plan = valid_plan()

    plan["action_invocations"] = [{}]

    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


NORMALIZED_FIELDS = {
    "dns": [], "dns_opts": [], "dns_search": [], "group_add": [],
    "log_opts": {}, "storage_opts": {}, "sysctls": {}, "tmpfs": {},
}


def plan_with_normalization(fields=None, replacement=True):
    if fields is None:
        fields = NORMALIZED_FIELDS
    plan = valid_plan()
    before = secure_container()
    before["id"] = "c" * 64
    before["image"] = "sha256:" + ("b" if replacement else "a") * 64
    before.update({key: None for key in fields})
    refreshed = deepcopy(before)
    refreshed.update(deepcopy(fields))
    drift = resource(APP, ["update"], refreshed)
    drift["change"]["before"] = before
    plan["resource_drift"] = [drift]
    change = plan["resource_changes"][0]["change"]
    change["before"] = deepcopy(refreshed)
    if not replacement:
        change["after"] = deepcopy(refreshed)
        change["actions"] = ["no-op"]
        plan["applyable"] = False
    return plan


@pytest.mark.parametrize("replacement,decision", [
    (True, "REPLACE_APPLICATION"), (False, "NO_CHANGES")
])
def test_all_known_normalizations(replacement, decision):
    plan = plan_with_normalization(replacement=replacement)
    assert validate_plan(plan, CANDIDATE) == decision


@pytest.mark.parametrize("field", list(NORMALIZED_FIELDS))
def test_individual_normalization(field):
    plan = plan_with_normalization({field: NORMALIZED_FIELDS[field]})
    assert validate_plan(plan, CANDIDATE) == "REPLACE_APPLICATION"


@pytest.mark.parametrize("field,value", [
    ("dns", ["8.8.8.8"]),
    ("dns", {}),
    ("log_opts", []),
    ("sysctls", {"net.ipv4.ip_forward": "1"}),
    ("tmpfs", {"/app": "rw"}),
    ("group_add", ["0"]),
    ("privileged", True),
    ("user", "root"),
    ("security_opts", []),
    ("ports", [{"ip": "0.0.0.0"}]),
    ("volumes", []),
    ("network_data", [{"mac_address": "00:00:00:00:00:01"}]),
    ("id", "d" * 64),
    ("image", "sha256:" + "d" * 64),
    ("memory", 512.0),
])
def test_normalization_mixed_with_unsafe_drift(field, value):
    plan = plan_with_normalization()
    change = plan["resource_drift"][0]["change"]
    change["before"].setdefault(field, None)
    change["after"][field] = value
    plan["resource_changes"][0]["change"]["before"] = deepcopy(change["after"])
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("key,value", [
    ("address", NETWORK), ("address", VOLUME), ("mode", "data"),
    ("type", "docker_network"), ("name", "other"),
    ("index", 0), ("module_address", "module.other"),
    ("previous_address", APP), ("deposed", "old"),
    ("change", None),
])
def test_normalization_wrong_resource_metadata(key, value):
    plan = plan_with_normalization()
    plan["resource_drift"][0][key] = value
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("key,value", [
    ("actions", ["delete"]), ("actions", ["no-op"]),
    ("importing", {"id": "unexpected"}),
    ("after_identity", {"id": "other"}),
    ("after_unknown", {"dns": True}),
    ("replace_paths", [["dns"]]),
    ("before", None), ("after", None),
])
def test_normalization_wrong_change_metadata(key, value):
    plan = plan_with_normalization()
    plan["resource_drift"][0]["change"][key] = value
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("kind", ["extra", "missing", "reverse", "no-change"])
def test_normalization_invalid_attribute_shape(kind):
    plan = plan_with_normalization()
    change = plan["resource_drift"][0]["change"]
    if kind == "extra":
        change["after"]["unexpected"] = []
    elif kind == "missing":
        del change["after"]["dns"]
    elif kind == "reverse":
        change["before"], change["after"] = change["after"], change["before"]
    else:
        change["before"] = deepcopy(change["after"])
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("value", [None, {}, "unexpected", [None]])
def test_malformed_normalization_drift(value):
    plan = valid_plan()
    plan["resource_drift"] = value
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_normalization_with_second_resource():
    plan = plan_with_normalization()
    plan["resource_drift"].append(resource(NETWORK, ["update"]))
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


@pytest.mark.parametrize("field,value", [
    ("id", "invalid"), ("image", "invalid"), ("user", "root")
])
def test_normalization_unsafe_unchanged_baseline(field, value):
    plan = plan_with_normalization()
    change = plan["resource_drift"][0]["change"]
    change["before"][field] = value
    change["after"][field] = value
    plan["resource_changes"][0]["change"]["before"] = deepcopy(change["after"])
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_normalization_must_match_planned_before():
    plan = plan_with_normalization()
    plan["resource_changes"][0]["change"]["before"]["dns"] = None
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_normalization_inconsistent_noop():
    plan = plan_with_normalization(replacement=False)
    plan["resource_changes"][0]["change"]["after"]["dns"] = None
    with pytest.raises(ValueError):
        validate_plan(plan, CANDIDATE)


def test_cli_reports_verified_normalization():
    result = run_gate(
        CANDIDATE, payload=json.dumps(plan_with_normalization())
    )
    assert result.returncode == 0
    assert "Known Docker empty-value normalization: VERIFIED" in result.stdout
    assert "Decision: REPLACE_APPLICATION" in result.stdout


def plan_with_mac_drift(replacement=True, mixed=True):
    from copy import deepcopy

    plan = plan_with_normalization(replacement=replacement)
    drift = plan["resource_drift"][0]["change"]

    before = drift["before"]
    after = drift["after"]

    if not mixed:
        for key in NORMALIZED_FIELDS:
            if key in after:
                before[key] = deepcopy(after[key])

    for values in (before, after):
        values["networks_advanced"][0]["mac_address"] = ""

        values["network_data"] = [{
            "gateway": "172.19.0.1",
            "global_ipv6_address": "",
            "global_ipv6_prefix_length": 0,
            "ip_address": "172.19.0.2",
            "ip_prefix_length": 16,
            "ipv6_gateway": "",
            "mac_address": "3a:6c:b4:91:57:83",
            "network_name": "devsecops-terraform-network"
        }]

    after["network_data"][0]["mac_address"] = (
        "7e:f8:9f:66:a3:a3"
    )

    sync_mac_drift_plan(plan)

    return plan


def sync_mac_drift_plan(plan):
    from copy import deepcopy

    refreshed = plan["resource_drift"][0]["change"]["after"]

    app_change = next(
        r["change"]
        for r in plan["resource_changes"]
        if r["address"] == APP
    )

    app_change["before"] = deepcopy(refreshed)

    if app_change["actions"] == ["no-op"]:
        app_change["after"] = deepcopy(refreshed)

    return app_change["after"]["image"]


@pytest.mark.parametrize("replacement", [True, False])
@pytest.mark.parametrize("mixed", [True, False])
def test_valid_dynamic_mac_drift(replacement, mixed):
    plan = plan_with_mac_drift(replacement, mixed)

    image = sync_mac_drift_plan(plan)

    expected = (
        "REPLACE_APPLICATION"
        if replacement else "NO_CHANGES"
    )

    assert validate_plan(plan, image) == expected


@pytest.mark.parametrize("field,value", [
    ("ip_address", "172.19.0.99"),
    ("gateway", "172.19.0.254"),
    ("ip_prefix_length", 24),
    ("network_name", "unexpected-network"),
    ("global_ipv6_address", "2001:db8::10"),
    ("global_ipv6_prefix_length", 64),
    ("ipv6_gateway", "2001:db8::1"),
    ("mac_address", "invalid"),
    ("mac_address", "ff:ff:ff:ff:ff:ff"),
    ("mac_address", "00:00:00:00:00:00"),
    ("mac_address", "01:00:5e:00:00:01"),
    ("mac_address", None),
])
def test_reject_unsafe_mac_network_drift(field, value):
    plan = plan_with_mac_drift()

    change = plan["resource_drift"][0]["change"]

    change["after"]["network_data"][0][field] = value

    image = sync_mac_drift_plan(plan)

    with pytest.raises(ValueError):
        validate_plan(plan, image)


def test_reject_static_mac_drift():
    plan = plan_with_mac_drift()
    drift = plan["resource_drift"][0]["change"]

    for values in (drift["before"], drift["after"]):
        values["networks_advanced"][0]["mac_address"] = (
            "3a:6c:b4:91:57:83"
        )

    image = sync_mac_drift_plan(plan)

    with pytest.raises(ValueError):
        validate_plan(plan, image)


def test_reject_additional_network_attachment():
    from copy import deepcopy

    plan = plan_with_mac_drift()

    after = plan["resource_drift"][0]["change"]["after"]

    after["network_data"].append(
        deepcopy(after["network_data"][0])
    )

    image = sync_mac_drift_plan(plan)

    with pytest.raises(ValueError):
        validate_plan(plan, image)


def test_reject_mac_drift_with_privilege_change():
    plan = plan_with_mac_drift()

    plan["resource_drift"][0]["change"]["after"][
        "privileged"
    ] = True

    image = sync_mac_drift_plan(plan)

    with pytest.raises(ValueError):
        validate_plan(plan, image)


def test_reject_mac_drift_with_image_change():
    plan = plan_with_mac_drift()

    plan["resource_drift"][0]["change"]["after"][
        "image"
    ] = "sha256:" + "f" * 64

    image = sync_mac_drift_plan(plan)

    with pytest.raises(ValueError):
        validate_plan(plan, image)


def test_reject_mac_drift_with_unknown_metadata():
    plan = plan_with_mac_drift()

    plan["resource_drift"][0]["change"]["after_unknown"] = {
        "network_data": True
    }

    image = sync_mac_drift_plan(plan)

    with pytest.raises(ValueError):
        validate_plan(plan, image)

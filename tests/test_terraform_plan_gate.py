
import json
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


def resource(address, actions, after=None):

    return {
        "address": address,
        "mode": "data" if address == IMAGE else "managed",
        "change": {
            "actions": actions,
            "after": after,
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
            resource(APP, ["delete", "create"], {"image": CANDIDATE}),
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

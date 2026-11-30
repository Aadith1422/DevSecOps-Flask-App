from copy import deepcopy
import json
import sys

import pytest

from scripts.docker_log_policy import (
    APP, LIMITS, baseline_mode, logging_mode, main, runtime_mode,
    validate_logging_plan,
)


def attrs(opts):
    return {"log_driver": "json-file", "log_opts": opts}


def runtime(opts):
    return {"Type": "json-file", "Config": opts}


def state(opts):
    return {"resources": [{"mode": "managed", "type": "docker_container",
                           "name": "flask_app", "instances": [
                               {"attributes": attrs(opts)}]}]}


def plan(opts, actions=None):
    return {"resource_changes": [{"address": APP, "change": {
        "before": attrs(opts), "after": attrs(opts), "after_unknown": {},
        "actions": ["no-op"] if actions is None else actions}}]}


@pytest.mark.parametrize("opts,live,expected", [
    (None, {}, "false"), ({}, {}, "false"), (LIMITS, LIMITS, "true")
])
def test_baseline_mode(opts, live, expected):
    assert baseline_mode(state(opts), runtime(live)) == expected


@pytest.mark.parametrize("opts,live", [(None, LIMITS), (LIMITS, {}),
                                         ({"max-size": "20m"}, {})])
def test_baseline_mismatch(opts, live):
    with pytest.raises(ValueError):
        baseline_mode(state(opts), runtime(live))


@pytest.mark.parametrize("opts", [None, {}, {"max-size": "10m"},
    {"max-size": "20m", "max-file": "3"},
    {"max-size": "10m", "max-file": "4"},
    {"max-size": "10m", "max-file": 3},
    {**LIMITS, "mode": "non-blocking"}, []])
def test_candidate_rejects_unapproved_options(opts):
    with pytest.raises(ValueError):
        validate_logging_plan(plan(opts), "candidate")


@pytest.mark.parametrize("mode,opts", [("candidate", LIMITS),
    ("false", None), ("false", {}), ("true", LIMITS)])
def test_approved_plan(mode, opts):
    validate_logging_plan(plan(opts), mode)


def test_candidate_migration():
    p = plan(LIMITS, ["delete", "create"])
    p["resource_changes"][0]["change"]["before"] = attrs(None)
    validate_logging_plan(p, "candidate")


def test_baseline_replacement_rejected():
    with pytest.raises(ValueError):
        validate_logging_plan(plan(None, ["delete", "create"]), "false")


def test_baseline_mode_change_rejected():
    p = plan(LIMITS)
    p["resource_changes"][0]["change"]["before"] = attrs(None)
    with pytest.raises(ValueError):
        validate_logging_plan(p, "true")


@pytest.mark.parametrize("field,value", [("log_driver", True),
    ("log_opts", True), ("log_opts", {"max-size": True})])
def test_unknown_logging_rejected(field, value):
    p = plan(LIMITS)
    p["resource_changes"][0]["change"]["after_unknown"][field] = value
    with pytest.raises(ValueError):
        validate_logging_plan(p, "candidate")


@pytest.mark.parametrize("field", ["log_driver", "log_opts"])
def test_missing_logging_field(field):
    values = attrs(LIMITS)
    del values[field]
    with pytest.raises(ValueError):
        logging_mode(values)


def test_wrong_driver():
    with pytest.raises(ValueError):
        runtime_mode({"Type": "none", "Config": LIMITS})


def test_invalid_mode():
    with pytest.raises(ValueError):
        validate_logging_plan(plan(LIMITS), "other")


def test_duplicate_application():
    p = plan(LIMITS)
    p["resource_changes"].append(deepcopy(p["resource_changes"][0]))
    with pytest.raises(ValueError):
        validate_logging_plan(p, "candidate")


def test_duplicate_baseline():
    s = state(None)
    s["resources"].append(deepcopy(s["resources"][0]))
    with pytest.raises(ValueError):
        baseline_mode(s, runtime({}))


@pytest.mark.parametrize("args,data,expected", [
    (["runtime"], runtime(LIMITS), 0),
    (["runtime"], runtime({}), 1),
    (["runtime"], None, 1),
    (["invalid"], {}, 1),
])
def test_cli_runtime(monkeypatch, args, data, expected):
    import io
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(data)))
    assert main(args) == expected


def test_cli_baseline(monkeypatch):
    import io
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(state(None))))
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: json.dumps(runtime({})))
    assert main(["baseline-mode"]) == 0


@pytest.mark.parametrize("mode,opts,actions,expected", [
    ("candidate", LIMITS, ["delete", "create"], 0),
    ("candidate", None, ["delete", "create"], 1),
    ("false", None, ["no-op"], 0),
    ("true", LIMITS, ["no-op"], 0),
    ("false", None, ["delete", "create"], 1),
])
def test_full_gate_cli(mode, opts, actions, expected):
    import subprocess
    from pathlib import Path
    from test_terraform_plan_gate import CANDIDATE, valid_plan

    p = valid_plan()
    change = p["resource_changes"][0]["change"]
    change["actions"] = actions
    change["before"].update(attrs(opts))
    change["after"].update(attrs(opts))
    script = Path(__file__).resolve().parents[1] / "scripts/terraform_plan_gate.py"
    result = subprocess.run([sys.executable, str(script), CANDIDATE, mode],
                            input=json.dumps(p), text=True, capture_output=True)
    assert result.returncode == expected, result.stdout + result.stderr

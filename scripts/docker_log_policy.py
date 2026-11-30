"""Strict Docker logging policy for baseline and candidate deployments."""
import json
import subprocess
import sys

APP = "docker_container.flask_app"
LIMITS = {"max-size": "10m", "max-file": "3"}
DRIVER = "json-file"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def logging_mode(values):
    require(isinstance(values, dict), "Invalid logging attributes")
    require(values.get("log_driver") == DRIVER, "Unexpected logging driver")
    require("log_opts" in values, "Missing logging options")
    opts = values["log_opts"]
    if opts is None or opts == {}:
        return "false"
    require(opts == LIMITS, "Unexpected Docker logging options")
    return "true"


def runtime_mode(config):
    require(isinstance(config, dict), "Invalid Docker logging configuration")
    require(isinstance(config.get("Config"), dict), "Invalid runtime log options")
    return logging_mode({"log_driver": config.get("Type"),
                         "log_opts": config["Config"]})


def baseline_mode(state, config):
    resources = [r for r in state["resources"]
                 if r.get("mode") == "managed"
                 and r.get("type") == "docker_container"
                 and r.get("name") == "flask_app" and not r.get("module")]
    require(len(resources) == 1, "Expected exactly one baseline container")
    instances = resources[0]["instances"]
    require(len(instances) == 1, "Invalid baseline instance count")
    attrs = instances[0]["attributes"]
    mode = logging_mode(attrs)
    require(runtime_mode(config) == mode, "Runtime logging differs from state")
    return mode


def validate_logging_plan(plan, mode):
    require(mode in ("candidate", "true", "false"), "Invalid logging policy mode")
    matches = [r for r in plan["resource_changes"] if r.get("address") == APP]
    require(len(matches) == 1, "Expected exactly one planned application")
    change = matches[0]["change"]
    unknown = change.get("after_unknown")
    require(isinstance(unknown, dict), "Missing unknown-value metadata")
    # Reject unknown logging values (including nested unknown options).
    require(unknown.get("log_driver", False) is False,
            "Unknown logging driver")
    opts_unknown = unknown.get("log_opts", False)
    require(opts_unknown is False or (
        isinstance(opts_unknown, dict)
        and all(value is False for value in opts_unknown.values())
    ), "Unknown logging options")
    expected = "true" if mode == "candidate" else mode
    require(logging_mode(change["after"]) == expected,
            "Planned logging configuration violates policy")
    if mode != "candidate":
        require(change.get("actions") == ["no-op"], "Baseline must be no-op")
        require(logging_mode(change["before"]) == expected,
                "Baseline logging configuration changed")


def main(argv):
    try:
        data = json.load(sys.stdin)
        if argv == ["baseline-mode"]:
            config = json.loads(subprocess.check_output([
                "docker", "inspect", "--format", "{{json .HostConfig.LogConfig}}",
                "devsecops-terraform-test"
            ], text=True))
            print(baseline_mode(data, config))
        elif argv == ["runtime"]:
            require(runtime_mode(data) == "true", "Runtime log limits missing")
            print("Docker native logging limits: VERIFIED")
        else:
            raise ValueError("Invalid logging policy command")
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("Docker logging policy rejected input or runtime configuration", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

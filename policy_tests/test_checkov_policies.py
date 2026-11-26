import importlib.util
import unittest
from pathlib import Path

from checkov.common.models.enums import CheckResult


PROJECT_ROOT = Path(__file__).resolve().parents[1]

POLICY_DIR = PROJECT_ROOT / "security-policies" / "checkov"


def load_module(name):
    spec = importlib.util.spec_from_file_location(
        name,
        POLICY_DIR / f"{name}.py",
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


docker = load_module("docker_security")
privileged = load_module("no_privileged")


class TestCheckovPolicies(unittest.TestCase):

    def verify_cases(self, policy, passed, failed):

        for config in passed:
            with self.subTest(config=config):
                self.assertEqual(
                    policy.scan_resource_conf(config),
                    CheckResult.PASSED,
                )

        for config in failed:
            with self.subTest(config=config):
                self.assertEqual(
                    policy.scan_resource_conf(config),
                    CheckResult.FAILED,
                )

    # Policy 1: Privileged containers

    def test_no_privileged(self):

        self.verify_cases(
            privileged.DockerNoPrivileged(),
            passed=[
                {"privileged": [False]},
            ],
            failed=[
                {"privileged": [True]},
                {},
            ],
        )

    # Policy 2: Non-root execution

    def test_non_root(self):

        self.verify_cases(
            docker.DockerNonRoot(),
            passed=[
                {"user": ["appuser"]},
            ],
            failed=[
                {"user": ["root"]},
                {"user": ["0"]},
                {"user": [""]},
                {},
            ],
        )

    # Policy 3: Localhost port binding

    def test_localhost_binding(self):

        self.verify_cases(
            docker.DockerLocalhostBinding(),
            passed=[
                {
                    "ports": [
                        {"ip": ["127.0.0.1"]}
                    ]
                },
            ],
            failed=[
                {},
                {"ports": []},
                {"ports": ["invalid"]},
                {"ports": [{"ip": ["0.0.0.0"]}]},
                {"ports": [{"ip": ["::"]}]},
                {"ports": [{}]},
                {
                    "ports": [
                        {"ip": ["127.0.0.1"]},
                        {"ip": ["0.0.0.0"]},
                    ]
                },
            ],
        )

    # Policy 4: Memory limit

    def test_memory_limit(self):

        self.verify_cases(
            docker.DockerMemoryLimit(),
            passed=[
                {"memory": [512]},
                {"memory": [1024]},
            ],
            failed=[
                {},
                {"memory": []},
                {"memory": [0]},
                {"memory": [-1]},
                {"memory": ["invalid"]},
            ],
        )

    # Policy 5: Health check

    def test_healthcheck(self):

        self.verify_cases(
            docker.DockerHealthcheck(),
            passed=[
                {
                    "healthcheck": [
                        {"test": ["CMD", "python"]}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["CMD-SHELL", "curl /health"]}
                    ]
                },
                {
                    "healthcheck": [
                        {
                            "test": [
                                ["-c", "CMD", "script", "python"]
                            ]
                        }
                    ]
                },
            ],
            failed=[
                {},
                {"healthcheck": []},
                {"healthcheck": ["invalid"]},
                {"healthcheck": [{}]},
                {
                    "healthcheck": [
                        {"test": "invalid"}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["CMD"]}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["CMD", ""]}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["CMD", 123]}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["NONE", "python"]}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["INVALID", "python"]}
                    ]
                },
                {
                    "healthcheck": [
                        {"test": ["CMD", "CMD-SHELL"]}
                    ]
                },
            ],
        )

    # Policy 6: Privilege escalation prevention

    def test_no_privilege_escalation(self):

        self.verify_cases(
            docker.DockerNoPrivilegeEscalation(),
            passed=[
                {
                    "security_opts": [
                        "no-new-privileges:true"
                    ]
                },
                {
                    "security_opts": [
                        ["no-new-privileges:true"]
                    ]
                },
            ],
            failed=[
                {},
                {"security_opts": []},
                {
                    "security_opts": [
                        "no-new-privileges:false"
                    ]
                },
            ],
        )

    # Policy 7: Linux capability restrictions

    def test_drop_capabilities(self):

        self.verify_cases(
            docker.DockerDropCapabilities(),
            passed=[
                {
                    "capabilities": [
                        {"drop": ["ALL"]}
                    ]
                },
                {
                    "capabilities": [
                        {"drop": [["ALL"]]}
                    ]
                },
            ],
            failed=[
                {},
                {"capabilities": []},
                {"capabilities": ["invalid"]},
                {"capabilities": [{}]},
                {
                    "capabilities": [
                        {"drop": ["NET_RAW"]}
                    ]
                },
                {
                    "capabilities": [
                        {
                            "drop": ["ALL"],
                            "add": ["NET_ADMIN"],
                        }
                    ]
                },
            ],
        )


if __name__ == "__main__":
    unittest.main()
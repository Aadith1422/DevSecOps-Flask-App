from checkov.terraform.checks.resource.base_resource_check import (
    BaseResourceCheck,
)
from checkov.common.models.enums import CheckResult, CheckCategories


class DockerSecurityCheck(BaseResourceCheck):

    def __init__(self, name, check_id):
        super().__init__(
            name=name,
            id=check_id,
            categories=(CheckCategories.GENERAL_SECURITY,),
            supported_resources=("docker_container",),
        )


# Policy 2: Enforce approved non-root user

class DockerNonRoot(DockerSecurityCheck):

    def __init__(self):
        super().__init__(
            "Ensure Docker container uses the approved non-root user",
            "CKV_CUSTOM_DOCKER_2",
        )

    def scan_resource_conf(self, conf):
        if conf.get("user") == ["appuser"]:
            return CheckResult.PASSED

        return CheckResult.FAILED


# Policy 3: Restrict published ports to localhost

class DockerLocalhostBinding(DockerSecurityCheck):

    def __init__(self):
        super().__init__(
            "Ensure Docker ports bind only to localhost",
            "CKV_CUSTOM_DOCKER_3",
        )

    def scan_resource_conf(self, conf):
        ports = conf.get("ports", [])

        if not ports:
            return CheckResult.FAILED

        for port in ports:
            if not isinstance(port, dict):
                return CheckResult.FAILED

            if port.get("ip") != ["127.0.0.1"]:
                return CheckResult.FAILED

        return CheckResult.PASSED


# Policy 4: Require memory limits

class DockerMemoryLimit(DockerSecurityCheck):

    def __init__(self):
        super().__init__(
            "Ensure Docker container has a memory limit",
            "CKV_CUSTOM_DOCKER_4",
        )

    def scan_resource_conf(self, conf):
        memory = conf.get("memory", [])

        if memory:
            value = memory[0]

            if isinstance(value, (int, float)) and value > 0:
                return CheckResult.PASSED

        return CheckResult.FAILED


# Policy 5: Require health checks

class DockerHealthcheck(DockerSecurityCheck):

    def __init__(self):
        super().__init__(
            "Ensure Docker container has a health check",
            "CKV_CUSTOM_DOCKER_5",
        )

    def scan_resource_conf(self, conf):
        healthchecks = conf.get("healthcheck", [])

        if not healthchecks:
            return CheckResult.FAILED

        for healthcheck in healthchecks:

            if not isinstance(healthcheck, dict):
                return CheckResult.FAILED

            test = healthcheck.get("test", [])

            # Normalize nested lists
            while (
                isinstance(test, list)
                and len(test) == 1
                and isinstance(test[0], list)
            ):
                test = test[0]

            if not isinstance(test, list):
                return CheckResult.FAILED

            if len(test) < 2:
                return CheckResult.FAILED

            if not all(
                isinstance(arg, str) and arg.strip()
                for arg in test
            ):
                return CheckResult.FAILED

            # Reject explicitly disabled health checks
            if "NONE" in test:
                return CheckResult.FAILED

            # Require exactly one recognized command mode
            modes = [
                arg for arg in test
                if arg in ("CMD", "CMD-SHELL")
            ]

            if len(modes) != 1:
                return CheckResult.FAILED

        return CheckResult.PASSED

# Policy 6: Prevent privilege escalation

class DockerNoPrivilegeEscalation(DockerSecurityCheck):

    def __init__(self):
        super().__init__(
            "Ensure Docker prevents privilege escalation",
            "CKV_CUSTOM_DOCKER_6",
        )

    def scan_resource_conf(self, conf):
        options = conf.get("security_opts", [])

        if options and isinstance(options[0], list):
            options = options[0]

        if "no-new-privileges:true" in options:
            return CheckResult.PASSED

        return CheckResult.FAILED


# Policy 7: Drop Linux capabilities

class DockerDropCapabilities(DockerSecurityCheck):

    def __init__(self):
        super().__init__(
            "Ensure Docker drops all Linux capabilities",
            "CKV_CUSTOM_DOCKER_7",
        )

    def scan_resource_conf(self, conf):
        capabilities = conf.get("capabilities", [])

        if not capabilities:
            return CheckResult.FAILED

        for capability in capabilities:
            if not isinstance(capability, dict):
                return CheckResult.FAILED

            dropped = capability.get("drop", [])

            if dropped and isinstance(dropped[0], list):
                dropped = dropped[0]

            if "ALL" not in dropped:
                return CheckResult.FAILED

            if capability.get("add"):
                return CheckResult.FAILED

        return CheckResult.PASSED


check_non_root = DockerNonRoot()
check_localhost = DockerLocalhostBinding()
check_memory = DockerMemoryLimit()
check_healthcheck = DockerHealthcheck()
check_privilege = DockerNoPrivilegeEscalation()
check_capabilities = DockerDropCapabilities()
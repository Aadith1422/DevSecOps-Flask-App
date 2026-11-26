from checkov.terraform.checks.resource.base_resource_check import (
    BaseResourceCheck,
)
from checkov.common.models.enums import CheckResult, CheckCategories


class DockerNoPrivileged(BaseResourceCheck):

    def __init__(self):
        name = "Ensure Docker containers are not privileged"
        id = "CKV_CUSTOM_DOCKER_1"
        supported_resources = ("docker_container",)
        categories = (CheckCategories.GENERAL_SECURITY,)

        super().__init__(
            name=name,
            id=id,
            categories=categories,
            supported_resources=supported_resources,
        )

    def scan_resource_conf(self, conf):
        if conf.get("privileged") == [False]:
            return CheckResult.PASSED

        return CheckResult.FAILED


check = DockerNoPrivileged()
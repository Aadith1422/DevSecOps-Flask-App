#!/usr/bin/env bash
set -euo pipefail
umask 077

bash scripts/verify_selected_image.sh

test -s trivy-image-report.json

rm -f -- rollback-baseline-report.json

if [ "$RELEASE_MODE" = "DEPLOY" ]; then

    python3 scripts/rollback_security_gate.py \
        "$DEPLOY_IMAGE_ID" < trivy-image-report.json

else

    echo "Starting automated rollback vulnerability comparison..."

    STATE="/var/lib/jenkins/terraform-state/devsecops-flask/terraform.tfstate"

    BASELINE_IMAGE=$(python3 -c '
import json
import re
import sys

state = json.load(sys.stdin)

images = [
    instance["attributes"]["name"]
    for resource in state["resources"]
    if resource["type"] == "docker_image"
    and resource["name"] == "flask_image"
    and resource["mode"] == "data"
    and not resource.get("module")
    for instance in resource["instances"]
]

if len(images) != 1:
    raise SystemExit("Invalid deployed image metadata")

if not re.fullmatch(
    re.escape(sys.argv[1]) + ":[0-9]+",
    images[0]
):
    raise SystemExit("Invalid deployed image tag")

print(images[0])
' "$IMAGE_NAME" < "$STATE")

    BASELINE_ID=$(docker image inspect "$BASELINE_IMAGE" \
        --format '{{.Id}}')

    RUNNING_ID=$(docker container inspect \
        devsecops-terraform-test \
        --format '{{.Image}}')

    test "$BASELINE_ID" = "$RUNNING_ID"

    test "$BASELINE_ID" != "$DEPLOY_IMAGE_ID"

    echo "Currently deployed image: $BASELINE_IMAGE"
    echo "Rollback candidate: $DEPLOY_IMAGE"

    trivy image \
        --image-src docker \
        --scanners vuln \
        --severity HIGH,CRITICAL \
        --format json \
        --output rollback-baseline-report.json \
        --exit-code 0 \
        "$BASELINE_IMAGE"

    test -s rollback-baseline-report.json

    test "$(docker image inspect "$BASELINE_IMAGE" \
        --format '{{.Id}}')" = "$BASELINE_ID"

    test "$(docker container inspect devsecops-terraform-test \
        --format '{{.Image}}')" = "$BASELINE_ID"

    python3 scripts/rollback_security_gate.py \
        "$DEPLOY_IMAGE_ID" "$BASELINE_ID" \
        < trivy-image-report.json \
        3< rollback-baseline-report.json

    echo "Automated rollback vulnerability comparison: PASSED"

fi

bash scripts/verify_selected_image.sh

echo "Release security verification: PASSED"

#!/usr/bin/env bash
set -euo pipefail
umask 077

MODE="${1:-verify}"

case "$MODE" in
    verify|--apply) ;;
    *) exit 1 ;;
esac

ROOT="/var/lib/jenkins/terraform-state/devsecops-flask"
STATE="$ROOT/terraform.tfstate"

case "${BUILD_NUMBER:-}" in
    ''|*[!0-9]*) exit 1 ;;
esac

APPROVAL_DIR="$ROOT/approval-build-$BUILD_NUMBER"

test -n "${TF_VAR_secret_key:-}"

echo "Starting final pre-apply verification..."

# Verify the approved Terraform plan.
test -n "${APPROVED_PLAN_SHA256:-}"

VERIFIED_HASH=$(bash scripts/verify_deployment_approval.sh)

test "$VERIFIED_HASH" = "$APPROVED_PLAN_SHA256"

test -n "${APPROVED_CONTEXT_SHA256:-}"

test "$(bash scripts/verify_deployment_approval.sh --context)" \
    = "$APPROVED_CONTEXT_SHA256"

echo "Approved plan integrity: VERIFIED"

# Verify the backup created by this build.
shopt -s nullglob

BACKUPS=("$ROOT"/backup-build-"$BUILD_NUMBER"-*)

if [ "${#BACKUPS[@]}" -ne 1 ]; then
    echo "Expected exactly one backup for this build"
    exit 1
fi

BACKUP_DIR="${BACKUPS[0]}"

test -d "$BACKUP_DIR"
test ! -L "$BACKUP_DIR"
test -O "$BACKUP_DIR"
test "$(stat -c '%a' "$BACKUP_DIR")" = "700"

for file in terraform.tfstate students.db backup-metadata.txt SHA256SUMS; do
    test -s "$BACKUP_DIR/$file"
    test ! -L "$BACKUP_DIR/$file"
    test -O "$BACKUP_DIR/$file"
    test "$(stat -c '%a' "$BACKUP_DIR/$file")" = "600"
done

(
    cd "$BACKUP_DIR"

    sha256sum terraform.tfstate students.db backup-metadata.txt |
        cmp -s - SHA256SUMS

    sha256sum --check --strict SHA256SUMS

    grep -Fxq "Build: $BUILD_NUMBER" backup-metadata.txt

    grep -Fxq "Approved plan: $APPROVED_PLAN_SHA256" backup-metadata.txt

    grep -Fxq "Baseline container: $(cat "$APPROVAL_DIR/baseline-container-id")" backup-metadata.txt

    grep -Fxq "Candidate image: $(cat "$APPROVAL_DIR/candidate-image-id")" backup-metadata.txt
)

cmp -s "$STATE" "$BACKUP_DIR/terraform.tfstate"

echo "Deployment backup integrity: VERIFIED"
echo "Terraform state consistency: VERIFIED"

# Identify the currently deployed baseline image.
BASELINE_IMAGE=$(python3 -c '
import json
import re
import sys

state = json.load(sys.stdin)

images = [
    instance["attributes"]["name"]
    for resource in state["resources"]
    if resource["mode"] == "data"
    and resource["type"] == "docker_image"
    and resource["name"] == "flask_image"
    and not resource.get("module")
    for instance in resource["instances"]
]

if len(images) != 1:
    raise SystemExit("Invalid baseline image entry")

if not re.fullmatch(
    re.escape(sys.argv[1]) + ":[0-9]+",
    images[0]
):
    raise SystemExit("Invalid baseline image tag")

print(images[0])
' "$IMAGE_NAME" < "$STATE")

BASELINE_ID=$(docker image inspect "$BASELINE_IMAGE" \
    --format '{{.Id}}')

RUNNING_ID=$(docker container inspect devsecops-terraform-test \
    --format '{{.Image}}')

test "$BASELINE_ID" = "$RUNNING_ID"

echo "Current deployed image: $BASELINE_IMAGE"
echo "Baseline image identity: VERIFIED"

# Use private temporary storage for Terraform.
TF_DATA_DIR="$APPROVAL_DIR/terraform-data"
export TF_DATA_DIR

echo "Reusing initialized Terraform provider environment..."

test -d "$TF_DATA_DIR"
test ! -L "$TF_DATA_DIR"
test -O "$TF_DATA_DIR"

test -s "$APPROVAL_DIR/provider-environment.sha256"
test ! -L "$APPROVAL_DIR/provider-environment.sha256"

bash scripts/terraform_provider_manifest.sh "$TF_DATA_DIR" |
    cmp -s - "$APPROVAL_DIR/provider-environment.sha256"

echo "Terraform provider integrity: VERIFIED"

terraform -chdir=terraform validate -no-color

echo "Retained Terraform environment: VERIFIED"

echo "Running fresh infrastructure drift check..."

RC=0

BASELINE_LOG_ROTATION=$(python3 scripts/docker_log_policy.py baseline-mode < "$STATE")
TF_VAR_image_name="$BASELINE_IMAGE" \
terraform -chdir=terraform plan \
    -var="enable_container_log_rotation=$BASELINE_LOG_ROTATION" \
    -input=false \
    -no-color \
    -detailed-exitcode \
    -lock-timeout=30s \
    -out="$TF_DATA_DIR/baseline.tfplan" \
    > "$TF_DATA_DIR/baseline.log" 2>&1 || RC=$?

echo "Fresh baseline plan exit code: $RC"

if [ "$RC" -ne 0 ]; then
    echo "Pre-apply verification failed: infrastructure drift or planning error"
    exit 1
fi

# Validate the baseline JSON, including drift metadata.
terraform -chdir=terraform show \
    -json "$TF_DATA_DIR/baseline.tfplan" \
    2> "$TF_DATA_DIR/show.log" |
    python3 scripts/terraform_plan_gate.py "$BASELINE_ID" "$BASELINE_LOG_ROTATION" \
    > "$TF_DATA_DIR/baseline-gate.log"

grep -Fxq "Decision: NO_CHANGES" \
    "$TF_DATA_DIR/baseline-gate.log"

echo "Fresh infrastructure drift check: PASSED"

# Revalidate the original approved plan.
CANDIDATE_ID=$(cat "$APPROVAL_DIR/candidate-image-id")

terraform -chdir=terraform show \
    -json "$APPROVAL_DIR/candidate.tfplan" \
    2> "$TF_DATA_DIR/candidate-show.log" |
    python3 scripts/terraform_plan_gate.py "$CANDIDATE_ID" candidate |
    tee "$TF_DATA_DIR/candidate-gate.log"

# Final approval and state consistency verification.
test "$(bash scripts/verify_deployment_approval.sh)" \
    = "$APPROVED_PLAN_SHA256"

cmp -s "$STATE" "$BACKUP_DIR/terraform.tfstate"

echo "=========================================="
echo "PRE-APPLY SECURITY VERIFICATION PASSED"
echo "=========================================="
echo "Deployment approval: VERIFIED"
echo "Saved plan integrity: VERIFIED"
echo "Backup integrity: VERIFIED"
echo "Docker image identity: VERIFIED"
echo "Infrastructure drift: NONE DETECTED"
echo "Terraform state: UNCHANGED"
echo "=========================================="

if [ "$MODE" != "--apply" ]; then
    echo "Verification completed - No Terraform apply performed"
    exit 0
fi

# This deployment must use the validated replacement plan.
grep -Fxq "Decision: REPLACE_APPLICATION" \
    "$TF_DATA_DIR/candidate-gate.log"

# Record protected infrastructure identities.
docker network inspect devsecops-terraform-network \
    --format '{{.Id}}' > "$APPROVAL_DIR/network-id-before"

docker volume inspect devsecops-terraform-data \
    --format '{{json .}}' |
    sha256sum > "$APPROVAL_DIR/volume-hash-before"

# Recheck approval immediately before applying.
test "$(bash scripts/verify_deployment_approval.sh --context)" \
    = "$APPROVED_CONTEXT_SHA256"

test "$(bash scripts/verify_deployment_approval.sh)" \
    = "$APPROVED_PLAN_SHA256"

cmp -s "$STATE" "$BACKUP_DIR/terraform.tfstate"

(
    cd "$BACKUP_DIR"
    sha256sum -c --strict SHA256SUMS
)

echo "Applying the exact approved Terraform plan..."

if ! terraform -chdir=terraform apply \
    -input=false \
    -no-color \
    -lock-timeout=30s \
    "$APPROVAL_DIR/candidate.tfplan" \
    > "$TF_DATA_DIR/apply.log" 2>&1; then

    echo "Terraform apply failed - manual investigation required"
    exit 1
fi

echo "Terraform apply completed"

bash scripts/verify_deployed_runtime.sh "$BACKUP_DIR"

echo "SECURE TERRAFORM DEPLOYMENT SUCCESSFUL"
echo "=========================================="

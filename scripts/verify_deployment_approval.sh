#!/usr/bin/env bash
set -euo pipefail

ROOT="/var/lib/jenkins/terraform-state/devsecops-flask"

case "${BUILD_NUMBER:-}" in
    ''|*[!0-9]*)
        echo "Invalid build number" >&2
        exit 1
        ;;
esac

APPROVAL_DIR="$ROOT/approval-build-$BUILD_NUMBER"

test -d "$APPROVAL_DIR"
test ! -L "$APPROVAL_DIR"
test -O "$APPROVAL_DIR"
test "$(stat -c '%a' "$APPROVAL_DIR")" = "700"

cd "$APPROVAL_DIR"

for file in candidate.tfplan SHA256SUMS candidate-image-id baseline-container-id; do
    test -s "$file"
    test ! -L "$file"
    test -O "$file"
    test "$(stat -c '%a' "$file")" = "600"
done

# Verify the retained plan and Terraform state.
sha256sum --check --status SHA256SUMS

test -s provider-environment.sha256
test ! -L provider-environment.sha256

bash "$WORKSPACE/scripts/terraform_provider_manifest.sh" "$APPROVAL_DIR/terraform-data" |
    cmp -s - provider-environment.sha256


bash "$WORKSPACE/scripts/verify_selected_image.sh" >&2

bash "$WORKSPACE/scripts/release_evidence.sh" verify >&2


EXPECTED_IMAGE=$(cat candidate-image-id)

test "$EXPECTED_IMAGE" = "$DEPLOY_IMAGE_ID"

CURRENT_IMAGE=$(docker image inspect \
    "$DEPLOY_IMAGE" \
    --format '{{.Id}}')

STAGING_IMAGE=$(docker container inspect \
    devsecops-flask-staging \
    --format '{{.Image}}')

test "$EXPECTED_IMAGE" = "$CURRENT_IMAGE"
test "$EXPECTED_IMAGE" = "$STAGING_IMAGE"

docker inspect --format '{{json .HostConfig.LogConfig}}' devsecops-flask-staging |
    python3 "$WORKSPACE/scripts/docker_log_policy.py" runtime >&2

BASELINE_CONTAINER=$(docker container inspect \
    devsecops-terraform-test \
    --format '{{.Id}}')

test "$BASELINE_CONTAINER" = "$(cat baseline-container-id)"

# Confirm both applications are responding.
curl -fsS --max-time 5 \
    http://127.0.0.1:5050/health >/dev/null

curl -fsS --max-time 5 \
    http://127.0.0.1:5052/health >/dev/null

# Return only the verified plan fingerprint.
# Require the expected plan and state checksum entries.
sha256sum candidate.tfplan "$ROOT/terraform.tfstate" |
    cmp -s - SHA256SUMS

case "${1:-}" in
    --context)
        test -s "$WORKSPACE/zap-reports/zap-report.json"

        {
            printf '%s\n' "$RELEASE_MODE" "$DEPLOY_IMAGE" "$DEPLOY_IMAGE_ID"
            printf '%s\n' "$RELEASE_EVIDENCE_SHA256"
            sha256sum candidate.tfplan SHA256SUMS provider-environment.sha256
            sha256sum candidate-image-id baseline-container-id
            sha256sum "$WORKSPACE/zap-reports/zap-report.json"

            docker container inspect devsecops-flask-staging \
                --format '{{.Id}} {{.State.StartedAt}}'
        } | sha256sum | cut -d ' ' -f 1
        ;;
    "")
        DIGEST=$(sha256sum candidate.tfplan)
        echo "${DIGEST%% *}"
        ;;
    *)
        exit 1
        ;;
esac

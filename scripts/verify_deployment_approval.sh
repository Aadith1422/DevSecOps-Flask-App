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

EXPECTED_IMAGE=$(cat candidate-image-id)

CURRENT_IMAGE=$(docker image inspect \
    "${IMAGE_NAME}:${BUILD_NUMBER}" \
    --format '{{.Id}}')

STAGING_IMAGE=$(docker container inspect \
    devsecops-flask-staging \
    --format '{{.Image}}')

test "$EXPECTED_IMAGE" = "$CURRENT_IMAGE"
test "$EXPECTED_IMAGE" = "$STAGING_IMAGE"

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
DIGEST=$(sha256sum candidate.tfplan)
echo "${DIGEST%% *}"

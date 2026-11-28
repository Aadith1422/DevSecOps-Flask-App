#!/usr/bin/env bash
set -euo pipefail

case "${RELEASE_MODE:-}" in
    DEPLOY|ROLLBACK) ;;
    *)
        echo "Invalid deployment mode"
        exit 1
        ;;
esac

test -n "${IMAGE_NAME:-}"
test -n "${DEPLOY_IMAGE:-}"
test -n "${DEPLOY_IMAGE_ID:-}"

if [[ ! "$DEPLOY_IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "Invalid selected image ID"
    exit 1
fi

case "$DEPLOY_IMAGE" in
    "$IMAGE_NAME":*) ;;
    *)
        echo "Unexpected image repository"
        exit 1
        ;;
esac

VERSION="${DEPLOY_IMAGE##*:}"

if [[ ! "$VERSION" =~ ^[0-9]+$ ]]; then
    echo "Invalid image version"
    exit 1
fi

ACTUAL_ID=$(docker image inspect "$DEPLOY_IMAGE" \
    --format '{{.Id}}')

if [ "$ACTUAL_ID" != "$DEPLOY_IMAGE_ID" ]; then
    echo "Selected Docker image identity changed"
    exit 1
fi

echo "Deployment mode: $RELEASE_MODE"
echo "Selected image: $DEPLOY_IMAGE"
echo "Image identity: VERIFIED"

#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "${WORKSPACE:?Missing Jenkins workspace}"

MODE="${1:-}"

bash scripts/verify_selected_image.sh >&2

FILES=(
    trivy-image-report.json
    release-image-sbom.cdx.json
    release-metadata.txt
)

if [ "$RELEASE_MODE" = "ROLLBACK" ]; then
    FILES+=(rollback-baseline-report.json)
fi

generate_metadata() {
    local source_commit baseline_id

    source_commit=$(git rev-parse HEAD) || return 1

    baseline_id=$(docker container inspect \
        devsecops-terraform-test \
        --format '{{.Image}}') || return 1

    printf '%s\n' \
        "Build: $BUILD_NUMBER" \
        "Deployment mode: $RELEASE_MODE" \
        "Current source commit: $source_commit" \
        "Selected image: $DEPLOY_IMAGE" \
        "Selected image ID: $DEPLOY_IMAGE_ID" \
        "Baseline image ID: $baseline_id" \
        "Source reports scope: Current checkout" \
        "Release reports scope: Selected Docker image"
}

case "$MODE" in
    seal)
        rm -f -- \
            release-image-sbom.cdx.json \
            release-metadata.txt \
            release-evidence.sha256

        echo "Generating selected-image SBOM..." >&2

        syft scan "docker:$DEPLOY_IMAGE_ID" \
            -o cyclonedx-json \
            > release-image-sbom.cdx.json

        python3 -c '
import json
import sys

sbom = json.load(sys.stdin)

if sbom.get("bomFormat") != "CycloneDX":
    raise SystemExit("Invalid SBOM format")

components = sbom.get("components")

if not isinstance(components, list) or not components:
    raise SystemExit("Missing SBOM components")

print("SBOM components:", len(components), file=sys.stderr)
' < release-image-sbom.cdx.json

        generate_metadata > release-metadata.txt

        if [ "$RELEASE_MODE" = "ROLLBACK" ]; then

            BASELINE_ID=$(docker container inspect \
                devsecops-terraform-test \
                --format '{{.Image}}')

            python3 scripts/rollback_security_gate.py \
                "$DEPLOY_IMAGE_ID" "$BASELINE_ID" \
                < trivy-image-report.json \
                3< rollback-baseline-report.json >&2

        else

            python3 scripts/rollback_security_gate.py \
                "$DEPLOY_IMAGE_ID" \
                < trivy-image-report.json >&2

        fi

        for file in "${FILES[@]}"; do
            test -s "$file"
            test ! -L "$file"
        done

        bash scripts/verify_selected_image.sh >&2

        sha256sum -- "${FILES[@]}" \
            > release-evidence.sha256

        sha256sum -c --strict \
            release-evidence.sha256 >&2

        DIGEST=$(sha256sum release-evidence.sha256)

        echo "${DIGEST%% *}"
        ;;

    verify)
        test -n "${RELEASE_EVIDENCE_SHA256:-}"

        test -s release-evidence.sha256
        test ! -L release-evidence.sha256

        DIGEST=$(sha256sum release-evidence.sha256)

        test "${DIGEST%% *}" = \
            "$RELEASE_EVIDENCE_SHA256"

        for file in "${FILES[@]}"; do
            test -s "$file"
            test ! -L "$file"
        done

        sha256sum -- "${FILES[@]}" |
            cmp -s - release-evidence.sha256

        generate_metadata |
            cmp -s - release-metadata.txt

        sha256sum -c --strict \
            release-evidence.sha256

        echo "Release evidence integrity: VERIFIED"
        ;;

    *)
        echo "Usage: release_evidence.sh seal|verify" >&2
        exit 1
        ;;
esac

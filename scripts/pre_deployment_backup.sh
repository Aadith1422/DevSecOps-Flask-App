#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT="/var/lib/jenkins/terraform-state/devsecops-flask"
STATE="$ROOT/terraform.tfstate"

case "${BUILD_NUMBER:-}" in
    ''|*[!0-9]*)
        echo "Invalid build number"
        exit 1
        ;;
esac

APPROVAL_DIR="$ROOT/approval-build-$BUILD_NUMBER"

echo "Verifying deployment approval..."

VERIFIED_HASH=$(bash scripts/verify_deployment_approval.sh)

if [[ ! "${APPROVED_PLAN_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Missing approved plan fingerprint"
    exit 1
fi

test "$VERIFIED_HASH" = "$APPROVED_PLAN_SHA256"

BASELINE_CONTAINER_ID=$(cat "$APPROVAL_DIR/baseline-container-id")

if [[ ! "$BASELINE_CONTAINER_ID" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Invalid baseline container identity"
    exit 1
fi

BACKUP_DIR=$(mktemp -d "$ROOT/backup-build-${BUILD_NUMBER}-XXXXXXXX")

COMPLETE=0

cleanup() {
    if [ "$COMPLETE" -ne 1 ]; then
        rm -rf -- "$BACKUP_DIR"
        echo "Incomplete backup removed"
    fi
}

trap cleanup EXIT

echo "Creating Terraform state backup..."

test -s "$STATE"

install -m 600 "$STATE" "$BACKUP_DIR/terraform.tfstate"

cmp -s "$STATE" "$BACKUP_DIR/terraform.tfstate"

echo "Terraform state backup created"

echo "Creating consistent SQLite database backup..."

docker exec -i "$BASELINE_CONTAINER_ID" \
    python - > "$BACKUP_DIR/students.db" <<'PY'
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from contextlib import closing

with tempfile.TemporaryDirectory() as directory:
    backup = Path(directory) / "students.db"

    with closing(sqlite3.connect(
        "file:/app/instance/students.db?mode=ro",
        uri=True,
        timeout=10
    )) as source:

        with closing(sqlite3.connect(backup)) as destination:

            source.backup(destination)

            result = destination.execute(
                "PRAGMA quick_check"
            ).fetchall()

            if result != [("ok",)]:
                raise SystemExit("SQLite backup integrity failure")

    with backup.open("rb") as file:
        shutil.copyfileobj(file, sys.stdout.buffer)
PY

test -s "$BACKUP_DIR/students.db"

chmod 600 "$BACKUP_DIR/students.db"

echo "SQLite database backup created"

echo "Verifying database integrity..."

python3 - "$BACKUP_DIR/students.db" <<'PY'
import sqlite3
import sys
from pathlib import Path
from contextlib import closing

path = Path(sys.argv[1]).resolve()

with closing(sqlite3.connect(
    path.as_uri() + "?mode=ro",
    uri=True
)) as database:

    result = database.execute(
        "PRAGMA integrity_check"
    ).fetchall()

    if result != [("ok",)]:
        raise SystemExit("Database integrity check failed")

    tables = {
        row[0] for row in database.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }

    if not {"users", "students"}.issubset(tables):
        raise SystemExit("Required database tables missing")

    print("Database integrity: PASSED")
    print("Required database tables: VERIFIED")

    print("Users:", database.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0])

    print("Students:", database.execute(
        "SELECT COUNT(*) FROM students"
    ).fetchone()[0])
PY

echo "Recording backup metadata..."

{
    echo "Build: $BUILD_NUMBER"
    echo "Created UTC: $(date -u +%FT%TZ)"
    echo "Approved plan: $APPROVED_PLAN_SHA256"
    echo "Baseline container: $BASELINE_CONTAINER_ID"
    echo "Candidate image: $(cat "$APPROVAL_DIR/candidate-image-id")"
} > "$BACKUP_DIR/backup-metadata.txt"

(
    cd "$BACKUP_DIR"

    sha256sum terraform.tfstate students.db backup-metadata.txt \
        > SHA256SUMS

    sha256sum -c SHA256SUMS
)

# Confirm state and approval integrity have not changed.
cmp -s "$STATE" "$BACKUP_DIR/terraform.tfstate"

test "$(bash scripts/verify_deployment_approval.sh)" \
    = "$APPROVED_PLAN_SHA256"

test "$(stat -c '%a' "$BACKUP_DIR")" = "700"

for file in terraform.tfstate students.db backup-metadata.txt SHA256SUMS; do
    test "$(stat -c '%a' "$BACKUP_DIR/$file")" = "600"
done

COMPLETE=1

echo "=========================================="
echo "PRE-DEPLOYMENT BACKUP SUCCESSFUL"
echo "=========================================="
echo "Terraform state: BACKED UP"
echo "SQLite database: BACKED UP"
echo "Database integrity: VERIFIED"
echo "SHA-256 checksums: VERIFIED"
echo "File permissions: VERIFIED"
echo "Deployment approval: VERIFIED"
echo "Backup location: $BACKUP_DIR"
echo "=========================================="

#!/usr/bin/env bash
set -euo pipefail

ROOT="/var/lib/jenkins/terraform-state/devsecops-flask"
APPROVAL_DIR="$ROOT/approval-build-$BUILD_NUMBER"
CONTAINER="devsecops-terraform-test"
BACKUP_DIR="$1"

EXPECTED_IMAGE=$(cat "$APPROVAL_DIR/candidate-image-id")

echo "Waiting for Terraform application health..."

HEALTHY=0

for i in $(seq 1 45); do
    STATUS=$(docker inspect "$CONTAINER" \
        --format '{{.State.Health.Status}}')

    if [ "$STATUS" = "healthy" ] &&
        curl -fsS --max-time 3 \
        http://127.0.0.1:5052/health >/dev/null; then

        HEALTHY=1
        break
    fi

    sleep 2
done

test "$HEALTHY" -eq 1

echo "Application health: PASSED"

python3 - "$EXPECTED_IMAGE" <<'PY'
import json
import subprocess
import sys

container = json.loads(subprocess.check_output([
    "docker", "inspect", "devsecops-terraform-test"
]))[0]

host = container["HostConfig"]

checks = {
    "Docker native logging limits": host.get("LogConfig") == {
        "Type": "json-file",
        "Config": {"max-size": "10m", "max-file": "3"}
    },
    "Candidate image": container["Image"] == sys.argv[1],
    "Non-root user": container["Config"]["User"] == "appuser",
    "Privileged mode disabled": host["Privileged"] is False,
    "Privilege escalation disabled":
        host.get("SecurityOpt") == ["no-new-privileges:true"],
    "Linux capabilities dropped":
        host.get("CapDrop") == ["ALL"],
    "No additional capabilities":
        not host.get("CapAdd"),
    "Memory limit":
        host["Memory"] == 512 * 1024 * 1024,
    "CPU shares":
        host["CpuShares"] == 512,
    "Localhost port binding":
        host["PortBindings"] == {
            "5000/tcp": [{
                "HostIp": "127.0.0.1",
                "HostPort": "5052"
            }]
        },
    "Docker network":
        set(container["NetworkSettings"]["Networks"]) == {
            "devsecops-terraform-network"
        },
    "Persistent volume":
        len(container["Mounts"]) == 1
        and any(
            mount["Type"] == "volume"
            and mount["Name"] == "devsecops-terraform-data"
            and mount["Destination"] == "/app/instance"
            and mount["RW"] is True
            for mount in container["Mounts"]
        )
}

for name, passed in checks.items():
    print(f"{name}: {'PASSED' if passed else 'FAILED'}")

if not all(checks.values()):
    raise SystemExit(1)
PY

test "$(docker exec "$CONTAINER" id -u)" != "0"

test "$(docker network inspect devsecops-terraform-network \
    --format '{{.Id}}')" = \
    "$(cat "$APPROVAL_DIR/network-id-before")"

docker volume inspect devsecops-terraform-data \
    --format '{{json .}}' |
    sha256sum |
    cmp -s - "$APPROVAL_DIR/volume-hash-before"

echo "Docker network preservation: VERIFIED"
echo "Persistent volume metadata: VERIFIED"

DB_CHECK='
import hashlib
import sqlite3
import sys
from pathlib import Path

uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"

with sqlite3.connect(uri, uri=True) as db:
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise SystemExit("Database integrity failure")

    digest = hashlib.sha256()

    for line in db.iterdump():
        digest.update(line.encode())
        digest.update(b"\n")

    print(digest.hexdigest())
'

BACKUP_HASH=$(python3 -c "$DB_CHECK" \
    "$BACKUP_DIR/students.db")

DEPLOYED_HASH=$(docker exec "$CONTAINER" \
    python -c "$DB_CHECK" /app/instance/students.db)

test "$BACKUP_HASH" = "$DEPLOYED_HASH"

echo "Database integrity: VERIFIED"
echo "Database content preservation: VERIFIED"

echo "=========================================="
echo "POST-DEPLOYMENT VERIFICATION PASSED"
echo "=========================================="

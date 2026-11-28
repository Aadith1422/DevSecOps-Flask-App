#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:?Missing Terraform data directory}"

test -d "$DATA_DIR"
test ! -L "$DATA_DIR"
test -O "$DATA_DIR"
test "$(stat -c '%a' "$DATA_DIR")" = "700"

cd "$DATA_DIR"

test -d providers
test -s terraform.tfstate
test ! -L terraform.tfstate

test -z "$(find providers -type l -print -quit)"

test -n "$(find providers -type f -print -quit)"

sha256sum terraform.tfstate \
    "$WORKSPACE/terraform/.terraform.lock.hcl"

find providers -type f -print0 |
    LC_ALL=C sort -z |
    xargs -0 -r sha256sum --

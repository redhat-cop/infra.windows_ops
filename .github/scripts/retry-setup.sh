#!/usr/bin/env bash
# Retry provisioning only. Never wrap role execution in this helper.
set -euo pipefail

for attempt in 1 2 3; do
    if "$@"; then
        exit 0
    else
        status=$?
    fi
    if (( attempt == 3 )); then
        exit "$status"
    fi
    echo "Setup command failed; retrying (attempt $attempt/3)" >&2
    sleep "$((attempt * 5))"
done

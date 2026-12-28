#!/usr/bin/env bash
set -euo pipefail

path="${1:?collections path is required}"
mkdir -p "$path"

# Install the pinned CI collection dependencies without replacing the local
# checkout. The separate CI requirements file keeps Galaxy-independent pins
# away from the AAP project-sync requirements, which must include the local
# collection entry.
ansible-galaxy collection install -r collections/ci-requirements.yml -p "$path" --no-deps

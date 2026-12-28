#!/usr/bin/env bash
set -euo pipefail

path="${1:?collections path is required}"
mkdir -p "$path"

# Install the pinned collection dependencies from collections/requirements.yml.
# The requirements file uses direct Git sources so CI remains usable when
# Ansible Galaxy is unavailable.
ansible-galaxy collection install -r collections/requirements.yml -p "$path" --no-deps

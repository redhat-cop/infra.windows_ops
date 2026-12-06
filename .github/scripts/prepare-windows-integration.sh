#!/usr/bin/env bash
set -euo pipefail

# Use WSL's native filesystem and the layout required by ansible-test.
collection_dir="$HOME/ansible_collections/infra/windows_ops"
mkdir -p "$(dirname "$collection_dir")"
cp -a ansible_collections/infra/windows_ops "$collection_dir"
python3 -m venv "$HOME/ansible-test-venv"
source "$HOME/ansible-test-venv/bin/activate"
python -m pip install --disable-pip-version-check 'ansible-core>=2.18,<2.19' pywinrm
ansible-galaxy collection install "$collection_dir"
export ANSIBLE_COLLECTIONS_PATH="$HOME:$HOME/.ansible/collections"

cd "$collection_dir"

# Fail if selection stops resolving to the intended test instead of passing empty.
target=windows_ops_test_windows_manage_file_create
mapfile -t selected < <(ansible-test windows-integration "$target" --list-targets)
[[ ${#selected[@]} -eq 1 && "${selected[0]}" == "$target" ]]

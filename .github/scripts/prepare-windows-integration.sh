#!/usr/bin/env bash
set -euo pipefail

# WSLENV translates GITHUB_WORKSPACE to a Linux path. Run from WSL's native
# filesystem so ansible-test can create its temporary collection tree normally.
collection_dir="$HOME/ansible_collections/infra/windows_ops"
mkdir -p "$(dirname "$collection_dir")"
cp -a "$GITHUB_WORKSPACE/ansible_collections/infra/windows_ops" "$collection_dir"
python3 -m venv "$HOME/ansible-test-venv"
source "$HOME/ansible-test-venv/bin/activate"
python -m pip install --disable-pip-version-check 'ansible-core>=2.22,<2.23' pywinrm
export ANSIBLE_COLLECTIONS_PATH="$HOME:$HOME/.ansible/collections"
cd "$collection_dir"
python - <<'PY'
import pathlib
import yaml

metadata = yaml.safe_load(pathlib.Path('galaxy.yml').read_text())
requirements = {'collections': [
    {'name': name, 'version': version}
    for name, version in metadata['dependencies'].items()
]}
pathlib.Path('/tmp/collection-requirements.yml').write_text(
    yaml.safe_dump(requirements))
PY
ansible-galaxy collection install -r /tmp/collection-requirements.yml -p "$HOME"

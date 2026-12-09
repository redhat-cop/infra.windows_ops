#!/usr/bin/env bash
set -euo pipefail

# WSLENV translates GITHUB_WORKSPACE to a Linux path. Run from WSL's native
# filesystem so ansible-test can create its temporary collection tree normally.
collection_dir="$HOME/ansible_collections/infra/windows_ops"
mkdir -p "$(dirname "$collection_dir")"
cp -a "$GITHUB_WORKSPACE/ansible_collections/infra/windows_ops" "$collection_dir"
cd "$collection_dir"
python3 .github/scripts/configure_windows_inventory.py
# Keep a conservative WSL userspace, while running Core 2.22
# on a supported interpreter independently of the distro's system Python.
python3 -m venv "$HOME/python-bootstrap"
"$HOME/python-bootstrap/bin/python" -m pip install --disable-pip-version-check 'uv>=0.9,<1'
"$HOME/python-bootstrap/bin/uv" python install 3.13
"$HOME/python-bootstrap/bin/uv" venv --python 3.13 --seed "$HOME/ansible-test-venv"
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
bash .github/scripts/retry-setup.sh \
    ansible-galaxy collection install -r /tmp/collection-requirements.yml -p "$HOME"

# Wait for the newly configured WinRM endpoint to be usable from WSL. This
# checks transport readiness only; role failures are never retried or suppressed.
for attempt in {1..10}; do
    if ansible windows -i "$PWD/tests/integration/inventory.winrm" \
        -m ansible.windows.win_ping -v; then
        exit 0
    fi
    echo "WinRM is not ready from WSL (attempt $attempt/10)" >&2
    sleep 3
done
echo 'WinRM transport did not become ready from the WSL controller' >&2
exit 1

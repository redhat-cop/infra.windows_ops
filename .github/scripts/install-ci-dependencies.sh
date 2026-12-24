#!/usr/bin/env bash
set -euo pipefail

path="${1:?collections path is required}"
mkdir -p "$path"

# Install the declared collection dependencies directly from their Git
# repositories. This keeps CI usable when Ansible Galaxy is unavailable and
# avoids dependency resolution through a remote Galaxy server.
while IFS= read -r spec; do
    [[ -z "$spec" || "$spec" == \#* ]] && continue
    ansible-galaxy collection install "$spec" -p "$path" --no-deps
done <<'SPECS'
git+https://github.com/ansible-collections/ansible.windows.git,3.6.0
git+https://github.com/ansible-collections/microsoft.iis.git,1.0.2
git+https://github.com/ansible-collections/community.windows.git,3.0.0
git+https://github.com/ansible-collections/microsoft.ad.git,1.12.1
git+https://github.com/ansible-collections/community.general.git,10.6.0
SPECS

#!/usr/bin/env bash
set -euo pipefail

controller_root="${CONTROLLER_ROOT:-$HOME}"
source "$controller_root/ansible-test-venv/bin/activate"
export ANSIBLE_COLLECTIONS_PATH="$HOME:$HOME/.ansible/collections"
export PYTHONIOENCODING=utf-8
cd "$controller_root/ansible_collections/infra/windows_ops"

collect_results() {
    mkdir -p "$GITHUB_WORKSPACE/integration-results"
    shopt -s nullglob
    results=(tests/output/junit/*.xml)
    if (( ${#results[@]} )); then
        cp "${results[@]}" "$GITHUB_WORKSPACE/integration-results/"
    fi
    rm -f tests/integration/inventory.winrm
}
trap collect_results EXIT

# Do not accept an empty or broadened selection as a successful integration run.
selected=$(ansible-test windows-integration "$TEST_TARGET" \
    --inventory "$PWD/tests/integration/inventory.winrm" \
    --python default --list-targets)
[[ "$selected" == "$TEST_TARGET" ]]

test_tags=all
if [[ "$TEST_TARGET" == windows_ops_test_windows_manage_stig ]]; then
    test_tags="all,stig_${WINDOWS_VERSION}_focused,stig_${WINDOWS_VERSION}_lockout,stig_feature_info"
    if [[ "$WINDOWS_VERSION" == 2025 ]]; then
        test_tags+=",stig_2025_assessment,stig_2025_runtime,stig_2025_allowed_alternative"
    fi
fi
ansible-test windows-integration "$TEST_TARGET" \
    --inventory "$PWD/tests/integration/inventory.winrm" \
    --python default --requirements --tags "$test_tags" --color -v

shopt -s nullglob
results=(tests/output/junit/*.xml)
if (( ${#results[@]} == 0 )); then
    echo 'No JUnit results were produced by the selected integration target' >&2
    exit 1
fi

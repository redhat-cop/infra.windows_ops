#!/usr/bin/env bash
set -euo pipefail

controller_root="${CONTROLLER_ROOT:-$HOME}"
source "$controller_root/ansible-test-venv/bin/activate"
export ANSIBLE_COLLECTIONS_PATH="$HOME:$HOME/.ansible/collections"
export PYTHONIOENCODING=utf-8
cd "$controller_root/ansible_collections/infra/windows_ops"

controller_resource_pid=
collect_results() {
    if [[ -n "$controller_resource_pid" ]]; then
        kill "$controller_resource_pid" 2>/dev/null || :
        wait "$controller_resource_pid" 2>/dev/null || :
        dmesg > "$GITHUB_WORKSPACE/controller-diagnostics/kernel.log" 2>&1 || :
        free -m > "$GITHUB_WORKSPACE/controller-diagnostics/final-memory.log" 2>&1 || :
    fi
    mkdir -p "$GITHUB_WORKSPACE/integration-results"
    shopt -s nullglob
    results=(tests/output/junit/*.xml)
    if (( ${#results[@]} )); then
        cp "${results[@]}" "$GITHUB_WORKSPACE/integration-results/"
    fi
    rm -f tests/integration/inventory.winrm
}
trap collect_results EXIT

# Retain controller evidence even when a worker dies before JUnit is written.
if [[ "$TEST_TARGET" == windows_ops_test_windows_manage_stig && "$WINDOWS_VERSION" == 2022 ]]; then
    mkdir -p "$GITHUB_WORKSPACE/controller-diagnostics"
    (
        while true; do
            date -u
            free -m
            ps -eo pid,comm,rss --sort=-rss | awk 'NR <= 8'
            sleep 30
        done
    ) > "$GITHUB_WORKSPACE/controller-diagnostics/memory-samples.log" 2>&1 &
    controller_resource_pid=$!
fi

# Do not accept an empty or broadened selection as a successful integration run.
selected=$(ansible-test windows-integration "$TEST_TARGET" \
    --inventory "$PWD/tests/integration/inventory.winrm" \
    --python default --list-targets)
[[ "$selected" == "$TEST_TARGET" ]]

test_tags=all
if [[ "$TEST_TARGET" == windows_ops_test_windows_manage_stig ]]; then
    test_tags="all,stig_${WINDOWS_VERSION}_focused,stig_${WINDOWS_VERSION}_lockout,stig_feature_info"
    if [[ "$WINDOWS_VERSION" == 2022 ]]; then
        # The complete 2022 suite already includes every focused/lockout case.
        test_tags=all,stig_feature_info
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

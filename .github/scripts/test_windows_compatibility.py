"""Check manifest completeness, OS-specific changes and shared consumers."""

import copy
from pathlib import Path
import tempfile
import unittest

import yaml

from integration_selection import select_targets
from windows_compatibility import (CONFIG_PATH, VERSIONS, load_compatibility,
                                   select_windows_versions, versions_for_path)


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.windows = ['stig', 'other']
        self.config = {
            'schema': 1,
            'targets': {'stig': list(VERSIONS), 'other': ['2022', '2025']},
            'path_rules': [
                {'paths': [f'roles/*/tasks/{version}/*',
                           f'roles/*/vars/*_{version}_*.yml',
                           f'tests/integration/targets/*/files/{version}/*'],
                 'versions': [version]} for version in VERSIONS]}
        for role in self.windows:
            self.write(f'roles/{role}/tasks/main.yml', '[]')
            self.write(f'tests/integration/targets/{role}/tasks/main.yml',
                       '- ansible.builtin.include_role:\n'
                       f'    name: infra.windows_ops.{role}\n')

    def write(self, filename, contents):
        path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)

    def load(self, config=None):
        self.write(CONFIG_PATH, yaml.safe_dump(
            self.config if config is None else config))
        return load_compatibility(self.root, self.windows)

    def select(self, files):
        plan = select_targets(self.root, self.windows, [], files)
        return select_windows_versions(self.root, self.windows, [], plan,
                                       self.load(), files)

    def test_os_specific_role_catalogue_and_fixture_select_only_that_os(self):
        for path in ('roles/stig/tasks/2022/account.yml',
                     'roles/stig/vars/stig_2022_v2r11.yml',
                     'tests/integration/targets/stig/files/2022/snapshot.ps1'):
            with self.subTest(path=path):
                self.assertEqual(self.select([path]), {'stig': ['2022']})

    def test_multiple_os_changes_are_unioned_per_target(self):
        self.assertEqual(self.select(['roles/stig/tasks/2022/a.yml',
                                      'roles/stig/tasks/2025/b.yml']),
                         {'stig': ['2022', '2025']})

    def test_separate_roles_do_not_broaden_each_others_os_selection(self):
        self.assertEqual(self.select(['roles/stig/tasks/2022/a.yml',
                                      'roles/other/tasks/2025/b.yml']),
                         {'stig': ['2022'], 'other': ['2025']})

    def test_shared_changes_keep_every_declared_consumer_os(self):
        self.assertEqual(self.select(['roles/stig/tasks/main.yml']),
                         {'stig': list(VERSIONS)})

    def test_scoped_shared_handlers_keep_only_their_actual_os_consumers(self):
        self.config['path_rules'].append({
            'paths': ['roles/stig/tasks/canonical/*'],
            'versions': ['2019', '2022']})
        self.assertEqual(self.select(['roles/stig/tasks/canonical/read.yml']),
                         {'stig': ['2019', '2022']})

    def test_indirect_consumers_retain_the_affected_os(self):
        self.write('roles/other/meta/main.yml',
                   'dependencies:\n  - role: stig\n')
        self.assertEqual(self.select(['roles/stig/tasks/2022/a.yml']),
                         {'stig': ['2022'], 'other': ['2022']})

    def test_fixture_consumers_retain_the_affected_os(self):
        self.write('tests/integration/targets/other/files/reference.py',
                   'fixture = "tests/integration/targets/stig/files/case"\n')
        self.assertEqual(self.select([
            'tests/integration/targets/stig/files/2022/snapshot.ps1']),
            {'stig': ['2022'], 'other': ['2022']})

    def test_daily_uses_declared_compatibility_without_a_diff(self):
        self.assertEqual(self.select(None), self.config['targets'])

    def test_docs_empty_and_ci_only_changes_do_not_select_content_tests(self):
        for files in ([], ['roles/stig/README.md'], [CONFIG_PATH]):
            with self.subTest(files=files):
                self.assertEqual(self.select(files), {})
        plan = select_targets(self.root, self.windows, [], [CONFIG_PATH])
        self.assertTrue(plan['preflight'])

    def test_2019_changes_are_not_substituted_with_hosted_os_versions(self):
        self.assertEqual(self.select(['roles/stig/tasks/2019/a.yml']),
                         {'stig': ['2019']})

    def test_incompatible_version_is_excluded_even_for_a_selected_target(self):
        self.config['targets']['stig'] = ['2022']
        self.assertEqual(self.select(['roles/stig/tasks/2025/a.yml']),
                         {'stig': []})

    def test_unmapped_executable_changes_keep_full_compatible_coverage(self):
        self.assertEqual(self.select(['plugins/module_utils/shared.py']),
                         self.config['targets'])

    def test_overlapping_path_rules_union_their_versions(self):
        rules = [{'paths': ['roles/*'], 'versions': ['2022']},
                 {'paths': ['roles/stig/*'], 'versions': ['2025']}]
        self.assertEqual(versions_for_path('roles/stig/tasks/a.yml', rules),
                         {'2022', '2025'})

    def test_missing_and_stale_target_declarations_fail_discovery(self):
        for name in ('missing', 'stale'):
            config = copy.deepcopy(self.config)
            if name == 'missing':
                del config['targets']['stig']
            else:
                config['targets']['removed'] = ['2022']
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, 'Update'):
                    self.load(config)

    def test_empty_unknown_duplicate_or_unquoted_versions_are_rejected(self):
        for versions in ([], ['2028'], ['2022', '2022'], [2022], '2022', None):
            config = copy.deepcopy(self.config)
            config['targets']['stig'] = versions
            with self.subTest(versions=versions):
                with self.assertRaisesRegex(ValueError, 'versions'):
                    self.load(config)

    def test_invalid_manifest_and_rules_are_rejected(self):
        for key, value in (('schema', 2), ('schema', True), ('schema', 1.0),
                           ('schema', '1'), ('targets', []),
                           ('path_rules', {}), ('path_rules', [{}]),
                           ('path_rules', [{'paths': ['../escape'],
                                            'versions': ['2022']}]),
                           ('path_rules', [{'paths': ['roles/*'],
                                            'versions': ['unknown']}])):
            config = copy.deepcopy(self.config)
            config[key] = value
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError):
                    self.load(config)

    def test_duplicate_target_names_fail_instead_of_overwriting_support(self):
        self.write(CONFIG_PATH, 'schema: 1\ntargets:\n'
                   '  stig: ["2022"]\n  stig: ["2025"]\npath_rules: []\n')
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            load_compatibility(self.root, self.windows)


class RepositoryMappingTests(unittest.TestCase):
    def test_version_paths_in_stig_and_cis_match_the_repository_contract(self):
        root = Path(__file__).resolve().parents[2]
        config = yaml.safe_load((root / CONFIG_PATH).read_text())
        rules = config['path_rules']
        for version in VERSIONS:
            for filename in (
                    f'roles/windows_manage_stig/tasks/{version}/policy.yml',
                    f'roles/windows_manage_stig/vars/stig_{version}_v1.yml',
                    f'roles/windows_manage_cis/tasks/{version}/main.yml',
                    f'roles/windows_manage_cis/vars/cis_{version}_v1.yml',
                    'tests/integration/targets/'
                    'windows_ops_test_windows_manage_stig/'
                    f'tasks/{version}/a.yml'):
                with self.subTest(filename=filename):
                    self.assertEqual(versions_for_path(filename, rules),
                                     {version})
        self.assertEqual(versions_for_path(
            'roles/windows_manage_stig/tasks/canonical/'
            'checks/account_policy.yml',
            rules), {'2019', '2022'})
        self.assertEqual(versions_for_path(
            'roles/windows_manage_stig/tasks/generate_report.yml', rules),
            set(VERSIONS))

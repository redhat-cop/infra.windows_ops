"""Exercise diff scope, dependency propagation and deliberate empty plans."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from integration_selection import changed_files, select_targets


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.windows = ['test_a', 'test_b', 'test_c']
        self.controller = ['catalog']
        for role in ('a', 'b', 'c'):
            self.write(f'roles/{role}/tasks/main.yml', '[]')
        for target, role in zip(self.windows, ('a', 'b', 'c')):
            self.write(f'tests/integration/targets/{target}/tasks/main.yml',
                       '- ansible.builtin.include_role:\n'
                       f'    name: infra.windows_ops.{role}\n')
        self.write('tests/integration/targets/catalog/tasks/main.yml',
                   '- ansible.builtin.include_role:\n    name: a\n')

    def write(self, filename, contents):
        path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)

    def select(self, files):
        return select_targets(self.root, self.windows, self.controller, files)

    def test_role_change_selects_its_windows_and_controller_tests(self):
        plan = self.select(['roles/a/tasks/main.yml'])
        self.assertEqual(plan['windows'], ['test_a'])
        self.assertEqual(plan['controller'], ['catalog'])
        self.assertFalse(plan['preflight'])

    def test_indirect_role_consumers_are_selected(self):
        self.write('roles/b/tasks/main.yml',
                   '- include_role:\n    name: a\n')
        self.write('roles/c/meta/main.yml', 'dependencies:\n  - role: b\n')
        self.assertEqual(self.select(['roles/a/defaults/main.yml'])['windows'],
                         self.windows)

    def test_changed_target_selects_fixture_consumers(self):
        self.write('tests/integration/targets/catalog/files/validate.py',
                   'fixture = "tests/integration/targets/test_c/files/case"\n')
        plan = self.select(['tests/integration/targets/test_c/files/case'])
        self.assertEqual(plan['windows'], ['test_c'])
        self.assertEqual(plan['controller'], ['catalog'])

    def test_controller_only_change_does_not_select_windows(self):
        plan = self.select([
            'tests/integration/targets/catalog/tasks/main.yml'])
        self.assertEqual(plan['windows'], [])
        self.assertEqual(plan['controller'], ['catalog'])
        self.assertFalse(plan['preflight'])

    def test_ci_only_change_selects_preflights_without_content_tests(self):
        for filename in ('.github/scripts/prepare-windows-integration.sh',
                         '.github/workflows/integration-daily.yml',
                         '.azure-pipelines/azure-pipelines.yml'):
            with self.subTest(filename=filename):
                plan = self.select([filename])
                self.assertTrue(plan['preflight'])
                self.assertEqual(plan['windows'], [])
                self.assertEqual(plan['controller'], [])

    def test_docs_or_empty_diff_selects_no_integration_jobs(self):
        for files in ([], ['README.md', 'roles/a/README.md',
                           'changelogs/fragments/fix.yml']):
            with self.subTest(files=files):
                plan = self.select(files)
                self.assertEqual(plan['windows'], [])
                self.assertEqual(plan['controller'], [])
                self.assertFalse(plan['preflight'])

    def test_shared_or_unmapped_changes_select_full_suite(self):
        for filename in ('galaxy.yml', 'meta/runtime.yml',
                         'tests/integration/requirements.txt',
                         'plugins/module_utils/shared.py', 'unknown.py',
                         'roles/deleted/tasks/main.yml',
                         'tests/integration/targets/deleted/tasks/main.yml'):
            with self.subTest(filename=filename):
                plan = self.select([filename])
                self.assertEqual(plan['windows'], self.windows)
                self.assertEqual(plan['controller'], self.controller)
                self.assertTrue(plan['preflight'])
                self.assertEqual(plan['scope'], 'full')

    def test_partially_mapped_changes_do_not_drop_unmapped_content(self):
        plan = self.select(['roles/a/tasks/main.yml',
                            'roles/deleted/tasks/main.yml'])
        self.assertEqual(plan['scope'], 'full')

    def test_markdown_fixtures_and_templates_are_content(self):
        for filename in ('roles/c/templates/readme.md',
                         'tests/integration/targets/test_c/files/example.md'):
            with self.subTest(filename=filename):
                self.assertEqual(self.select([filename])['windows'],
                                 ['test_c'])

    def test_target_name_prefix_does_not_create_a_dependency(self):
        self.write('tests/integration/targets/catalog/files/validate.py',
                   'fixture = "test_c_extra"\n')
        plan = self.select(['tests/integration/targets/test_c/tasks/main.yml'])
        self.assertEqual(plan['controller'], [])

    def test_dynamic_dependency_does_not_silently_drop_consumers(self):
        self.write('roles/b/tasks/main.yml',
                   '- include_role:\n    name: "{{ selected_role }}"\n')
        self.assertEqual(self.select(['roles/a/tasks/main.yml'])['scope'],
                         'full')

    def test_daily_run_selects_every_target_without_a_diff(self):
        plan = self.select(None)
        self.assertEqual(plan['windows'], self.windows)
        self.assertEqual(plan['controller'], self.controller)
        self.assertTrue(plan['preflight'])

    def test_malformed_discovery_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Malformed'):
            select_targets(self.root, ['bad target'], [], [])


class GitDiffTests(unittest.TestCase):
    def test_merge_base_and_move_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            def git(*args):
                return subprocess.check_output(
                    ['git', '-c', 'commit.gpgsign=false', '-c',
                     'core.hooksPath=/dev/null', *args], cwd=temporary,
                    stderr=subprocess.DEVNULL, text=True).strip()

            root = Path(temporary)
            git('init', '-b', 'main')
            git('config', 'user.name', 'CI regression')
            git('config', 'user.email', 'ci@example.test')
            (root / 'old name').write_text('fixture')
            git('add', '.')
            git('commit', '-m', 'base')
            git('checkout', '-b', 'feature')
            git('mv', 'old name', 'new\nname')
            git('commit', '-m', 'move')
            head = git('rev-parse', 'HEAD')
            git('checkout', 'main')
            (root / 'base-only').write_text('fixture')
            git('add', '.')
            git('commit', '-m', 'advance main')
            base = git('rev-parse', 'HEAD')
            self.assertEqual(set(changed_files(base, head, temporary)),
                             {'old name', 'new\nname'})

    def test_missing_or_invalid_revisions_fail_instead_of_skipping_tests(self):
        for base, head in (('', ''), ('main', 'a' * 40)):
            with self.subTest(base=base):
                with self.assertRaisesRegex(ValueError, 'commit SHAs'):
                    changed_files(base, head)

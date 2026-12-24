"""Select integration targets affected by a PR, including local consumers."""

from pathlib import Path
import re
import subprocess

import yaml


NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_-]*')
REVISION = re.compile(r'[0-9a-f]{40,64}')
CI_PATHS = ('.github/scripts/', '.azure-pipelines/',
            '.github/windows-integration.yml',
            '.github/workflows/integration',
            '.github/workflows/windows-integration-target.yml')


def changed_files(base, head, root='.'):
    """Use the PR merge-base diff; include both sides of moves/deletions."""
    if not REVISION.fullmatch(base) or not REVISION.fullmatch(head):
        raise ValueError('PR selection needs full base and head commit SHAs')
    output = subprocess.check_output([
        'git', 'diff', '--name-only', '--no-renames', '-z',
        f'{base}...{head}', '--',
    ], cwd=root)
    return output.decode().rstrip('\0').split('\0') if output else []


def galaxy_packaging_only(base, head, root='.'):
    """Return whether galaxy.yml changed only in packaging metadata."""
    try:
        base_text = subprocess.check_output(
            ['git', 'show', f'{base}:galaxy.yml'], cwd=root, text=True)
        head_text = subprocess.check_output(
            ['git', 'show', f'{head}:galaxy.yml'], cwd=root, text=True)
    except (subprocess.CalledProcessError, OSError):
        return False
    try:
        base_data = yaml.safe_load(base_text)
        head_data = yaml.safe_load(head_text)
    except yaml.YAMLError:
        return False
    if not isinstance(base_data, dict) or not isinstance(head_data, dict):
        return False
    if set(base_data) != set(head_data):
        return False
    return all(base_data[key] == head_data[key]
               for key in base_data if key != 'build_ignore')


def role_name(value):
    """Recognize static local role references; flag dynamic references."""
    if not isinstance(value, str):
        return None
    if '{{' in value or '{%' in value:
        return '*'
    if value.startswith('infra.windows_ops.'):
        return value.removeprefix('infra.windows_ops.')
    return value if '.' not in value else None


def yaml_roles(node):
    """Read includes, play roles and metadata without executing YAML."""
    found = set()
    if isinstance(node, list):
        for item in node:
            found.update(yaml_roles(item))
    elif isinstance(node, dict):
        for key, value in node.items():
            action = str(key).rsplit('.', maxsplit=1)[-1]
            if action in ('include_role', 'import_role'):
                name = role_name(value.get('name') if isinstance(value, dict)
                                 else value)
                if name:
                    found.add(name)
            if key in ('roles', 'dependencies') and isinstance(value, list):
                for item in value:
                    name = role_name(item.get('role', item.get('name'))
                                     if isinstance(item, dict) else item)
                    if name:
                        found.add(name)
            found.update(yaml_roles(value))
    return found


def alias_file_needs(directory):
    """Read explicit file dependencies declared by a target's aliases."""
    aliases = directory / 'aliases'
    if not aliases.is_file():
        return set()
    needs = set()
    for line in aliases.read_text().splitlines():
        if line.startswith('needs/file/'):
            needs.add(line.removeprefix('needs/file/'))
    return needs


def file_dependencies(target_root):
    """Map collection files to targets that explicitly need them."""
    dependencies = {}
    for directory in target_root.iterdir():
        if not directory.is_dir():
            continue
        for filename in alias_file_needs(directory):
            dependencies.setdefault(filename, set()).add(directory.name)
    return dependencies


def validate_file_dependencies(root, dependencies):
    """Reject stale needs/file declarations instead of skipping tests."""
    for filename in dependencies:
        if not (root / filename).is_file():
            raise ValueError('Missing needs/file dependency: ' + filename)


def references(directory, targets):
    """Find role and target consumers, including aliases and file fixtures."""
    roles, dependencies = set(), set()
    for path in directory.rglob('*'):
        if not path.is_file() or path.suffix.lower() in ('.md', '.rst'):
            continue
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        roles.update(re.findall(r'\binfra\.windows_ops\.([\w]+)', text))
        roles.update(re.findall(r'\brole[s]?/([\w]+)', text))
        dependencies.update(target for target in targets if re.search(
            rf'(?<![\w-]){re.escape(target)}(?![\w-])', text))
        if path.suffix in ('.yml', '.yaml'):
            roles.update(yaml_roles(yaml.safe_load(text)))
    return roles, dependencies


def consumers(changed, graph):
    """Include indirect consumers until the dependency set stops growing."""
    affected = set(changed)
    while True:
        updated = affected | {name for name, refs in graph.items()
                              if refs & affected}
        if updated == affected:
            return affected
        affected = updated


def documentation_only(path):
    """Keep Markdown test fixtures/templates in the affected selection."""
    parts = path.parts
    if parts[0] in ('docs', 'changelogs'):
        return True
    if parts[0] == 'roles':
        return ((len(parts) == 3 and path.name in ('README.md', 'README.rst'))
                or (len(parts) > 2 and parts[2] == 'docs'))
    if parts[0] == 'tests':
        return False
    return path.suffix.lower() in ('.md', '.rst') or path.name in (
        'LICENSE', 'COPYING')


def select_targets(root, windows, controller, files=None, packaging_only=None):
    """None selects everything; an empty diff selects nothing."""
    root = Path(root)
    packaging_only = set(packaging_only or ())
    available = set(windows) | set(controller)
    if any(not NAME.fullmatch(target) for target in available):
        raise ValueError('Malformed integration target discovery output')
    if files is None:
        return {'windows': sorted(windows), 'controller': sorted(controller),
                'preflight': bool(windows), 'scope': 'full',
                'reasons': ['Complete scheduled/manual suite'], 'files': []}

    role_changes, target_changes = set(), set()
    bootstrap, full = False, False
    reasons = []
    target_root = root / 'tests/integration/targets'
    dependencies = file_dependencies(target_root)
    validate_file_dependencies(root, dependencies)
    for filename in files:
        path = Path(filename)
        if documentation_only(path):
            continue
        if filename in packaging_only:
            reasons.append('Packaging-only change: ' + filename)
            continue
        parts = path.parts
        if len(parts) > 2 and parts[0] == 'roles':
            role_changes.add(parts[1])
        elif (len(parts) > 3 and
              parts[:3] == ('tests', 'integration', 'targets')):
            target_changes.add(parts[3])
        elif filename.startswith(CI_PATHS):
            bootstrap = True
        elif filename.startswith('.github/') or filename in (
                '.gitignore', '.yamllint', 'tox.ini'):
            continue
        else:
            mapped = dependencies.get(filename, set()) & available
            if mapped:
                target_changes.update(mapped)
                continue
            # Shared dependencies, plugins and integration configuration can
            # affect every target. Unknown executable changes fail closed.
            full = True
            reasons.append('Shared or unmapped change: ' + filename)

    if role_changes or target_changes:
        role_root = root / 'roles'
        role_graph = {}
        for directory in role_root.iterdir():
            if directory.is_dir():
                role_graph[directory.name] = references(directory, ())[0]
        target_root = root / 'tests/integration/targets'
        target_dirs = {path.name: path for path in target_root.iterdir()
                       if path.is_dir()}
        target_roles, target_graph = {}, {}
        for name, directory in target_dirs.items():
            target_roles[name], target_graph[name] = references(
                directory, target_dirs)
        if any('*' in refs for refs in (
                list(role_graph.values()) + list(target_roles.values()))):
            full = True
            reasons.append('Dynamic role dependency requires full selection')
        affected_roles = consumers(role_changes, role_graph)
        if any(not any(refs & consumers({role}, role_graph)
                       for refs in target_roles.values())
               for role in role_changes):
            full = True
            reasons.append('Changed role has no surviving mapped target')
        if any(not (consumers({target}, target_graph) & available)
               for target in target_changes):
            full = True
            reasons.append('Changed test fixture has no mapped consumer')
        target_changes.update(name for name, refs in target_roles.items()
                              if refs & affected_roles)
        selected = consumers(target_changes, target_graph) & available
        reasons.extend('Affected role: ' + name
                       for name in sorted(affected_roles))
    else:
        selected = set()
    if full:
        selected = available
    if bootstrap:
        reasons.append('CI changes require runner preflights')
    if not selected and not bootstrap:
        reasons.append('No integration targets affected')
    return {'windows': sorted(selected & set(windows)),
            'controller': sorted(selected & set(controller)),
            'preflight': bootstrap or (full and bool(windows)),
            'scope': 'full' if full else 'changed',
            'reasons': reasons, 'files': sorted(files)}

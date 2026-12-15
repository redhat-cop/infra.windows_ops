"""Declare target compatibility and narrow PR jobs by affected OS consumers."""

from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from integration_selection import NAME, documentation_only, select_targets


VERSIONS = ('2019', '2022', '2025')
CONFIG_PATH = '.github/windows-integration.yml'


class UniqueLoader(yaml.SafeLoader):
    """Reject duplicate target names instead of silently replacing support."""


def unique_mapping(loader, node):
    """Construct an unambiguous configuration mapping."""
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if key in result:
            raise ValueError('Duplicate Windows compatibility key: ' +
                             str(key))
        result[key] = loader.construct_object(value_node)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                             unique_mapping)


def validate_versions(versions):
    """Require explicit, nonempty version lists with no unknown values."""
    if (not isinstance(versions, list) or not versions
            or any(not isinstance(v, str) or v not in VERSIONS
                   for v in versions)
            or len(versions) != len(set(versions))):
        raise ValueError('Expected unique Windows versions from ' +
                         ', '.join(VERSIONS))


def load_compatibility(root, discovered):
    """Validate every target, including deliberately unselected ones."""
    config = yaml.load((Path(root) / CONFIG_PATH).read_text(),
                       Loader=UniqueLoader)
    if (not isinstance(config, dict)
            or set(config) != {'schema', 'targets', 'path_rules'}
            or not isinstance(config['schema'], int)
            or isinstance(config['schema'], bool) or config['schema'] != 1):
        raise ValueError('Invalid Windows compatibility manifest schema')
    targets = config['targets']
    if not isinstance(targets, dict):
        raise ValueError('Windows compatibility targets must be a mapping')
    for target, versions in targets.items():
        if not isinstance(target, str) or not NAME.fullmatch(target):
            raise ValueError('Invalid Windows compatibility target')
        validate_versions(versions)
    missing = set(discovered) - set(targets)
    stale = set(targets) - set(discovered)
    if missing or stale:
        raise ValueError(f'Update {CONFIG_PATH}: unmapped targets '
                         f'{sorted(missing)}; removed targets {sorted(stale)}')
    if not isinstance(config['path_rules'], list):
        raise ValueError('Windows path_rules must be a list')
    for rule in config['path_rules']:
        if (not isinstance(rule, dict)
                or set(rule) != {'paths', 'versions'}):
            raise ValueError('Invalid Windows path rule')
        validate_versions(rule['versions'])
        paths = rule['paths']
        if (not isinstance(paths, list) or not paths
                or any(not isinstance(p, str) or not p
                       or p.startswith('/') or '..' in p.split('/')
                       or '\\' in p for p in paths)):
            raise ValueError('Windows path rules need relative POSIX patterns')
    return config


def versions_for_path(filename, rules):
    """Narrow explicit version paths; retain support for shared files."""
    matched = {version for rule in rules
               if any(fnmatchcase(filename, pattern)
                      for pattern in rule['paths'])
               for version in rule['versions']}
    return matched or set(VERSIONS)


def select_windows_versions(root, windows, controller, selection, config,
                            files=None):
    """Propagate each OS's diff through the role/target consumer graph."""
    supported = config['targets']
    if files is None:
        return {target: list(supported[target])
                for target in selection['windows']}
    affected = {target: [] for target in selection['windows']}
    for version in VERSIONS:
        scoped_files = [filename for filename in files
                        if not documentation_only(Path(filename))
                        and version in versions_for_path(
                            filename, config['path_rules'])]
        if not scoped_files:
            continue
        plan = select_targets(root, windows, controller, scoped_files)
        for target in plan['windows']:
            if target in affected and version in supported[target]:
                affected[target].append(version)
    return affected

"""Protect the active connection when configuring WinRM firewall rules."""

from pathlib import Path
import unittest

from ansible.template import Templar, trust_as_template
import yaml


ROOT = Path(__file__).resolve().parents[2]
TASKS = yaml.safe_load((ROOT / 'roles/windows_manage_winrm/tasks/enable.yml')
                       .read_text())


class ConnectionGuardTests(unittest.TestCase):
    def would_block(self, port, variables):
        task = next(task for task in TASKS
                    if task['name'] == 'Block firewall WinRM '
                    + ('HTTP' if port == 5985 else 'HTTPS') + ' port')
        templar = Templar(variables=dict(
            windows_manage_winrm_http_block=True,
            windows_manage_winrm_https_enable=False, **variables))
        return all(templar.evaluate_conditional(trust_as_template(condition))
                   for condition in task['when'])

    def test_generic_inventory_port_is_protected(self):
        for connection in ('winrm', 'psrp', 'ansible.builtin.winrm',
                           'ansible.builtin.psrp'):
            for port in (5985, 5986):
                with self.subTest(connection=connection, port=port):
                    self.assertFalse(self.would_block(port, {
                        'ansible_connection': connection, 'ansible_port': port,
                    }))

    def test_specific_port_overrides_generic_port(self):
        for connection in ('winrm', 'psrp'):
            for port, other in ((5985, 5986), (5986, 5985)):
                variables = {'ansible_connection': connection,
                             'ansible_port': other,
                             f'ansible_{connection}_port': port}
                with self.subTest(variables=variables):
                    self.assertFalse(self.would_block(port, variables))
                    self.assertTrue(self.would_block(other, variables))

    def test_default_https_and_psrp_http_ports_are_protected(self):
        for connection in ('winrm', 'psrp'):
            with self.subTest(connection=connection):
                self.assertFalse(self.would_block(5986, {
                    'ansible_connection': connection,
                }))
        self.assertFalse(self.would_block(5985, {
            'ansible_connection': 'psrp', 'ansible_psrp_protocol': 'http',
        }))

    def test_other_transports_can_configure_both_firewall_rules(self):
        for port in (5985, 5986):
            with self.subTest(port=port):
                self.assertTrue(self.would_block(port, {
                    'ansible_connection': 'ssh', 'ansible_port': 22,
                }))

"""Regressions for WSL 2 host selection and safe inventory rewriting."""

import tempfile
import unittest

from ansible.inventory.manager import InventoryManager
from ansible.parsing.dataloader import DataLoader

from configure_windows_inventory import configure_inventory, windows_host


KERNEL = '6.6.87.2-microsoft-standard-WSL2'
HEADER = 'Iface Destination Gateway Flags RefCnt Use Metric Mask\n'
ROUTE = 'eth0 00000000 01001FAC 0003 0 0 0 00000000\n'


class InventoryTests(unittest.TestCase):
    def test_selects_windows_nat_host_instead_of_linux_loopback(self):
        self.assertEqual(windows_host(KERNEL, HEADER + ROUTE), '172.31.0.1')

    def test_rejects_wsl1_kernel(self):
        with self.assertRaisesRegex(RuntimeError, 'requires WSL 2'):
            windows_host('4.4.0-20348-Microsoft', HEADER + ROUTE)

    def test_rejects_missing_public_or_inactive_gateway(self):
        for routes in (HEADER, HEADER + ROUTE.replace('01001FAC', '08080808'),
                       HEADER + ROUTE.replace('0003', '0000')):
            with self.subTest(routes=routes):
                with self.assertRaisesRegex(RuntimeError, 'NAT gateway'):
                    windows_host(KERNEL, routes)

    def test_keeps_authentication_and_other_groups(self):
        original = ('[windows]\nci ansible_host=127.0.0.1\n\n[windows:vars]\n'
                    'ansible_user=ansible_test\nansible_password=fixture\n'
                    'ansible_winrm_transport=ntlm\n'
                    'windows_manage_accounts_test_password=test-fixture\n')
        self.assertEqual(configure_inventory(original, '172.31.0.1'),
                         original.replace('127.0.0.1', '172.31.0.1'))

    def test_rejects_missing_or_duplicate_placeholder(self):
        for contents in ('ci ansible_host=other-host\n',
                         'ci ansible_host=127.0.0.1\n' * 2):
            with self.subTest(contents=contents):
                with self.assertRaisesRegex(RuntimeError, 'one CI inventory'):
                    configure_inventory(contents, '172.31.0.1')

    def test_preserves_typed_dns_fixtures_in_real_inventory_parser(self):
        original = ('[windows]\nci ansible_host=127.0.0.1 '
                    'windows_manage_dns_client_test_adapter=\'"Ethernet 0"\' '
                    'windows_manage_dns_client_test_dns_a=\'["168.63.129.16",'
                    '"8.8.8.8"]\'\n')
        with tempfile.NamedTemporaryFile(mode='w', suffix='.ini') as source:
            source.write(configure_inventory(original, '172.31.0.1'))
            source.flush()
            inventory = InventoryManager(loader=DataLoader(),
                                         sources=[source.name])
            variables = inventory.get_host('ci').get_vars()
        self.assertEqual(variables['ansible_host'], '172.31.0.1')
        self.assertEqual(variables['windows_manage_dns_client_test_adapter'],
                         'Ethernet 0')
        self.assertEqual(variables['windows_manage_dns_client_test_dns_a'],
                         ['168.63.129.16', '8.8.8.8'])

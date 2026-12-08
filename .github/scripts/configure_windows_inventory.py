"""Connect a WSL 2 controller to its Windows host, never Linux loopback."""

import ipaddress
from pathlib import Path
import platform
import re
import socket
import struct


def windows_host(kernel, routes):
    """Read the Windows NAT gateway from Linux's little-endian route table."""
    if ('microsoft-standard' not in kernel.lower()
            and 'wsl2' not in kernel.lower()):
        raise RuntimeError('The integration controller requires WSL 2')
    for line in routes.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[1] != '00000000':
            continue
        if int(fields[3], 16) & 3 != 3:
            continue
        host = socket.inet_ntoa(struct.pack('<I', int(fields[2], 16)))
        address = ipaddress.IPv4Address(host)
        if address.is_private and not address.is_loopback and int(address):
            return host
    raise RuntimeError('No private Windows NAT gateway was found')


def configure_inventory(contents, host):
    """Replace the generated host placeholder without changing credentials."""
    updated, count = re.subn(r'(?m)^ci ansible_host=127\.0\.0\.1(?=\s|$)',
                             f'ci ansible_host={host}', contents)
    if count != 1:
        raise RuntimeError('Expected one CI inventory host placeholder')
    return updated


if __name__ == '__main__':
    gateway = windows_host(platform.release(),
                           Path('/proc/net/route').read_text())
    inventory = Path('tests/integration/inventory.winrm')
    inventory.write_text(configure_inventory(inventory.read_text(), gateway))
    print(f'Windows WinRM endpoint: {gateway} (WSL 2 NAT host)')

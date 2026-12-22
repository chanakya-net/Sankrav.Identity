"""Let the live Container Apps reach the Identity Dev database, adding many firewall rules at once.

  database_firewall.py   add a rule for every outbound address of the apps and jobs that has none yet

OpenTofu adds these rules one at a time, about a minute each. Azure accepts many at once, so this adds them directly and then writes
a temporary import file, so that OpenTofu tracks them. Running it again only adds what is missing. It never removes a rule.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import sys

from azure_release import GROUP, SERVER, ReleaseError, az

IMPORT_FILE = Path(__file__).resolve().parents[2] / 'infra/azure/envs/dev/firewall-import.tf'
AT_ONCE = 20
PASSES = 4
RULE = ('postgres', 'flexible-server', 'firewall-rule')
IMPORT_BLOCK = '''# Temporary. Written by scripts/ops/database_firewall.py. Delete it after "tofu apply".
import {{
  for_each = setintersection(var.container_apps_outbound_ips, {addresses})
  to       = module.database.azurerm_postgresql_flexible_server_firewall_rule.allowed[each.value]
  id       = "{server}/firewallRules/allow-${{replace(each.value, ".", "-")}}"
}}
'''


def outbound_addresses():
    """Every address that Azure reports for the apps and jobs, in numeric order."""
    query = '[].properties.outboundIpAddresses[]'
    apps = az('containerapp', 'list', '-g', GROUP, '--query', query)
    jobs = az('containerapp', 'job', 'list', '-g', GROUP, '--query', query)
    if not apps or not jobs:
        raise ReleaseError('Azure reported no outbound addresses for the apps or the jobs. Create them first.')
    return sorted({*apps, *jobs}, key=ipaddress.IPv4Address)


def allowed_addresses():
    query = '[?startIpAddress==endIpAddress].startIpAddress'
    return set(az(*RULE, 'list', '-g', GROUP, '--server-name', SERVER, '--query', query))


def allow(address):
    name = f'allow-{address.replace(".", "-")}'
    try:
        az(*RULE, 'create', '-g', GROUP, '--server-name', SERVER, '--name', name,
           '--start-ip-address', address, '--end-ip-address', address)
    except ReleaseError as error:
        print(f'{address}: {error}', flush=True)
    else:
        print(f'{address}: added', flush=True)


def allow_all(addresses):
    """Add the missing rules, trying again for any that Azure turned down."""
    for _ in range(PASSES):
        allowed = allowed_addresses()
        missing = [address for address in addresses if address not in allowed]
        if not missing:
            return
        print(f'Adding {len(missing)} of {len(addresses)} addresses, {AT_ONCE} at a time.', flush=True)
        with ThreadPoolExecutor(AT_ONCE) as pool:
            list(pool.map(allow, missing))
    left = len(set(addresses) - allowed_addresses())
    if left:
        raise ReleaseError(f'{left} addresses are still missing. Run this again.')


def main():
    try:
        addresses = outbound_addresses()
        allow_all(addresses)
        server = az('postgres', 'flexible-server', 'show', '-g', GROUP, '-n', SERVER, '--query', 'id')
    except ReleaseError as error:
        print(error, file=sys.stderr)
        return 1
    listed = json.dumps(addresses)
    IMPORT_FILE.write_text(IMPORT_BLOCK.format(addresses=listed, server=server))
    print(f'All {len(addresses)} addresses can reach the database. Put this line in terraform.tfvars:\n')
    print(f'container_apps_outbound_ips = {listed}\n')
    print(f'Then run "tofu apply" in {IMPORT_FILE.parent}. It should only import. Delete {IMPORT_FILE.name} afterwards.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

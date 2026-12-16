"""Identify the supported OpenNebula guest without sourcing provider metadata."""
import configparser
import ipaddress
import json
from pathlib import Path
import re
import stat
import subprocess
import sys


HOOKS = ('/etc/one-context.d/loc-11-familytraffic-dns', '/etc/one-context.d/net-16-familytraffic-dns')
DROPIN = '/etc/systemd/resolved.conf.d/99-familytraffic.conf'
NETPLAN = '/etc/netplan/50-one-context.yaml'
SERVICES = ('one-context-local', 'one-context-online', 'one-context',
            'systemd-networkd', 'systemd-resolved', 'NetworkManager')
SELECTED = r'(?:SET_HOSTNAME|(?:ETH[0-9]+_)?(?:DNS|SEARCH_DOMAIN)|ETH[0-9]+_(?:IP6_)?METHOD)'


class Conflict(ValueError):
    """Only these fixed diagnostics may reach the operator."""


def require(condition, message):
    if not condition:
        raise Conflict(message)


def suffix(fqdn):
    labels = fqdn.split('.')
    require(len(fqdn) <= 253 and len(labels) >= 3 and all(
        re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
        for label in labels), 'Invalid assigned hostname')
    return fqdn.split('.', 1)[1]


def context(text: str):
    fields = {}
    # Consume each complete record. Never resume inside an unsupported script.
    record = re.compile(r"""(?:[ \t]*(?:#[^\n]*)?|([A-Za-z0-9_]+)=(?:'[^']*'|"(?:[^"$\x60\\]|\\.)*"))$""", re.M)
    position = 0
    while position < len(text):
        entry = record.match(text, position)
        require(entry, 'Unsupported context record')
        position = entry.end() + 1
        if not entry[1] or not re.fullmatch(SELECTED, entry[1]):
            continue
        match = re.fullmatch(rf"""({SELECTED})=(['"])([a-zA-Z0-9.: \t-]*)\2""", entry.group())
        require(match, 'Expected a literal context assignment')
        key, _, value = match.groups()
        require(key not in fields, 'Duplicate context field')
        fields[key] = value
        if key.endswith('SEARCH_DOMAIN'):
            require(not value, 'Unexpected provider search domains')
        if key.endswith('_METHOD'):
            require(value in ('', 'static') or (key.endswith('_IP6_METHOD') and value == 'disable'),
                    'Expected static provider interfaces')
    fqdn = fields.get('SET_HOSTNAME', '')
    suffix(fqdn)
    # one-context emits global DNS first, then ETH*_DNS in C sort order.
    servers = tuple(address for key in sorted(fields) if key.endswith('DNS')
                    for address in fields[key].split())
    require(servers, 'Missing provider nameservers')
    for address in servers:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise Conflict('Invalid provider nameserver') from None
        require(not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or '%' in address),
                'Unexpected provider nameserver')
    return fqdn, servers


def run(*command):
    try:
        return subprocess.run(command, env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'},
                              capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, UnicodeError, subprocess.CalledProcessError):
        raise Conflict(f'Cannot inspect {command[0]} state') from None


def trusted(path, executable=False):
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe system directory')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == 0 and not info.st_mode & 0o022, 'Unsafe system file')
    if executable:
        require(info.st_mode & 0o100, 'Inactive provider writer')
    return info


def read(name):
    path = Path(name)
    trusted(path)
    return path.read_text(encoding='utf-8')


def guest():
    release = read('/usr/lib/os-release').splitlines()
    require('ID=ubuntu' in release and 'VERSION_ID="24.04"' in release, 'Expected Ubuntu 24.04')
    require(run('dpkg-query', '-W', '-f=${Status} ${Version}', 'one-context') == 'install ok installed 6.10.0-1',
            'Expected installed one-context 6.10.0-1')
    require(run('systemctl', 'is-active', *SERVICES).splitlines() == ['active'] * len(SERVICES),
            'Inactive provider or network service')
    for writer in ('loc-10-network', 'net-15-hostname'):
        trusted(Path('/etc/one-context.d') / writer, executable=True)

    stages = [context(read('/run/one-context/context.sh.' + stage)) for stage in ('local', 'online', 'network')]
    require(stages[0] == stages[1] == stages[2], 'Provider context stages disagree')
    fqdn, servers = stages[0]
    short = fqdn.split('.')[0]
    require(run('hostname') == short, 'Current hostname differs from provider assignment')
    aliases = {short.lower(), fqdn.lower()}
    found = set()
    for line in read('/etc/hosts').splitlines():
        fields = line.partition('#')[0].lower().split()
        matching = aliases.intersection(fields[1:])
        if matching:
            require(ipaddress.ip_address(fields[0]).is_loopback, 'Non-loopback hostname alias')
            found.update(matching)
    require(found == aliases, 'Missing loopback hostname aliases')
    return fqdn, servers


def profiles():
    plan = read(NETPLAN)
    header = '# Generated by one-context\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n'
    require(plan.startswith(header), 'Expected the provider networkd profile')
    for folder in ('/etc/netplan', '/run/netplan', '/usr/lib/netplan'):
        try:
            for path in Path(folder).iterdir():
                require(path.suffix != '.yaml' or str(path) == NETPLAN, 'Competing Netplan profile')
        except FileNotFoundError:
            pass
    # Match the static subset emitted by the package's netcfg-netplan writer.
    links = {}
    for line in plan[len(header):].splitlines():
        device = re.fullmatch(r'    ([a-zA-Z0-9_][a-zA-Z0-9_.-]*):', line)
        if device:
            name = device[1]
            require(name not in links, 'Duplicate Netplan interface')
            links[name] = set()
        elif links and re.fullmatch(r'        - [a-fA-F0-9.:]+/[0-9]+', line):
            links[name].add(str(ipaddress.ip_interface(line.split()[-1])))
        else:
            require(links and re.fullmatch(
                r'      (?:addresses:|routes:|mtu: [0-9]+|accept-ra: false|link-local: \[\])'
                r'|        - to: "[a-fA-F0-9.:/]+"|          (?:via: "?[a-fA-F0-9.:]+"?|metric: [0-9]+|scope: link)',
                line), 'Unexpected Netplan settings')
    require(links and all(links.values()), 'Missing static Netplan links')
    return links


def networkd(links):
    data = json.loads(run('networkctl', 'list', '--json=short'))
    require(isinstance(data, dict) and isinstance(data.get('Interfaces'), list),
            'Missing networkd interface state')
    seen = set()
    for state in data['Interfaces']:
        require(isinstance(state, dict) and isinstance(state.get('Name'), str), 'Malformed networkd link')
        name = state['Name']
        require(name not in seen, 'Duplicate networkd link')
        seen.add(name)
        require(not any(state.get(field) for field in ('DNS', 'SearchDomains', 'RouteDomains')),
                'Unexpected networkd DNS or domains')
        if name not in links:
            require(state.get('AdministrativeState') == 'unmanaged' and not state.get('NetworkFile'),
                    'Unexpected networkd interface owner')
            continue
        profile = f'/run/systemd/network/10-netplan-{name}.network'
        require(state.get('NetworkFile') == profile and state.get('AdministrativeState') == 'configured'
                and not state.get('NetworkFileDropins'), 'Unexpected networkd link owner')
        settings = read(profile).splitlines()
        require(f'Name={name}' in settings and
                {line[8:] for line in settings if line.startswith('Address=')} == links[name] and
                not any(re.match(r'\s*(DNS|Domains|DHCP|UseDNS)', line) for line in settings),
                'Conflicting networkd profile')
        configured = set()
        require(isinstance(state.get('Addresses'), list), 'Missing networkd addresses')
        for address in state['Addresses']:
            require(isinstance(address, dict) and address.get('ConfigSource') in ('static', 'foreign', 'NDisc'),
                    'Unexpected networkd address source')
            if address['ConfigSource'] == 'static':
                require(address.get('ConfigState') == 'configured' and isinstance(address.get('Address'), list)
                        and all(type(octet) is int for octet in address['Address']), 'Invalid static address')
                ip = ipaddress.ip_address(bytes(address['Address']))
                configured.add(f"{ip}/{address.get('PrefixLength')}")
        require(configured == links[name], 'Static networkd addresses differ from Netplan')
    require(links.keys() <= seen, 'Missing networkd links')


def network():
    links = profiles()
    nm = configparser.ConfigParser(interpolation=None)
    nm.read_string(run('NetworkManager', '--print-config'))
    require(nm.get('main', 'dns', fallback=None) == 'none' and
            nm.get('keyfile', 'unmanaged-devices', fallback=None) == '*',
            'Unexpected NetworkManager policy')
    devices = run('nmcli', '-t', '-f', 'DEVICE,TYPE,STATE', 'device', 'status').splitlines()
    require(all(line.endswith(':unmanaged') for line in devices) and
            links.keys() <= {line.split(':')[0] for line in devices}, 'Unexpected NetworkManager device owner')
    networking = run('systemctl', 'show', '-p', 'ActiveState', '--value', 'networking')
    if networking == 'active':
        require(run('ifquery', '--no-mappings', '--list') == 'lo' and
                run('ifquery', '--no-mappings', '--state') == 'lo=lo', 'Conflicting ifupdown interfaces')
    else:
        require(networking == 'inactive', 'Uncertain ifupdown ownership')
    networkd(links)
    return links.keys()


def global_values(field, links):
    lines = run('resolvectl', field).splitlines()
    require(lines and lines[0].startswith('Global:'), 'Missing global resolver state')
    seen = set()
    for line in lines[1:]:
        match = re.fullmatch(r'Link [0-9]+ \(([^)]+)\):\s*', line)
        require(match, 'Unexpected per-link DNS or domains')
        seen.add(match[1])
    require(links <= seen, 'Missing resolver links')
    return tuple(lines[0][7:].split())


def listeners():
    expected = {(proto, addr) for proto in ('tcp', 'udp') for addr in ('127.0.0.53', '127.0.0.54')}
    for line in run('ss', '-H', '-luntp', 'sport = :53').splitlines():
        fields = line.split(maxsplit=6)
        require(len(fields) == 7 and re.fullmatch(r'users:\(\("systemd-resolve",pid=\d+,fd=\d+\)\)', fields[6]),
                'Unexpected DNS listener owner')
        key = fields[0], fields[4].removesuffix(':53').removesuffix('%lo')
        require(key in expected, 'Unexpected DNS listener')
        expected.remove(key)
    require(not expected, 'Missing resolved stub listener')


def owner(managed: bool) -> str:
    require(not managed, 'Cannot verify a saved installation')
    fqdn, servers = guest()
    domain = suffix(fqdn)
    links = network()
    for path in (*HOOKS, DROPIN, '/etc/unbound/familytraffic.conf', '/etc/familytraffic-dns.nft',
                 '/etc/systemd/system/familytraffic-unbound.service',
                 '/etc/systemd/system/familytraffic-dns-guard.service',
                 '/etc/systemd/system/docker.service.d/99-familytraffic-dns.conf'):
        try:
            trusted(Path(path))
        except FileNotFoundError:
            continue
        raise Conflict('Existing managed DNS file or hook')
    settings = run('systemd-analyze', 'cat-config', 'systemd/resolved.conf')
    require([line.strip() for line in settings.splitlines() if line.strip() and not line.strip().startswith(('#', ';'))]
            == ['[Resolve]'], 'Unexpected resolved configuration')
    resolver = [line.split() for line in read('/etc/resolv.conf').splitlines() if line.strip()]
    require(resolver == [['nameserver', ip] for ip in servers] + [['domain', domain]],
            'Resolver file differs from provider assignment')
    require(global_values('dns', links) == servers, 'Unexpected global resolver servers')
    require(global_values('domain', links) in ((), (domain,)), 'Unexpected global resolver domain')
    listeners()
    return 'opennebula:' + fqdn


def main(args):
    try:
        require(args in (['owner', '0'], ['owner', '1']), 'Expected owner 0 or 1')
        print(owner(args[1] == '1'))
        return 0
    except (ValueError, OSError, configparser.Error) as error:
        reason = str(error) if isinstance(error, Conflict) else 'Missing or malformed system evidence'
        print(f'OpenNebula DNS conflict: {reason}. Check resolvectl dns, resolvectl domain and networkctl status.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

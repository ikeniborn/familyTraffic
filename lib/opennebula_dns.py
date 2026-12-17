"""Validate OpenNebula ownership and render the guest's managed resolver."""
import configparser
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

if __package__:
    from .deployment_snapshot import DNS_GUARD_FILES, DNS_OPENNEBULA_HOOKS as HOOKS
    from .managed_dns import HEADER, read_config, render_services, valid_domain
else:
    from deployment_snapshot import DNS_GUARD_FILES, DNS_OPENNEBULA_HOOKS as HOOKS
    from managed_dns import HEADER, read_config, render_services, valid_domain


DROPIN = '/etc/systemd/resolved.conf.d/99-familytraffic.conf'
UNBOUND = '/etc/unbound/familytraffic.conf'
SERVICES_CONFIG = render_services(opennebula=True)
SERVICE_FILES = {
    '/etc/familytraffic-dns.nft': (SERVICES_CONFIG['guard'], 0o600),
    '/etc/systemd/system/familytraffic-dns-guard.service': (SERVICES_CONFIG['guard-unit'], 0o644),
    '/etc/systemd/system/familytraffic-unbound.service': (SERVICES_CONFIG['unbound-unit'], 0o644),
    '/etc/systemd/system/docker.service.d/99-familytraffic-dns.conf': (SERVICES_CONFIG['docker-dropin'], 0o644),
}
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
    require(valid_domain(fqdn, min_labels=3), 'Invalid assigned hostname')
    return fqdn.split('.', 1)[1]


def render_hook(fqdn):
    domain = suffix(fqdn)
    return rf"""#!/bin/bash -p
PATH=/usr/bin:/bin
export LC_ALL=C
resolver=/etc/resolv.conf
directory=${{resolver%/*}}

conflict() {{
    echo 'OpenNebula DNS conflict. Check the hostname, network settings and resolver file.' >&2
    exit 1
}}

[[ $SET_HOSTNAME == '{fqdn}' && -z $SEARCH_DOMAIN ]] || conflict
for key in "${{!ETH@}}"; do
    value=${{!key}}
    if [[ $key =~ ^ETH[0-9]+_SEARCH_DOMAIN$ ]]; then
        [[ -z $value ]] || conflict
    elif [[ $key =~ ^ETH[0-9]+_METHOD$ ]]; then
        [[ -z $value || $value == static ]] || conflict
    elif [[ $key =~ ^ETH[0-9]+_IP6_METHOD$ ]]; then
        [[ -z $value || $value == static || $value == disable ]] || conflict
    fi
done

[[ -d $directory && -O $directory && ! -L $directory ]] || conflict
[[ $(stat -c '%a' "$directory") == 7[0145][0145] ]] || conflict
[[ -f $resolver && -O $resolver && ! -L $resolver ]] || conflict
[[ $(stat -c '%a:%h' "$resolver") == [46][04][04]:1 ]] || conflict
awk '$1 == "search" || ($1 == "domain" && (++n > 1 || NF != 2 || $2 != "{domain}")) {{exit 1}}' "$resolver" || conflict

temporary=$(mktemp "$directory/.familytraffic-resolver.XXXXXX") || exit 1
trap 'rm -f -- "$temporary"' EXIT
trap 'exit 1' HUP INT TERM
printf 'nameserver 127.0.0.1\ndomain %s\n' '{domain}' >"$temporary" || exit 1
chmod 644 "$temporary" && mv -fT "$temporary" "$resolver"
"""


def provider_files(fqdn):
    domain = suffix(fqdn)
    hook = render_hook(fqdn)
    resolved = f"""[Resolve]
DNS=
DNS=127.0.0.2
FallbackDNS=
Domains=
Domains=~. {domain}
DNSStubListenerExtra=127.0.0.1
ResolveUnicastSingleLabel=no
LLMNR=no
MulticastDNS=no
Cache=no
"""
    return {
        DROPIN: (resolved, 0o644),
        '/etc/resolv.conf': (f'nameserver 127.0.0.1\ndomain {domain}\n', 0o644),
        **{path: (hook, 0o755) for path in HOOKS},
    }


def render(fqdn, stage):
    info = stage.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
            'Unsafe staging directory')
    for path, (content, mode) in provider_files(fqdn).items():
        name = 'resolved.conf' if path == DROPIN else Path(path).name
        with (stage / name).open('xb') as output:
            output.write(content.encode())
            os.fchmod(output.fileno(), mode)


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


def service_pid(unit):
    pid = run('systemctl', 'show', '-p', 'MainPID', '--value', unit)
    require(re.fullmatch(r'[1-9][0-9]*', pid), 'Missing active DNS service process')
    return pid


def listeners(managed):
    stub = ('systemd-resolve', service_pid('systemd-resolved'))
    owners = {'127.0.0.53': stub, '127.0.0.54': stub}
    if managed:
        owners['127.0.0.1'] = stub
        owners['127.0.0.2'] = ('unbound', service_pid('familytraffic-unbound'))
    expected = {(proto, state, addr): owner for proto, state in (('tcp', 'LISTEN'), ('udp', 'UNCONN'))
                for addr, owner in owners.items()}
    for line in run('ss', '-H', '-luntp', 'sport = :53').splitlines():
        fields = line.strip().split(maxsplit=6)
        require(len(fields) == 7 and fields[4].endswith(':53'), 'Malformed DNS listener')
        key = fields[0], fields[1], fields[4].removesuffix(':53').removesuffix('%lo')
        process = re.fullmatch(r'users:\(\("([^"]+)",pid=([0-9]+),fd=[0-9]+\)\)', fields[6])
        require(process and process.groups() == expected.pop(key, None), 'Unexpected DNS listener or owner')
    require(not expected, 'Missing local DNS listener')


def check_managed(fqdn):
    files = provider_files(fqdn)
    for name, (content, mode) in (files | SERVICE_FILES).items():
        path = Path(name)
        require(stat.S_IMODE(trusted(path).st_mode) == mode and path.read_bytes() == content.encode(),
                'Managed DNS configuration or provider hook changed')
    cache = Path(UNBOUND)
    mode = stat.S_IMODE(trusted(cache).st_mode)
    config = cache.read_bytes().decode('ascii')
    require(mode == (0o600 if config.startswith(HEADER) else 0o644), 'Unexpected Unbound file permissions')
    try:
        read_config(config)
    except ValueError:
        raise Conflict('Unexpected managed Unbound configuration') from None
    require(f'  local-zone: "{suffix(fqdn)}." always_nxdomain\n' in config,
            'Unexpected managed Unbound configuration')
    return files[DROPIN][0].splitlines()


def check_initial(servers, domain, restoring=False):
    for path in (*HOOKS, DROPIN, UNBOUND, *SERVICE_FILES):
        try:
            trusted(Path(path))
        except FileNotFoundError:
            continue
        if restoring and path in DNS_GUARD_FILES:
            continue
        raise Conflict('Existing managed DNS file or hook')
    resolver = [line.split() for line in read('/etc/resolv.conf').splitlines() if line.strip()]
    require(resolver == [['nameserver', ip] for ip in servers] + [['domain', domain]],
            'Resolver file differs from provider assignment')


def owner(managed: bool, *, restoring=False) -> str:
    fqdn, servers = guest()
    domain = suffix(fqdn)
    links = network()
    expected = ['[Resolve]']
    if managed:
        try:
            expected.extend(check_managed(fqdn))
        except FileNotFoundError:
            raise Conflict('Missing managed DNS file or provider hook') from None
        servers = ('127.0.0.2',)
        domains = ((domain, '~.'), ('~.', domain))
    else:
        check_initial(servers, domain, restoring)
        domains = ((), (domain,))
    settings = run('systemd-analyze', 'cat-config', 'systemd/resolved.conf')
    require([line.strip() for line in settings.splitlines() if line.strip() and not line.strip().startswith(('#', ';'))]
            == expected, 'Unexpected resolved configuration')
    require(global_values('dns', links) == servers, 'Unexpected global resolver servers')
    require(global_values('domain', links) in domains, 'Unexpected global resolver domain')
    listeners(managed)
    return 'opennebula:' + fqdn


def main(args):
    try:
        if len(args) == 3 and args[0] == 'render':
            render(args[1], Path(args[2]))
            return 0
        require(args in (['owner', '0'], ['owner', '1'], ['owner', 'restoring']), 'Expected owner or render')
        print(owner(args[1] == '1', restoring=args[1] == 'restoring'))
        return 0
    except (ValueError, OSError, configparser.Error) as error:
        reason = str(error) if isinstance(error, Conflict) else 'Missing or malformed system evidence'
        print(f'OpenNebula DNS conflict: {reason}. Check resolvectl dns, resolvectl domain and networkctl status.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

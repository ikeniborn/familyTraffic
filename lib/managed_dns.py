"""Render the dedicated Unbound configuration and probe authenticated DNS over TLS."""
from __future__ import annotations

import hashlib
import os
import re
import socket
import ssl
import stat
import struct
import sys
import time
from pathlib import Path

if __package__:
    from .dns_selection import TARGETS, Selection, prompt_selection, valid_domain, within
else:
    from dns_selection import TARGETS, Selection, prompt_selection, valid_domain, within

CONFIG = Path("/etc/unbound/familytraffic.conf")
HEADER = "# familytraffic-dns-v1 "
CA = "/etc/ssl/certs/ca-certificates.crt"


def render_services(opennebula=False):
    ordering = "Before=one-context-local.service\n" if opennebula else ""
    return {
        "guard": """add table inet familytraffic_dns
delete table inet familytraffic_dns
table inet familytraffic_dns {
  chain output {
    type filter hook output priority -10; policy accept;
    oifname != "lo" udp dport 53 drop
    oifname != "lo" tcp dport 53 drop
  }
}
""",
        "guard-unit": f"""[Unit]
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target shutdown.target
{ordering}Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/familytraffic-dns.nft
RemainAfterExit=yes
[Install]
WantedBy=sysinit.target
""",
        "unbound-unit": """[Unit]
Requires=familytraffic-dns-guard.service
After=familytraffic-dns-guard.service network.target
Before=docker.service
[Service]
ExecStart=/usr/sbin/unbound -d -c /etc/unbound/familytraffic.conf
Restart=on-failure
RestartSec=2
[Install]
WantedBy=multi-user.target
""",
        "docker-dropin": """[Unit]
Requires=familytraffic-dns-guard.service
After=familytraffic-dns-guard.service familytraffic-unbound.service
""",
    }


def render_unbound(ipv6=False, *, supports_discard_timeout=False, local_suffix=None, selection=None):
    if local_suffix is not None and not valid_domain(local_suffix):
        raise ValueError("Invalid local DNS suffix")
    policy = selection or Selection()
    if local_suffix:
        suffix = local_suffix.lower()
        if any(within(site, suffix) or within(suffix, site) for site in policy.domains):
            raise ValueError("A selected domain overlaps the local DNS suffix.")
        if within("example.org", suffix) or within("example.com", suffix):
            raise ValueError("The local DNS suffix conflicts with the health check.")
    address = "127.0.0.1" if local_suffix is None else "127.0.0.2"
    lines = f"""server:
  interface: {address}
  port: 53
  do-tcp: yes
  do-udp: yes
  chroot: ""
  directory: "/etc/unbound"
  pidfile: ""
  username: "unbound"
  module-config: "iterator"
  rrset-cache-size: 64m
  msg-cache-size: 32m
  prefetch: yes
  serve-expired: yes
  serve-expired-ttl: 86400
  serve-expired-ttl-reset: no
  serve-expired-client-timeout: 1800
  hide-identity: yes
  hide-version: yes
  log-queries: no""".splitlines()
    if local_suffix is not None:
        lines.append(f'  local-zone: "{local_suffix}." always_nxdomain')
    elif ipv6:
        lines.append("  interface: ::1")
    if supports_discard_timeout:
        # Keep the UDP reply window open for the full local failover check.
        lines.append("  discard-timeout: 4000")
    if selection is not None:
        lines.insert(0, HEADER + selection.dump())
    lines.append(f'  tls-cert-bundle: "{CA}"')
    for zone in ("", *policy.domains):
        lines += ["forward-zone:", f'  name: "{zone}."',
                  "  forward-first: no", "  forward-tls-upstream: yes"]
        for address, hostname in policy.targets(zone):
            lines.append(f"  forward-addr: {address}@853#{hostname}")
    return "\n".join(lines) + "\n"


def read_config(config):
    """Only accept the exact generated file, including the legacy fixed pool."""
    header = config.partition("\n")[0]
    choice = Selection.load(header[len(HEADER):]) if header.startswith(HEADER) else None
    local = re.search(r'^  local-zone: "([^"]+)\." always_nxdomain$', config, re.M)
    expected = render_unbound("  interface: ::1\n" in config, selection=choice,
                              supports_discard_timeout="  discard-timeout: 4000\n" in config,
                              local_suffix=local[1] if local else None)
    if config != expected:
        raise ValueError("Unexpected managed Unbound configuration.")
    return choice or Selection()


def config_bytes(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise ValueError("Unsafe DNS configuration file.")
    data = path.read_bytes()
    if data.startswith(HEADER.encode()) and stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("The saved DNS configuration must be private.")
    return data


def saved_selection(env, path=CONFIG):
    data = config_bytes(path)
    hashes = [line.partition("=")[2] for line in env.read_text().splitlines()
              if line.startswith("FT_DNS_CONFIG_SHA256=")]
    if hashes or data.startswith(HEADER.encode()):
        if hashes != [hashlib.sha256(data).hexdigest()]:
            raise ValueError("Saved DNS settings do not match the resolver. Check the last backup.")
    return read_config(data.decode("ascii"))


def query(name):
    labels = [] if name == "." else name.rstrip(".").encode("idna").split(b".")
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("Invalid probe name")
    question = b"".join(bytes([len(label)]) + label for label in labels)
    qtype = 1 if labels else 2
    return os.urandom(2) + struct.pack("!5H", 256, 1, 0, 0, 0) + question + struct.pack("!BHH", 0, qtype, 1)


def answer(request, reply, *, route_only=False):
    if len(reply) < len(request) or reply[:2] != request[:2] or reply[12:len(request)] != request[12:]:
        raise ValueError("Unexpected DNS question")
    flags, questions, count, authority, extra = struct.unpack_from("!5H", reply, 2)
    if flags & 0xFA0F not in ((0x8000, 0x8003) if route_only else (0x8000,)) or questions != 1:
        raise ValueError("Invalid DNS response")
    pos = len(request)
    for _ in range(count + authority + extra if route_only else count):
        start = pos
        while pos < len(reply) and 0 < reply[pos] < 64:
            pos += reply[pos] + 1
        if pos >= len(reply):
            break
        pos += 2 if reply[pos] >= 192 else 1
        if pos + 10 > len(reply):
            break
        kind, family, _, size = struct.unpack_from("!HHIH", reply, pos)
        owner = reply[start:pos]
        pos += 10
        if pos + size > len(reply):
            break
        if not route_only and (kind, family, size) == (1, 1, 4) and owner in (b"\xc0\x0c", request[12:-4]):
            return socket.inet_ntoa(reply[pos:pos+4])
        pos += size
    else:
        # A domain may have only a CNAME, no A records or no records at its apex.
        if route_only and pos == len(reply):
            return
    raise ValueError("Missing address for the requested name")


def exchange(conn, name, route_only):
    request = query(name)
    conn.sendall(struct.pack("!H", len(request)) + request)
    with conn.makefile("rb") as stream:
        header = stream.read(2)
        if len(header) != 2:
            raise ValueError("Missing DNS length")
        length = int.from_bytes(header, "big")
        data = stream.read(length)
        if len(data) != length:
            raise ValueError("Truncated DNS reply")
        return answer(request, data, route_only=route_only)


def probe_dot(address, hostname, name, *, route_only=False):
    context = ssl.create_default_context(cafile=CA)
    with socket.create_connection((address, 853), timeout=4) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as conn:
            return exchange(conn, name, route_only)


def available(name, targets=TARGETS, *, route_only=False, measure=False):
    timings = []
    for address, hostname in targets:
        try:
            start = time.monotonic()
            probe_dot(address, hostname, name, route_only=route_only)
            timings.append((time.monotonic() - start, hostname))
        except (ValueError, OSError):
            print(f"No verified answer from {hostname} ({address})", file=sys.stderr)
    if len(targets) > 1 and len(timings) == 1:
        print("No verified backup for this DNS group. Only one server replied.", file=sys.stderr)
    if measure and timings:
        seconds, hostname = min(timings)
        print(f"Fastest verified reply: {hostname} ({seconds * 1000:.0f} ms). "
              "Unbound adapts as conditions change.", file=sys.stderr)
    return bool(timings)


def other_group(policy):
    # If the service check belongs to a selected domain, check the root NS via the ordinary pool.
    return "." if policy.targets("example.org") == policy.servers else policy.domains[0]


def probe_groups(policy, *, measure=True):
    primary = policy.targets("example.org")
    if not available("example.org", primary, measure=measure and primary == TARGETS):
        return False
    if not policy.domains:
        return True
    name = other_group(policy)
    return available(name, policy.targets(name), route_only=True, measure=measure and name == ".")


def check_routes(policy):
    # A cached loopback answer cannot confirm that any encrypted upstream is live.
    if not probe_groups(policy, measure=False):
        print("DNS verification pending. A forwarding group is unavailable.", file=sys.stderr)
        return 2
    if not policy.domains:
        return 0
    name = other_group(policy)
    try:
        with socket.create_connection(("127.0.0.1", 53), timeout=4) as conn:
            exchange(conn, name, True)
    except (OSError, ValueError):
        # A provider can fail between the direct and the loopback check.
        return 1 if available(name, policy.targets(name), route_only=True) else 2
    return 0


def main(command, *args):
    if command in ("select", "saved"):
        saved = saved_selection(*map(Path, args)) if args else None
        selected = prompt_selection(saved) if command == "select" else saved
        print(selected.dump())
    elif command == "summary":
        print(Selection.load(sys.stdin.readline().rstrip("\n")).describe())
    elif command in ("render", "stage"):
        options = args
        extra = [option for option in options if option not in ("ipv6", "discard-timeout")]
        if extra and (len(extra) != 1 or not extra[0].startswith("suffix=")):
            sys.exit("Invalid DNS renderer options")
        choice = Selection.load(sys.stdin.readline().rstrip("\n")) if command == "stage" else None
        print(render_unbound("ipv6" in options, supports_discard_timeout="discard-timeout" in options,
                             local_suffix=extra[0][7:] if extra else None, selection=choice), end="")
    elif command == "service":
        print(render_services(opennebula=args[1:] == ("opennebula",))[args[0]], end="")
    elif command in ("preflight", "probe", "routes", "active"):
        config = Path(args[0]) if command == "preflight" else CONFIG
        policy = read_config(config_bytes(config).decode("ascii"))
        if command == "active":
            print(policy.dump())
        elif command == "routes":
            return check_routes(policy)
        elif command == "preflight":
            if not probe_groups(policy):
                sys.exit("No verified reply for a DNS group. Check server IPs, TLS names and TCP 853.")
        elif not available(args[0], policy.targets(args[0])):
            return 2
    else:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(*sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit("DNS operation cancelled.")
    except (ValueError, OSError, EOFError) as error:
        sys.exit(str(error))

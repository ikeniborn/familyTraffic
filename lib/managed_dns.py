"""Render the dedicated Unbound configuration and probe authenticated DNS over TLS."""
from __future__ import annotations

import os
import re
import socket
import ssl
import struct
import sys

TARGETS = (("1.1.1.1", "cloudflare-dns.com"),
           ("8.8.8.8", "dns.google"), ("9.9.9.9", "dns.quad9.net"))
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


def valid_domain(name, min_labels=2):
    labels = name.split('.')
    return len(name) <= 253 and len(labels) >= min_labels and all(
        re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
        for label in labels)


def render_unbound(ipv6=False, *, supports_discard_timeout=False, local_suffix: str | None = None):
    if local_suffix is not None and not valid_domain(local_suffix):
        raise ValueError("Invalid local DNS suffix")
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
    lines += [f'  tls-cert-bundle: "{CA}"', "forward-zone:", '  name: "."',
              "  forward-first: no", "  forward-tls-upstream: yes"]
    for address, hostname in TARGETS:
        lines.append(f"  forward-addr: {address}@853#{hostname}")
    return "\n".join(lines) + "\n"


def query(name):
    labels = name.rstrip(".").encode("idna").split(b".")
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("Invalid probe name")
    question = b"".join(bytes([len(label)]) + label for label in labels)
    return os.urandom(2) + struct.pack("!5H", 256, 1, 0, 0, 0) + question + b"\0\0\1\0\1"


def answer(request, reply):
    if len(reply) < len(request) or reply[:2] != request[:2] or reply[12:len(request)] != request[12:]:
        raise ValueError("Unexpected DNS question")
    flags, questions, count = struct.unpack_from("!3H", reply, 2)
    if flags & 0xFA0F != 0x8000 or questions != 1:
        raise ValueError("Invalid DNS response")
    pos = len(request)
    for _ in range(count):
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
        if (kind, family, size) == (1, 1, 4) and owner in (b"\xc0\x0c", request[12:-4]):
            return socket.inet_ntoa(reply[pos:pos+4])
        pos += size
    raise ValueError("Missing address for the requested name")


def probe_dot(address, hostname, name):
    request = query(name)
    context = ssl.create_default_context(cafile=CA)
    with socket.create_connection((address, 853), timeout=4) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as conn:
            conn.sendall(struct.pack("!H", len(request)) + request)
            with conn.makefile("rb") as stream:
                header = stream.read(2)
                if len(header) != 2:
                    raise ValueError("Missing DNS length")
                length = int.from_bytes(header, "big")
                data = stream.read(length)
                if len(data) != length:
                    raise ValueError("Truncated DNS reply")
                return answer(request, data)


def available(name):
    success = False
    for address, hostname in TARGETS:
        try:
            probe_dot(address, hostname, name)
            success = True
        except (ValueError, OSError):
            print(f"No verified answer from {hostname}", file=sys.stderr)
    return success


if __name__ == "__main__":
    if sys.argv[1] == "render":
        options = sys.argv[2:]
        extra = [option for option in options if option not in ("ipv6", "discard-timeout")]
        if extra and (len(extra) != 1 or not extra[0].startswith("suffix=")):
            sys.exit("Invalid DNS renderer options")
        try:
            print(render_unbound("ipv6" in options, supports_discard_timeout="discard-timeout" in options,
                                 local_suffix=extra[0][7:] if extra else None), end="")
        except ValueError as error:
            sys.exit(str(error))
    elif sys.argv[1] == "service":
        print(render_services(opennebula=sys.argv[3:] == ["opennebula"])[sys.argv[2]], end="")
    elif sys.argv[1] == "probe":
        sys.exit(0 if available(sys.argv[2]) else 2)
    else:
        sys.exit(1)

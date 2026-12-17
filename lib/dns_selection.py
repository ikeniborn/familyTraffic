"""Operator choices for the shared, encrypted resolver."""
from __future__ import annotations

import ipaddress
import json
import re
import select
import sys
from dataclasses import dataclass

TARGETS = (("1.1.1.1", "cloudflare-dns.com"),
           ("8.8.8.8", "dns.google"), ("9.9.9.9", "dns.quad9.net"))
MODES = {"automatic": "Automatic", "custom": "Custom DNS servers", "smart": "Smart DNS"}


def valid_domain(name, min_labels=2):
    labels = name.split('.')
    return len(name) <= 253 and len(labels) >= min_labels and all(
        re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
        for label in labels)


def without_root_dot(value):
    return value[:-1] if value.endswith(".") else value


def domain_name(value):
    name = without_root_dot(value)
    if not valid_domain(name) or name.split(".")[-1].isdigit():
        raise ValueError("Enter a DNS name without a URL, port or wildcard.")
    return name.lower()


def address(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("Enter a numeric IPv4 or IPv6 address.") from None
    if (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
            or "%" in value or getattr(ip, "ipv4_mapped", None) or str(ip) == "255.255.255.255"):
        raise ValueError("Use a reachable unicast DNS server address.")
    return str(ip)


def endpoint(ip, hostname):
    return address(ip), domain_name(hostname)


def within(name, zone):
    return name == zone or name.endswith("." + zone)


def site_list(text):
    names = tuple(dict.fromkeys(domain_name(item) for item in text.replace(",", " ").split()))
    if not names or any(within(name, zone) for name in names
                        for zone in ("localhost", "local", "home.arpa", "in-addr.arpa", "ip6.arpa")):
        raise ValueError("Enter at least one external domain. Local and reverse zones stay private.")
    return names


@dataclass(frozen=True)
class Selection:
    mode: str = "automatic"
    servers: tuple[tuple[str, str], ...] = ()
    domains: tuple[str, ...] = ()

    def __post_init__(self):
        ips = {ip for ip, _ in self.servers}
        if (self.mode not in MODES or (self.mode == "automatic") != (not self.servers)
                or len(ips) != len(self.servers) or len(ips) > 3
                or any(endpoint(*pair) != pair for pair in self.servers)
                or self.domains and (self.mode != "smart" or site_list(" ".join(self.domains)) != self.domains)):
            raise ValueError("Invalid DNS selection.")
        if self.domains:
            check_separate(ips)

    def dump(self):
        return json.dumps([self.mode, self.servers, self.domains], separators=(",", ":"))

    @classmethod
    def load(cls, text):
        try:
            mode, servers, domains = json.loads(text)
            selected = cls(mode, tuple(map(tuple, servers)), tuple(domains))
            if selected.dump() == text:
                return selected
        except (ValueError, TypeError, AttributeError):
            pass
        raise ValueError("Invalid saved DNS selection.")

    def targets(self, name):
        name = without_root_dot(name).lower()
        if self.domains and not any(within(name, site) for site in self.domains):
            return TARGETS
        return self.servers or TARGETS

    def describe(self):
        lines = ["  DNS provider: " + MODES[self.mode]]
        if self.servers:
            lines.extend(f"    {ip} ({host})" for ip, host in self.servers)
        if len(self.servers) == 1:
            lines.append("    No backup DNS server for this group.")
        if self.domains:
            lines.append("    Smart DNS for these domains and subdomains: " + ", ".join(self.domains))
            lines.append("    Other domains use automatic encrypted DNS.")
        elif self.mode == "smart":
            lines.append("    Automatic routing. The provider receives all external DNS queries from this server.")
        elif self.mode == "custom":
            lines.append("    Only these servers receive external DNS queries for the whole host.")
        return "\n".join(lines)


def ask(prompt, parse):
    while True:
        print(prompt, file=sys.stderr, end="", flush=True)
        if sys.stdin.isatty() and not select.select([sys.stdin], [], [], 90)[0]:
            raise EOFError("DNS selection timed out.")
        line = sys.stdin.readline()
        if not line.endswith("\n"):
            raise EOFError("DNS selection cancelled.")
        try:
            return parse(line.strip())
        except ValueError as error:
            print(error, file=sys.stderr)


def addresses(text):
    ips = tuple(address(value) for value in text.replace(",", " ").split())
    if not 1 <= len(ips) <= 3 or len(set(ips)) != len(ips):
        raise ValueError("Enter one to three different IP addresses.")
    return ips


def prompt_addresses():
    ips = ask("Server IP addresses (1–3, separated by commas): ", addresses)
    if len(ips) > 1:
        return ips

    def backup(text):
        if text.lower() == "yes":
            return ips
        ip = address(text)
        if ip in ips:
            raise ValueError("Use a different IP address for the backup.")
        return ips + (ip,)

    return ask("Backup DNS server IP, or type YES to continue without a backup: ", backup)


def check_separate(ips):
    if any(ip in ips for ip, _ in TARGETS):
        raise ValueError("Use a separate Smart DNS address for custom routing.")


def prompt_selection(saved):
    def choice(text):
        if text not in ("", "1", "2", "3"):
            raise ValueError("Choose 1, 2 or 3.")
        return text

    def route(text):
        if text not in ("", "1", "2"):
            raise ValueError("Choose 1 or 2.")
        return text

    while True:
        print("\nDNS Configuration (whole server)", file=sys.stderr)
        print("  1) Automatic (recommended)\n  2) Custom DNS servers\n  3) Smart DNS", file=sys.stderr)
        if saved:
            print("  Current: " + MODES[saved.mode], file=sys.stderr)
        number = ask("Choose DNS [Enter to keep current]: " if saved else "Choose DNS [1]: ", choice)
        if not number:
            return saved or Selection()
        if number == "1":
            return Selection()
        print("Use DNS over TLS on port 853. Choose two independent servers for redundancy.", file=sys.stderr)
        ips = prompt_addresses()
        servers = tuple((ip, ask(f"TLS certificate name for {ip}: ", domain_name)) for ip in ips)
        if number == "2":
            return Selection("custom", servers)
        print("Domain routing\n  1) Automatic (provider decides)\n  2) Custom (choose domains)", file=sys.stderr)
        if ask("Choose routing [1]: ", route) != "2":
            return Selection("smart", servers)
        try:
            check_separate(ips)
        except ValueError as error:
            print(error, file=sys.stderr)
            continue
        domains = ask("Domains and their subdomains (e.g. example.org, example.net): ", site_list)
        return Selection("smart", servers, domains)

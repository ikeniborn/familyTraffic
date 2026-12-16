import ssl
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch
from lib import managed_dns as dns


class DNSConfigTest(unittest.TestCase):
    def test_strict(self):
        config = dns.render_unbound()
        for setting in ("forward-tls-upstream: yes", "forward-first: no",
                        "rrset-cache-size: 64m", "msg-cache-size: 32m",
                        "serve-expired-ttl-reset: no", "serve-expired-ttl: 86400",
                        "serve-expired-client-timeout: 1800", "prefetch: yes",
                        "interface: 127.0.0.1", "1.1.1.1@853#cloudflare-dns.com",
                        "8.8.8.8@853#dns.google", "9.9.9.9@853#dns.quad9.net"):
            self.assertIn(setting, config)
        self.assertEqual(config.count("forward-addr:"), 3)
        self.assertNotIn("0.0.0.0", config)

    def test_delayed_udp_reply(self):
        self.assertNotIn("discard-timeout:", dns.render_unbound())
        config = dns.render_unbound(supports_discard_timeout=True)
        self.assertIn("  discard-timeout: 4000\n", config)
        self.assertIn("  serve-expired-client-timeout: 1800\n", config)

    def test_local_zone_is_isolated_and_preserves_cache_and_tls(self):
        generic = dns.render_unbound(True, supports_discard_timeout=True)
        self.assertIn('  interface: ::1\n', generic)
        self.assertNotIn('local-zone:', generic)
        config = dns.render_unbound(True, supports_discard_timeout=True, local_suffix='edge.example')
        self.assertIn('  local-zone: "edge.example." always_nxdomain\n', config)
        self.assertEqual([line for line in config.splitlines() if 'interface:' in line],
                         ['  interface: 127.0.0.2'])
        self.assertEqual([line for line in config.splitlines() if not line.startswith(('  interface:', '  local-zone:'))],
                         [line for line in generic.splitlines() if not line.startswith('  interface:')])
        command = [sys.executable, '-B', dns.__file__, 'render', 'ipv6', 'discard-timeout']
        self.assertEqual(subprocess.check_output(command, text=True), generic)
        self.assertEqual(subprocess.check_output(command + ['suffix=edge.example'], text=True), config)

    def test_rejects_malformed_local_suffix_without_rendering(self):
        for value in ('', 'local', '.example', 'edge..example', 'edge.example.', 'a-.example',
                      'a.example\n', 'a."example', 'x' * 64 + '.example', 'a.' * 127 + 'b'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                dns.render_unbound(local_suffix=value)
        for args in (['suffix='], ['suffix=edge.example\ninterface: 0.0.0.0'],
                     ['suffix=edge.example', 'suffix=other.example']):
            result = subprocess.run([sys.executable, '-B', dns.__file__, 'render', *args], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')

    def test_reply(self):
        query = dns.query("test.example")
        reply = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:]
        reply += bytes.fromhex("c00c000100010000000100047f000001")
        self.assertEqual(dns.answer(query, reply), "127.0.0.1")
        for bad in (reply[:-1], reply[1:], query, reply[:14]+b"x"+reply[15:]):
            with self.assertRaises(ValueError):
                dns.answer(query, bad)

    def test_authenticated_fallback(self):
        errors = [ssl.SSLCertVerificationError("expired"), ssl.CertificateError("wrong name")]
        with patch.object(dns, "probe_dot", side_effect=errors + ["192.0.2.1"]):
            self.assertTrue(dns.available("test.example"))
        with patch.object(dns, "probe_dot", side_effect=errors + [TimeoutError()]):
            self.assertFalse(dns.available("test.example"))

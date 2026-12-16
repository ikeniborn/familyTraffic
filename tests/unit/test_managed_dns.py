import ssl
import struct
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

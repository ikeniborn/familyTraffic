import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib import managed_dns as dns
from lib.dns_selection import Selection, endpoint, site_list


SMART = (("192.0.2.2", "resolver.example"),)


class SelectionTest(unittest.TestCase):
    def test_enter_preserves_legacy_smart_policies_as_custom_dns(self):
        for domains in ((), ("protected.example",)):
            saved = Selection("smart", SMART, domains)
            config = dns.render_unbound(selection=saved)
            with patch("sys.stdin", io.StringIO("\n")), patch("sys.stderr", io.StringIO()) as prompts:
                choice = dns.prompt_selection(dns.read_config(config))
            self.assertEqual(dns.render_unbound(selection=choice), config)
            self.assertIn("Current: Custom DNS servers", prompts.getvalue())
            self.assertNotIn("Smart DNS", prompts.getvalue() + choice.describe())
            self.assertEqual("protected.example" in choice.describe(), bool(domains))

    def test_numeric_addresses_and_tls_authentication_names(self):
        self.assertEqual(endpoint("2001:0db8::1", "DNS.Example."), ("2001:db8::1", "dns.example"))
        for value in ("localhost", "127.1.2.3", "::1", "::ffff:127.0.0.1", "0.0.0.0", "224.1.2.3",
                      "fe80::1%eth0", "192.0.2.3@53", "1.1.1.1\n", "169.254.169.254"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                endpoint(value, "dns.example")
        for name in ("", "192.0.2.4", "tls://dns.example", "bad.example#a", "*", "x.example\n#"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                endpoint("192.0.2.2", name)

    def test_smart_sites_are_names_and_never_resolver_directives(self):
        self.assertEqual(site_list("Example.ORG., a.example example.org"), ("example.org", "a.example"))
        for text in ("", ".", "com", "com.", "a..com", "a.example..", "a.example/path", "*.a.example", "localhost",
                     "x.local", "x.home.arpa", "x.in-addr.arpa", "x.ip6.arpa", "10.0.0.1", "x.example\n#"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                site_list(text)
        for zone in ("node.edge.example", "edge.example", "nested.node.edge.example"):
            with self.assertRaises(ValueError):
                dns.render_unbound(local_suffix="node.edge.example", selection=Selection("smart", SMART, (zone,)))

    def test_invalid_or_inconsistent_saved_values_do_not_select_a_public_fallback(self):
        for mode, servers, zones in (("x", SMART, ()), ("smart", (), ()), ("custom", SMART, ("a.com",)),
                                     ("automatic", SMART, ()), ("custom", SMART * 2, ()),
                                     ("smart", dns.TARGETS[:1], ("a.example",)),
                                     ("custom", (("192.0.2.2", 'a.example"\n'),), ())):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                Selection.load(json.dumps([mode, servers, zones], separators=(",", ":")))
        for bad in ("null", "[]", '["smart","a",[]]', '["automatic",null,null]', '{'):
            with self.assertRaises(ValueError):
                Selection.load(bad)

    def test_global_custom_and_smart_only_use_the_selected_servers(self):
        servers = SMART + (("2001:db8::1", "resolver.example"),)
        for mode in ("custom", "smart"):
            selected = Selection(mode, servers)
            config = dns.render_unbound(selection=selected)
            self.assertEqual(config.count("forward-zone:"), 1)
            self.assertEqual(config.count("forward-addr:"), 2)
            self.assertIn("192.0.2.2@853#resolver.example", config)
            self.assertIn("2001:db8::1@853#resolver.example", config)
            self.assertNotIn("cloudflare-dns.com", config)
            self.assertEqual(dns.read_config(config), selected)
            self.assertEqual(selected.targets("example.org"), servers)

    def test_split_covers_whole_labels_including_health_checks(self):
        selected = Selection("smart", SMART, ("example.org", "store.example"))
        config = dns.render_unbound(local_suffix="edge.example", selection=selected)
        self.assertEqual(dns.read_config(config), selected)
        zones = config.split("forward-zone:")[1:]
        self.assertEqual(len(zones), 3)
        for zone in zones:
            self.assertIn("forward-first: no", zone)
            self.assertIn("forward-tls-upstream: yes", zone)
        self.assertNotIn("192.0.2.2@", zones[0])
        for zone, domain in zip(zones[1:], selected.domains):
            self.assertIn(f'name: "{domain}."', zone)
            self.assertIn("192.0.2.2@853#resolver.example", zone)
            self.assertEqual(zone.count("forward-addr:"), 1)
        for name in ("EXAMPLE.org.", "a.example.org", "store.example"):
            self.assertEqual(selected.targets(name), SMART)
        for name in ("notexample.org", "example.org.other", "example.com"):
            self.assertEqual(selected.targets(name), dns.TARGETS)

    def test_saved_settings_are_bound_to_the_exact_configuration(self):
        with tempfile.TemporaryDirectory() as work:
            path, env = Path(work) / "resolver", Path(work) / ".env"
            env.write_text("FT_MANAGED_DNS=1\n")
            path.write_text(dns.render_unbound(True, supports_discard_timeout=True))
            path.chmod(0o644)
            self.assertEqual(dns.saved_selection(env, path), Selection())
            selected = Selection("smart", SMART, ("protected.example",))
            path.write_text(dns.render_unbound(selection=selected))
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                dns.saved_selection(env, path)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            env.write_text(f"FT_MANAGED_DNS=1\nFT_DNS_CONFIG_SHA256={digest}\n")
            self.assertEqual(dns.saved_selection(env, path), selected)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                dns.saved_selection(env, path)
            path.chmod(0o600)
            path.write_text(path.read_text().replace("forward-first: no", "forward-first: yes"))
            with self.assertRaises(ValueError):
                dns.read_config(path.read_text())
            path.write_text(dns.render_unbound())
            with self.assertRaises(ValueError):
                dns.saved_selection(env, path)
            path.unlink()
            with self.assertRaises(OSError):
                dns.saved_selection(env, path)

    def test_each_group_must_have_a_verified_response(self):
        selected = Selection("smart", SMART, ("special.example",))
        with patch.object(dns, "probe_dot", side_effect=["ok", TimeoutError(), "ok", TimeoutError()]) as probe:
            self.assertFalse(dns.probe_groups(selected))
            self.assertEqual([(c.args[0], c.args[2]) for c in probe.call_args_list],
                             [(ip, "example.org") for ip, _ in dns.TARGETS] + [("192.0.2.2", "special.example")])
        selected = Selection("smart", SMART, ("example.org", "example.com"))
        with patch.object(dns, "probe_dot", return_value="ok") as probe:
            self.assertTrue(dns.probe_groups(selected))
            for call in probe.call_args_list:
                self.assertIn(call.args[:2], selected.targets(call.args[2]))
            self.assertEqual(len(probe.call_args_list), 4)

    def test_no_unrelated_probes_and_no_substitute_for_custom(self):
        for mode in ("custom", "smart"):
            with patch.object(dns, "probe_dot", side_effect=TimeoutError()) as probe:
                self.assertFalse(dns.probe_groups(Selection(mode, SMART)))
                self.assertEqual([call.args[:2] for call in probe.call_args_list], list(SMART))

    def test_only_one_verified_endpoint_warns_without_switching_providers(self):
        pair = SMART + (("192.0.2.8", "resolver.example"),)
        for mode in ("custom", "smart"):
            for failed in (0, 1):
                probes = ["ok", "ok"]
                probes[failed] = TimeoutError()
                with self.subTest(mode=mode, failed=failed), \
                        patch.object(dns, "probe_dot", side_effect=probes) as probe, \
                        patch("sys.stderr", new_callable=io.StringIO) as log:
                    self.assertTrue(dns.probe_groups(Selection(mode, pair)))
                    self.assertEqual([call.args[:2] for call in probe.call_args_list], list(pair))
                    self.assertIn(pair[failed][0], log.getvalue())
                    self.assertIn("No verified backup", log.getvalue())
        with patch.object(dns, "probe_dot", return_value="ok"), \
                patch("sys.stderr", new_callable=io.StringIO) as log:
            self.assertTrue(dns.probe_groups(Selection("smart", pair)))
            self.assertNotIn("No verified backup", log.getvalue())

    def test_domain_routing_check_does_not_require_a_web_server_at_the_zone_apex(self):
        question = dns.query("site.example")
        for rcode in (0, 3):
            reply = question[:2] + struct.pack("!5H", 0x8180 | rcode, 1, 0, 0, 0) + question[12:]
            dns.answer(question, reply, route_only=True)
            with self.assertRaises(ValueError):
                dns.answer(question, reply)
        for flags, records in ((0x8182, 0), (0x8185, 0), (0x8380, 0), (0x8180, 1)):
            reply = question[:2] + struct.pack("!5H", flags, 1, records, 0, 0) + question[12:]
            with self.assertRaises(ValueError):
                dns.answer(question, reply, route_only=True)
        cname = b"\x05alias\xc0\x0c"
        alias = question[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question[12:]
        alias += struct.pack("!HHHIH", 0xC00C, 5, 1, 120, len(cname)) + cname
        dns.answer(question, alias, route_only=True)
        with self.assertRaises(ValueError):
            dns.answer(question, alias)

    def test_automatic_reports_fastest_verified_server_and_keeps_failover(self):
        with patch.object(dns, "probe_dot", side_effect=[TimeoutError(), "ok", "ok"]), \
                patch.object(dns.time, "monotonic", side_effect=[0, 1, 1.12, 2, 2.03]), \
                patch("sys.stderr", new_callable=io.StringIO) as log:
            self.assertTrue(dns.probe_groups(Selection()))
        self.assertIn("Fastest verified reply: dns.quad9.net", log.getvalue())
        self.assertEqual(Selection().targets("example.org"), dns.TARGETS)

    def test_primary_cache_hit_cannot_confirm_a_single_unavailable_group(self):
        for policy in (Selection(), Selection("custom", SMART), Selection("smart", SMART)):
            with self.subTest(mode=policy.mode), patch.object(dns, "probe_dot", side_effect=TimeoutError()) as probe:
                self.assertEqual(dns.check_routes(policy), 2)
                self.assertEqual([call.args[:2] for call in probe.call_args_list], list(policy.targets("example.org")))

    def test_primary_cache_hit_cannot_conceal_an_unavailable_split_group(self):
        for domain in ("protected.example", "example.org"):
            policy = Selection("smart", SMART, (domain,))
            with patch.object(dns, "probe_dot", side_effect=TimeoutError()), \
                    patch.object(dns.socket, "create_connection") as connect:
                self.assertEqual(dns.check_routes(policy), 2)
                connect.assert_not_called()
            with patch.object(dns, "probe_dot", return_value="verified") as probe, \
                    patch.object(dns.socket, "create_connection", side_effect=TimeoutError()):
                self.assertEqual(dns.check_routes(policy), 1)
                self.assertEqual({call.args[0] for call in probe.call_args_list},
                                 {ip for ip, _ in dns.TARGETS + SMART})

    def test_upstream_loss_during_secondary_local_check_keeps_protection(self):
        policy = Selection("smart", SMART, ("protected.example",))
        with patch.object(dns, "probe_dot", side_effect=["ok"] * 4 + [TimeoutError()]), \
                patch.object(dns.socket, "create_connection", side_effect=TimeoutError()):
            self.assertEqual(dns.check_routes(policy), 2)

    def test_unavailable_group_does_not_expose_a_local_suffix_to_its_probe(self):
        with self.assertRaises(ValueError):
            dns.render_unbound(local_suffix="Example.ORG", selection=Selection("custom", SMART))

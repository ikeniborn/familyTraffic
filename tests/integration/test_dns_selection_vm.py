"""Verify encrypted routing and recovery with a separate DoT peer on a disposable guest."""
import unittest

from reinstall_guest import CAPTURE, FRESH, PROMPT, STOP, TRAFFIC, guest
from test_opennebula_dns_vm import queries, wire_name

CUSTOM_SERVERS = r"2\n192.0.2.2\nyes\nresolver.example\n"
CUSTOM = CUSTOM_SERVERS + r"\n"
SPLIT = CUSTOM_SERVERS + r"2\nprotected.example\n"
SPLIT_PAIR = r"2\n192.0.2.2\n192.0.2.8\nresolver.example\nresolver.example\n2\nprotected.example\n"
FINGERPRINT = "sha256sum /etc/unbound/familytraffic.conf /opt/familytraffic/{.env,data/users.json}"
PUBLIC = {"1.1.1.1", "8.8.8.8", "9.9.9.9"}


def menu(vm, answers, status=0):
    vm.run(PROMPT + f"""
result=0
menu '{answers}' || result=$?
if test "$result" != {status}; then tail -20 /root/menu.log; exit 1; fi
""")
    return vm.run("cat /root/menu.log")


def reinstall(vm, answers, status=0):
    return menu(vm, r"2\n\n" + answers + r"yes\n", status)


def fresh(vm, answers, verification="complete_deployment", *, setup=FRESH):
    selection = "DNS_SELECTION=$(printf '%b' '" + answers + "' | dns_tool select)\n"
    script = setup.replace("run_deployment fresh", selection + "run_deployment fresh")
    vm.run(script.replace("complete_deployment", verification), timeout=300)


class ResolverChoice(unittest.TestCase):
    def test_smart_dns_keeps_serving_uncached_names_when_either_server_fails(self):
        with guest() as vm:
            fresh(vm, SPLIT_PAIR)
            vm.run(CAPTURE)
            for offline, online in (("192.0.2.2", "192.0.2.8"), ("192.0.2.8", "192.0.2.2")):
                name = f"via-{online[-1]}.protected.example"
                rule = f"INPUT -d {offline} -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
                vm.run(f"""
ip netns exec upstream iptables -I {rule}
test "$(dig +tries=2 +time=8 +short @127.0.0.1 {name}. A)" = 93.184.216.34
cd /root/src
source lib/dns_policy.sh
dns_routes_ok
ip netns exec upstream iptables -D {rule}
""")
                self.assertEqual({ip for ip, qname in queries(vm) if qname == wire_name(name)}, {online})
            self.assertFalse(any(ip in PUBLIC and name.endswith(wire_name("protected.example")) for ip, name in queries(vm)))
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_combined_xray_failure_waits_for_smart_dns_before_rollback(self):
        with guest() as vm:
            combined = FRESH.replace("FT_SERVICE_MODE=proxy", "FT_SERVICE_MODE=both")
            combined = combined.replace("FT_VLESS_PUBLIC_PORT=''", "FT_VLESS_PUBLIC_PORT=8447")
            rule = "INPUT -d 192.0.2.0/24 -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
            fresh(vm, SPLIT_PAIR, f"""
verify_health
dns_routes_ok
ip netns exec upstream iptables -I {rule}
dns_local_ok
dns_probe example.org
config=/opt/familytraffic/config/xray_config.json
jq '.outbounds[0].protocol = "invalid-fixture-protocol"' "$config" >/root/invalid.json
cat /root/invalid.json >"$config"
result=0
complete_deployment || result=$?
test "$result" = 2
test "$(jq -r .phase "$(cat /opt/familytraffic/.reinstall-pending)/state.json")" = pending
dns_local_ok
""", setup=combined)
            self.assertIn("Guard retained", menu(vm, r"2\nyes\n", 2))
            vm.run(f"ip netns exec upstream iptables -D {rule}")
            log = menu(vm, r"2\nyes\n", 1)
            self.assertIn("Xray configuration validation failed in the familytraffic container", log)
            self.assertIn("Previous deployment restored", log)
            self.assertNotIn("invalid-fixture-protocol", log)
            vm.run("test ! -e /opt/familytraffic/.reinstall-pending")

    def test_exclusive_dns_and_saved_choices(self):
        with guest() as vm:
            fresh(vm, CUSTOM)
            vm.run(CAPTURE)
            vm.run(TRAFFIC.replace("9443", "443"))
            before = vm.run(FINGERPRINT)
            log = menu(vm, r"1\nYES\n")
            self.assertIn("DNS provider: Custom DNS servers", log)
            self.assertIn("No backup DNS server", log)
            self.assertNotIn("Backup DNS server IP", log)
            self.assertNotIn("Choose DNS", log)
            self.assertEqual(vm.run(FINGERPRINT), before)
            log = reinstall(vm, CUSTOM.replace("resolver.example", "example.org"))
            self.assertIn("receives all external DNS queries", log)
            self.assertNotIn("Domains and their subdomains", log)
            updated = vm.run(FINGERPRINT)
            self.assertNotEqual(before, updated)
            log = reinstall(vm, r"\n")
            self.assertIn("Deployment verified", log)
            self.assertNotIn("Backup DNS server IP", log)
            self.assertEqual(vm.run(FINGERPRINT), updated)
            # A bad certificate must fail before applying any new settings.
            self.assertIn("No verified reply", reinstall(vm, CUSTOM.replace("resolver", "wrong"), 1))
            self.assertEqual(vm.run(FINGERPRINT), updated)
            vm.run("test ! -e /opt/familytraffic/.reinstall-pending")
            self.assertEqual({ip for ip, _ in queries(vm)}, {"192.0.2.2"})
            self.assertEqual(int(vm.run(STOP)), 0)
            vm.run("echo '# unexpected edit' >> /etc/unbound/familytraffic.conf")
            changed = vm.run(FINGERPRINT)
            for action in (r"1\nYES\n", r"2\n\n1\nYES\n"):
                self.assertIn("do not match the resolver", menu(vm, action, 1))
                self.assertEqual(vm.run(FINGERPRINT), changed)

    def test_split_routing_and_legacy_migration(self):
        with guest() as vm:
            vm.run(FRESH, timeout=300)
            # Simulate the last release's fixed pool without a policy header or digest.
            vm.run("""sed -i '1{/^# familytraffic-dns-v1 /d;}' /etc/unbound/familytraffic.conf
chmod 644 /etc/unbound/familytraffic.conf
sed -i '/^FT_DNS_CONFIG_SHA256=/d' /opt/familytraffic/.env
systemctl restart familytraffic-unbound
: >/root/fixture/queries""")
            vm.run(CAPTURE)
            self.assertIn("Deployment verified", reinstall(vm, CUSTOM_SERVERS + r"2\nprotected.example, example.org\n"))
            vm.run(r"""
test "$(stat -c %a /etc/unbound/familytraffic.conf)" = 600
for name in protected.example www.protected.example notprotected.example protected.example.other; do
    test "$(dig +short @127.0.0.1 "$name." A)" = 93.184.216.34
done
docker exec familytraffic nslookup -type=A container.protected.example | grep -q 93.184.216.34
for type in AAAA TXT HTTPS; do
    dig +noall +comments @127.0.0.1 "$type.protected.example." "$type" | grep -q 'status: NOERROR'
done
cd /root/src
source lib/dns_policy.sh
dns_probe example.org
dns_probe example.com
""")
            records = list(queries(vm))
            for name in ("protected.example", "www.protected.example", "container.protected.example", "example.org",
                         "aaaa.protected.example", "txt.protected.example", "https.protected.example"):
                peers = {ip for ip, qname in records if qname == wire_name(name)}
                self.assertEqual(peers, {"192.0.2.2"}, name)
            for name in ("notprotected.example", "protected.example.other", "example.com"):
                peers = {ip for ip, qname in records if qname == wire_name(name)}
                self.assertTrue(peers and peers <= PUBLIC, name)
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_cached_answers_cannot_commit_an_offline_provider(self):
        with guest() as vm:
            # Interrupt the provider after container startup, before the final proxy checks.
            vm.run(r"""
cd /root/src
cp lib/deployment_transaction.sh /root/safe.sh
cat > /root/offline <<'CHECK'
dns_probe example.org || return 1
ip netns exec upstream iptables -A INPUT -d 192.0.2.2 -p tcp --dport 853 -j REJECT --reject-with tcp-reset || return 1
dns_lookup_ok example.org || return 1
if dns_probe example.org; then return 1; else test "$?" = 2 || return 1; fi
touch /root/cache-hit
CHECK
sed -i '/^    verify_health || return 1$/r /root/offline' lib/deployment_transaction.sh
""")
            fresh(vm, CUSTOM, r"""
dns_lookup_ok example.org
dns_lookup_ok example.com
managed_container_dns example.org
status=0
complete_deployment || status=$?
if test "$status" != 2; then echo "Offline provider returned status $status instead of 2" >&2; exit 1; fi
test -e /root/cache-hit
cp /root/safe.sh /root/src/lib/deployment_transaction.sh
""")
            vm.run(CAPTURE)
            self.assertIn("Guard retained", menu(vm, r"2\nyes\n", 2))
            vm.run(r"""
test "$(jq -r .phase "$(cat /opt/familytraffic/.reinstall-pending)/state.json")" = pending
nft list table inet familytraffic_dns | grep -q 'udp dport 53 drop'
ip netns exec upstream iptables -D INPUT -d 192.0.2.2 -p tcp --dport 853 -j REJECT --reject-with tcp-reset
""")
            self.assertIn("Deployment verified", menu(vm, r"2\nyes\n"))
            vm.run("test ! -e /opt/familytraffic/.reinstall-pending")
            self.assertEqual({ip for ip, _ in queries(vm)}, {"192.0.2.2"})
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_smart_outage_pending_retry_and_rollback(self):
        with guest() as vm:
            vm.run(FRESH, timeout=300)
            vm.run(CAPTURE)
            vm.run(r"""
cd /root/src
cp lib/deployment_transaction.sh /root/safe.sh
sed -i '/^check_generation() {/a\    ip netns exec upstream iptables -A INPUT -d 192.0.2.2 -p tcp --dport 853 -j REJECT --reject-with tcp-reset\n    systemctl restart familytraffic-unbound' lib/deployment_transaction.sh
""")
            self.assertIn("Guard retained", reinstall(vm, SPLIT, 2))
            vm.run(r"""
cp /root/safe.sh /root/src/lib/deployment_transaction.sh
test "$(jq -r .phase "$(cat /opt/familytraffic/.reinstall-pending)/state.json")" = pending
nft list table inet familytraffic_dns | grep -q 'udp dport 53 drop'
test "$(dig +short @127.0.0.1 ordinary.example A)" = 93.184.216.34
dig +tries=1 +time=10 @127.0.0.1 missed.protected.example A | grep -q 'status: SERVFAIL'
ip netns exec upstream iptables -D INPUT -d 192.0.2.2 -p tcp --dport 853 -j REJECT --reject-with tcp-reset
""")
            self.assertFalse(any(ip in PUBLIC and name.endswith(wire_name("protected.example")) for ip, name in queries(vm)))
            self.assertIn("Deployment verified", menu(vm, r"2\nyes\n"))
            before = vm.run(FINGERPRINT)
            vm.run(r"""
test ! -e /opt/familytraffic/.reinstall-pending
test "$(dig +short @127.0.0.1 new.protected.example A)" = 93.184.216.34
sed -i '/^check_generation() {/a\    return 1' /root/src/lib/deployment_transaction.sh
""")
            self.assertIn("Previous deployment restored", reinstall(vm, r"1\n", 1))
            self.assertEqual(vm.run(FINGERPRINT), before)
            self.assertEqual(int(vm.run(STOP)), 0)


if __name__ == "__main__":
    unittest.main()

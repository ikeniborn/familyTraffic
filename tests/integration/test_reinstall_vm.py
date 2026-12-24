import time
import unittest
from reinstall_guest import (CAPTURE, CHANGE, FRESH, PROMPT, STOP, failed_boot,
                             fault_cases, guest, legacy_case, mode_case,
                             refresh_management_dns, run_matrix)


class GuestAcceptance(unittest.TestCase):
    def test_invalid_xray_configuration_rolls_back_fresh_install(self):
        with guest() as vm:
            # Keep the running process healthy and the JSON valid. Only Xray can reject the protocol.
            invalid = r"""
config=/opt/familytraffic/config/xray_config.json
jq '.outbounds[0].protocol = "invalid-fixture-protocol"' "$config" >/root/invalid.json
cat /root/invalid.json >"$config"
result=0
complete_deployment 2>&1 || result=$?
test "$result" = 1
"""
            log = vm.run(FRESH.replace("complete_deployment", invalid), timeout=300)
            self.assertIn("Xray configuration validation failed in the familytraffic container", log)
            self.assertNotIn("invalid-fixture-protocol", log)
            self.assertNotIn("Deployment verified", log)
            vm.run("""
test ! -e /opt/familytraffic/.reinstall-pending
test -z "$(docker ps -aq --filter 'name=^/familytraffic$')"
jq -e '.phase == "restored"' /var/backups/familytraffic/*/state.json
""")

    def test_fresh_dns_rollback(self):
        with guest() as vm:
            profile = r"""
resolvectl dns ens3
readlink -f /etc/resolv.conf
if [[ ! -L /etc/resolv.conf ]]; then sha256sum /etc/resolv.conf; fi
if [[ -f /etc/network/interfaces ]]; then sha256sum /etc/network/interfaces; fi
if systemctl is-active --quiet NetworkManager; then
    nmcli -g ipv4.dns,ipv6.dns,ipv4.ignore-auto-dns,ipv6.ignore-auto-dns connection show netplan-ens3
    nmcli -g IP4.DNS,IP6.DNS device show ens3
fi
for config in /etc/netplan/*.yaml; do
    case "$config" in
        # NetworkManager records a new activation timestamp on reapply.
        /etc/netplan/90-NM-*.yaml) echo "$config"; sed '/^ *connection\.timestamp:/d' "$config" | sha256sum ;;
        *) sha256sum "$config" ;;
    esac
done
ip -4 route show default
"""
            before = vm.run(profile)
            fail = FRESH.partition("configure_install_firewall")[0] + """
dns_local_ok
echo 'Failure after DNS activation'
exit 1
"""
            self.assertIn("Failure after DNS activation", vm.run(fail, check=False, timeout=300))
            vm.run("""
test ! -e /opt/familytraffic/.reinstall-pending
test -z "$(find /etc/systemd/network -name 99-familytraffic-dns.conf)"
if nft list table inet familytraffic_dns 2>/dev/null; then exit 1; fi
jq -e '.phase == "restored"' /var/backups/familytraffic/*/state.json
""")
            # Resolved receives the two address families asynchronously.
            for _ in range(10):
                after = vm.run(profile)
                if after == before:
                    break
                time.sleep(1)
            self.assertEqual(after, before)

    def test_vpn_only(self):
        mode_case("vpn")

    def test_pending_combined(self):
        mode_case("both")

    def test_legacy_recovery(self):
        legacy_case()

    def test_fault_recovery_and_guard_startup(self):
        with guest() as vm:
            vm.run(FRESH, timeout=300)
            vm.run(PROMPT + CHANGE)
            fault_cases(vm)
            vm.run(CAPTURE)
            refresh_management_dns(vm)
            self.assertEqual(int(vm.run(STOP)), 0)
            failed_boot(vm)

    def test_isolated_deployment(self):
        evidence = run_matrix()
        self.assertGreater(evidence["control_packets"], 0)
        self.assertEqual(evidence["external_port_53_packets"], 0)
        self.assertEqual(set(evidence["cases"]), set(range(1, 10)))
        for number, result in evidence["cases"].items():
            self.assertIs(result, True, number)
        self.assertGreater(evidence["shared_cache_hits"], 0)
        self.assertTrue(evidence["rollback_matches"])
        self.assertEqual(evidence["oom_kills"], 0)


if __name__ == "__main__":
    unittest.main()

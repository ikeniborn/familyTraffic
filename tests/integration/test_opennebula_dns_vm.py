"""Exercise the real one-context agent and installer on an isolated Ubuntu overlay."""
import time
import unittest

from reinstall_guest import (CACHE, CAPTURE, CHECK_GUARD, CONTROL, FRESH, OUTAGE,
                             PROMPT, SETUP, STOP, TRAFFIC, WAIT_CONTEXT, guest,
                             quote, replace_context)


BEFORE = r"""
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
test "$(dpkg-query -W -f='${Status} ${Version}' one-context)" = 'install ok installed 6.10.0-1'
test -s /var/cache/apt/archives/unbound_*_amd64.deb
test ! -x /usr/sbin/unbound
docker image inspect familytraffic:proxy-security >/dev/null
printf 'exit 0\n' | cmp - /usr/sbin/policy-rc.d
test "$(stat -c '%u:%g:%a' /usr/sbin/policy-rc.d)" = 0:0:755
grep -Fxq 'nameserver 192.0.2.4' /etc/resolv.conf
ip -4 addr show dev ens3 | grep -Fq 'inet 10.0.2.15/24 '
ip -4 addr show dev ens4 | grep -Fq 'inet 10.0.3.15/24 '
ip -4 route show default | grep -Fq 'default via 10.0.2.2 dev ens3'
cd /root/src
source lib/dns_policy.sh
test "$(dns_owner)" = opennebula:ft-opennebula-guest.edge-provider.example
"""
POLICY = r"""
sha256sum /usr/sbin/policy-rc.d
stat -c '%u:%g:%a:%i:%y:%z' /usr/sbin/policy-rc.d
"""
STAGED = r"""
test -x /usr/sbin/unbound
if compgen -G '/run/systemd/system-preset/*familytraffic*.preset'; then exit 1; fi
for unit in unbound unbound-resolvconf; do
    test "$(systemctl show -p LoadState --value "$unit")" = loaded
    test "$(systemctl show -p ActiveState --value "$unit")" = inactive
    test "$(systemctl show -p UnitFileState --value "$unit")" = disabled
    test "$(systemctl show -p ExecMainStartTimestampMonotonic --value "$unit")" = 0
    test "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$unit")" = 0
done
"""
LEGACY = FRESH.partition("run_deployment fresh")[0] + r"""
export FT_DNS_CANDIDATE=0 FT_MANAGED_DNS=0 FT_SECURITY_TEST_URL=https://93.184.216.34/
configure_install_firewall ""
orchestrate_installation
cd /opt/familytraffic
test -s data/users.json
grep -qx FT_HTTPS_PROXY_PORT=443 .env
source /root/src/lib/service_modes.sh
load_service_settings "$PWD"
test "$FT_MANAGED_DNS" = 0
test ! -x /usr/sbin/unbound
"""
USERS = "sha256sum /opt/familytraffic/data/users.json"
LEGACY_TRAFFIC = TRAFFIC.replace("9443", "443").replace("example.com", "93.184.216.34")
SNAPSHOT = r"""
for path in /etc/{resolv.conf,hosts,netplan/50-one-context.yaml,familytraffic-dns.nft,unbound/familytraffic.conf} \
    /etc/one-context.d/{loc-11,net-16}-familytraffic-dns /etc/systemd/resolved.conf.d/99-familytraffic.conf \
    /etc/systemd/system/{familytraffic-dns-guard.service,familytraffic-unbound.service,docker.service.d/99-familytraffic-dns.conf} \
    /opt/familytraffic/{.env,data/users.json,config/xray_config.json,config/nginx/nginx.conf,docker-compose.dns.yml,data/clients/alice/http_config.txt}; do
    test ! -L "$path"
    if test -e "$path"; then
        sha256sum "$path"
        stat -c '%u:%g:%a' "$path"
    else
        echo "absent $path"
    fi
done
"""
UNMANAGED = r"""
test ! -e /opt/familytraffic/.reinstall-pending
test ! -d /run/one-context/one-context.lock
if nft list table inet familytraffic_dns 2>/dev/null; then exit 1; fi
for unit in familytraffic-dns-guard familytraffic-unbound unbound unbound-resolvconf; do
    if systemctl is-active --quiet "$unit" || systemctl is-enabled --quiet "$unit"; then exit 1; fi
done
python3 -B /root/src/lib/opennebula_dns.py owner 0
"""
CONFLICTS = PROMPT + r"""
trap 'echo "Ownership probe failed at line $LINENO: $BASH_COMMAND"' ERR
for field in dns domain; do
    if [[ $field == dns ]]; then value=192.0.2.6; else value='~private.example'; fi
    resolvectl "$field" lab0 "$value"
    if menu '2\n\n\nYES\n'; then exit 1; fi
    grep -Fq 'OpenNebula DNS conflict' /root/menu.log
    grep -Fq 'resolvectl dns' /root/menu.log
    resolvectl "$field" lab0 | grep -Fq "$value"
    test ! -x /usr/sbin/unbound
    test ! -e /opt/familytraffic/.reinstall-pending
    resolvectl revert lab0
done
"""
LOCAL_FAILURE = PROMPT + r"""
trap 'echo "Rollback probe failed at line $LINENO: $BASH_COMMAND"' ERR
cp lib/deployment_transaction.sh /root/saved.sh
trap 'cp /root/saved.sh lib/deployment_transaction.sh' EXIT
rm -f /root/activated
sed -i '/^check_generation() {/a\    dns_local_ok && touch /root/activated\n    return 1' lib/deployment_transaction.sh
if menu '2\n9553\n\nYES\n'; then exit 1; else test $? = 1; fi
test -e /root/activated
grep -q 'Previous deployment restored' /root/menu.log
test ! -e /opt/familytraffic/.reinstall-pending
test ! -d /run/one-context/one-context.lock
test -z "$(ss -H -ltn 'sport = :9553')"
if ufw status | grep -q '^9553/tcp '; then exit 1; fi
"""
INTERRUPT = FRESH.partition("configure_install_firewall")[0] + r"""
dns_local_ok
dns_restore() { echo 'Interrupted during DNS restoration' >&2; return 1; }
exit 1
"""
NETWORK = r"""
systemctl is-active --quiet ssh
for nic in ens3 ens4; do
    ip -o -4 addr show dev "$nic" | awk '{print $2,$4}'
    ip -4 route show dev "$nic" | sort
done
sha256sum /etc/hosts /etc/netplan/50-one-context.yaml /etc/one-context.d/{loc-10-network,net-15-hostname}
ufw status | grep 'unrelated-fixture'
"""
BOOT_GUARD = r"""
systemctl is-active --quiet familytraffic-dns-guard
nft list table inet familytraffic_dns | grep -q 'udp dport 53 drop'
active=$(systemctl show -p ActiveEnterTimestampMonotonic --value familytraffic-dns-guard)
test "$active" -gt 0
test "$active" -lt "$(systemctl show -p ExecMainStartTimestampMonotonic --value one-context-local)"
"""
HOOK_LOG = r"""
journalctl -b -t one-contextd --no-pager -o cat |
    sed -nE 's/^Script (loc-10-network|loc-11-familytraffic-dns|net-15-hostname|net-16-familytraffic-dns): Finished with exit code 0$/\1/p'
"""
LOOKUPS = r"""
trap 'echo "Lookup failed at line $LINENO: $BASH_COMMAND"' ERR
cd /opt/familytraffic
grep -qx 'FT_HTTPS_PROXY_PORT=443' .env
test ! -e .reinstall-pending
jq -e '.dns.servers == ["127.0.0.1"]' config/xray_config.json
docker exec familytraffic cat /etc/resolv.conf | grep -Fxq 'nameserver 127.0.0.1'
test "$(hostname -s)" = ft-opennebula-guest
test "$(hostname -f)" = ft-opennebula-guest.edge-provider.example
for alias in ft-opennebula-guest ft-opennebula-guest.edge-provider.example; do
    # The short name returns a CNAME followed by the loopback A record.
    test "$(dig +noall +answer @127.0.0.1 "$alias." A | awk '$4=="A"{print $5}')" = 127.0.0.1
    docker exec familytraffic nslookup -type=A "$alias." | grep -Fxq 'Address: 127.0.0.1'
done
for type in A AAAA; do
    for name in unknown.edge-provider.example barehost; do
        answer=$(dig +time=4 +tries=1 @127.0.0.1 "$name." "$type" +noall +comments)
        if [[ $name == *.* ]]; then status=NXDOMAIN; else status=SERVFAIL; fi
        grep -Fq "status: $status" <<<"$answer"
        grep -q 'ANSWER: 0' <<<"$answer"
    done
    for name in missing.edge-provider.example barecontainer; do
        if answer=$(docker exec familytraffic nslookup -type="$type" "$name." 2>&1); then exit 1; fi
        if [[ $name == *.* ]]; then status=NXDOMAIN; else status=SERVFAIL; fi
        grep -Fq "$status" <<<"$answer" || { echo "$answer"; exit 1; }
    done
done
getent ahostsv4 "host-$round.example" | grep -q 93.184.216.34
docker exec familytraffic nslookup -type=A "container-$round.example" | grep -q 93.184.216.34
"""
UPSTREAM = r"""
# Guest.run includes stderr on failure. Trace only these synthetic DNS probes.
set -x
for type in TXT SRV HTTPS; do
    dig +tries=1 +time=5 @127.0.0.1 "bare$type." "$type" +noall +comments | grep -Fq 'status: NOERROR'
done
test "$(dig @127.0.0.1 +tries=1 +time=5 +short delayed.example A)" = 93.184.216.34
ip -n upstream addr del 1.1.1.1/32 dev lo
test "$(dig @127.0.0.1 +tries=1 +time=6 +short alternate.example A)" = 93.184.216.34
"""


def wire_name(name):
    # dot_fixture logs each label's length and bytes, excluding the terminating zero.
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))


def queries(vm):
    for line in vm.run("cat /root/fixture/queries").splitlines():
        peer, name = line.split()
        yield peer, bytes.fromhex(name).lower()


def reinstall(vm):
    vm.run(PROMPT + r"menu '2\n\n\nyeS\n'")
    vm.run("grep -q 'Deployment verified' /root/menu.log")


def reboot(vm):
    boot_id = "cat /proc/sys/kernel/random/boot_id"
    before = vm.run(boot_id)
    vm.run("systemctl reboot", check=False)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        current = vm.run(boot_id, check=False)
        if current and current != before:
            vm.run(WAIT_CONTEXT)
            vm.run(BOOT_GUARD)
            return
        time.sleep(2)
    raise TimeoutError("Guest did not reboot")


class OpenNebulaAcceptance(unittest.TestCase):
    def prepare(self, vm):
        vm.run(BEFORE)
        controls = int(vm.run(CONTROL))
        self.assertGreaterEqual(controls, 4)
        self.policy = vm.run(POLICY)
        print(f"Provider ready, {controls} control packets", flush=True)

    def assert_managed(self, vm, phase):
        vm.run(STAGED)
        self.assertEqual(vm.run(POLICY), self.policy)
        self.assertEqual(vm.run("grep -x FT_MANAGED_DNS=1 /opt/familytraffic/.env"), "FT_MANAGED_DNS=1")
        vm.run(CHECK_GUARD)
        vm.run("round=" + phase + "\n" + LOOKUPS)
        vm.run(TRAFFIC.replace("9443", "443"))
        names = {name for _, name in queries(vm)}
        for client in ("host", "container"):
            self.assertIn(wire_name(f"{client}-{phase}.example"), names)
            self.assertNotIn(wire_name("bare" + client), names)
        self.assertNotIn(wire_name("ft-opennebula-guest"), names)
        self.assertFalse(any(name.endswith(wire_name("edge-provider.example")) for name in names))
        print(f"{phase} DNS and CONNECT verified", flush=True)

    def assert_upstream(self, vm):
        vm.run(CACHE)
        start = len(list(queries(vm)))
        challenge = f"primary-{time.monotonic_ns()}.example"
        answer = vm.run(f"""cd /root/src
python3 -B - <<'PY'
from lib.managed_dns import probe_dot
print(probe_dot("1.1.1.1", "cloudflare-dns.com", "{challenge}"))
PY""")
        self.assertEqual(answer, "93.184.216.34")
        self.assertIn(("1.1.1.1", wire_name(challenge)), list(queries(vm))[start:])
        vm.run(UPSTREAM)
        # A pending TCP request can reach the primary as soon as its address returns.
        records = list(queries(vm))[start:]
        vm.run("ip -n upstream addr add 1.1.1.1/32 dev lo")
        names = {name for _, name in records}
        for name in ("baretxt", "baresrv", "barehttps", "delayed.example"):
            self.assertIn(wire_name(name), names)
        peers = {peer for peer, name in records if name == wire_name("alternate.example")}
        self.assertTrue(peers and peers <= {"8.8.8.8", "9.9.9.9"})

    def test_fresh_proxy_dns_and_outage(self):
        with guest(provider=True) as vm:
            self.prepare(vm)
            vm.run(FRESH, timeout=300)
            vm.run(CAPTURE)
            self.assert_managed(vm, "fresh")
            self.assert_upstream(vm)
            users = vm.run(USERS)
            vm.run(PROMPT + OUTAGE, timeout=360)
            vm.run("grep -q 'Deployment verified' /root/menu.log")
            self.assertEqual(vm.run(USERS), users)
            self.assert_managed(vm, "retry")
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_fresh_combined(self):
        with guest(provider=True) as vm:
            self.prepare(vm)
            both = FRESH.replace("FT_SERVICE_MODE=proxy", "FT_SERVICE_MODE=both")
            vm.run(both.replace("FT_VLESS_PUBLIC_PORT=''", "FT_VLESS_PUBLIC_PORT=8447"), timeout=300)
            vm.run(CAPTURE)
            vm.run("test -n \"$(ss -H -ltn 'sport = :8447')\"")
            self.assert_managed(vm, "combined")
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_saved_proxy_keeps_443(self):
        with guest(provider=True) as vm:
            self.prepare(vm)
            vm.run(LEGACY, timeout=300)
            vm.run(LEGACY_TRAFFIC)
            vm.run("ufw deny 49543/tcp comment 'unrelated-fixture'")
            network = vm.run(NETWORK)
            users = vm.run(USERS)
            reinstall(vm)
            vm.run(CAPTURE)
            self.assert_managed(vm, "activate")
            self.assertEqual(vm.run(USERS), users)
            self.assertEqual(vm.run(NETWORK), network)
            before = vm.run(SNAPSHOT)
            vm.run(PROMPT + r"""
if menu '2\n\n2\n192.0.2.2\nyes\nresolver.example\n2\ninternal.edge-provider.example\nyes\n'; then exit 1; fi
grep -q 'overlaps the local DNS suffix' /root/menu.log
""")
            self.assertEqual(vm.run(SNAPSHOT), before)
            vm.run(PROMPT + r"menu '2\n\n2\n192.0.2.2\nyes\nresolver.example\n2\nprotected.example\nyes\n'")
            digest = vm.run("sha256sum /etc/unbound/familytraffic.conf")
            reinstall(vm)
            self.assertIn("DNS provider: Custom DNS servers", vm.run("cat /root/menu.log"))
            self.assert_managed(vm, "repeat")
            self.assertEqual(vm.run(USERS), users)
            self.assertEqual(vm.run(NETWORK), network)
            self.assertEqual(int(vm.run(STOP)), 0)

            reboot(vm)
            vm.run(CAPTURE)
            vm.run(SETUP)
            # Unbound can back off while the synthetic upstream is absent during boot.
            vm.run(r"""timeout 65 bash -c 'until getent ahostsv4 "new-$(date +%s%N).example" | grep -q 93.184.216.34; do sleep 1; done'""")
            scripts = ["loc-10-network", "loc-11-familytraffic-dns"] * 2 + ["net-15-hostname", "net-16-familytraffic-dns"]
            self.assertEqual(vm.run(HOOK_LOG).splitlines(), scripts)
            self.assert_managed(vm, "reboot")
            self.assert_upstream(vm)
            self.assertEqual(vm.run(USERS), users)
            self.assertEqual(vm.run(NETWORK), network)

            vm.run("grep -Fq 192.0.2.4 /run/one-context/context.sh.network")
            replace_context(vm)
            vm.run("systemctl start --no-block one-context-reconfigure")
            vm.wait()
            vm.run("""timeout 100 bash -c 'until grep -Fq 192.0.2.6 /run/one-context/context.sh.network && ! test -d /run/one-context/one-context.lock; do sleep 1; done'""")
            vm.run("grep -Fxq 'nameserver 127.0.0.1' /etc/resolv.conf")
            vm.run("grep -Fxq 'domain edge-provider.example' /etc/resolv.conf")
            self.assertEqual(vm.run(HOOK_LOG).splitlines(), scripts * 2)
            self.assert_managed(vm, "refresh")
            self.assertEqual(vm.run("sha256sum /etc/unbound/familytraffic.conf"), digest)
            vm.run("test \"$(dig +short @127.0.0.1 after.protected.example A)\" = 93.184.216.34")
            peers = {ip for ip, name in queries(vm) if name == wire_name("after.protected.example")}
            self.assertEqual(peers, {"192.0.2.2"})
            self.assertEqual(vm.run(USERS), users)
            self.assertEqual(vm.run(NETWORK), network)
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_conflicts_and_local_rollback(self):
        with guest(provider=True) as vm:
            self.prepare(vm)
            vm.run(LEGACY, timeout=300)
            vm.run(LEGACY_TRAFFIC)
            before = vm.run(SNAPSHOT)
            vm.run(CONFLICTS)
            vm.run(UNMANAGED)
            self.assertEqual(vm.run(SNAPSHOT), before)
            vm.run(LOCAL_FAILURE, timeout=300)
            vm.run(UNMANAGED)
            vm.run(STAGED)
            self.assertEqual(vm.run(SNAPSHOT), before)
            self.assertEqual(vm.run(POLICY), self.policy)
            vm.run(LEGACY_TRAFFIC)
            print("Unmanaged deployment restored", flush=True)

            reinstall(vm)
            vm.run(CAPTURE)
            self.assert_managed(vm, "prior")
            managed = vm.run(SNAPSHOT + "nft list table inet familytraffic_dns")
            vm.run(LOCAL_FAILURE, timeout=300)
            self.assertEqual(vm.run(SNAPSHOT + "nft list table inet familytraffic_dns"), managed)
            self.assert_managed(vm, "rollback")
            self.assertEqual(int(vm.run(STOP)), 0)

    def test_interrupted_restore_keeps_guard_across_reboot(self):
        with guest(provider=True) as vm:
            self.prepare(vm)
            before = vm.run(SNAPSHOT)
            vm.run("if bash -ec " + quote(INTERRUPT) + r""" >/root/interrupted.log 2>&1; then exit 1; else test $? = 2; fi
grep -Fq 'Interrupted during DNS restoration' /root/interrupted.log
test -e /opt/familytraffic/.reinstall-pending
nft list table inet familytraffic_dns | grep -q 'udp dport 53 drop'
""", timeout=300)
            reboot(vm)
            vm.run(PROMPT + r"""
test -e /opt/familytraffic/.reinstall-pending
menu '1\nyes\n'
grep -q 'Previous deployment restored' /root/menu.log
""")
            vm.run(UNMANAGED)
            self.assertEqual(vm.run(SNAPSHOT), before)
            self.assertEqual(vm.run(POLICY), self.policy)


if __name__ == "__main__":
    unittest.main()

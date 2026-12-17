"""Disposable overlays only. Never accept a remote host or mutate the base image."""
import contextlib
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
SETUP = r"""
set -eu
test "$(systemd-detect-virt)" = kvm || test "$(systemd-detect-virt)" = qemu
test -z "$(swapon --noheadings)"
mkdir -p /root/fixture
cd /root/fixture
touch test-only
if [ ! -e server.crt ]; then
    if command -v ifquery >/dev/null && ifquery --no-mappings --state ens3 | grep -Fxq ens3=ens3; then
        sed '/^[[:space:]]*dns-nameservers /d' /etc/network/interfaces > interfaces.orig
        ip -4 route show default > gateway.orig
        ip -4 -o addr show dev ens3 | awk '{print $4}' > address.orig
    fi
    openssl req -x509 -newkey rsa:2048 -nodes -days 14 -keyout ca.key -out ca.crt -subj /CN=isolated-ca 2>/dev/null
    openssl req -new -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=proxy.example 2>/dev/null
    echo 'subjectAltName=DNS:proxy.example,DNS:resolver.example,DNS:example.org,DNS:example.com,DNS:cloudflare-dns.com,DNS:dns.google,DNS:dns.quad9.net' >san
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 10 -extfile san
    cp ca.crt /usr/local/share/ca-certificates/guest.crt
    update-ca-certificates >/dev/null
    mkdir -p /etc/letsencrypt/live/proxy.example
    cp server.crt /etc/letsencrypt/live/proxy.example/fullchain.pem
    cp server.key /etc/letsencrypt/live/proxy.example/privkey.pem
fi
ip netns add upstream
ip link add lab0 type veth peer name peer0 netns upstream
if systemctl is-active --quiet NetworkManager; then nmcli device set lab0 managed no; fi
ip addr add 192.0.2.1/24 dev lab0
ip -6 addr add 2001:db8:1::1/64 dev lab0 nodad
ip link set lab0 up
ip -n upstream link set lo up
ip -n upstream addr add 192.0.2.2/24 dev peer0
ip -n upstream addr add 192.0.2.8/32 dev peer0
ip -n upstream -6 addr add 2001:db8:1::2/64 dev peer0 nodad
ip -n upstream link set peer0 up
for ip in 1.1.1.1 8.8.8.8 9.9.9.9 93.184.216.34; do
    ip -n upstream addr add "$ip/32" dev lo
    ip route add "$ip/32" via 192.0.2.2 dev lab0
done
systemd-run -q --unit=dot-test ip netns exec upstream python3 /root/src/tests/integration/dot_fixture.py
sleep 1
systemctl is-active --quiet dot-test
"""
# Deliver packets to tcpdump immediately so stopping a short capture cannot lose its last batch.
CONTROL = r"""
set -eu
systemd-run -q --unit=ft-capture tcpdump --immediate-mode -U -Q out -ni lab0 -w /root/control.pcap 'dst port 53'
sleep 1
systemctl is-active --quiet ft-capture
for addr in 192.0.2.2 2001:db8:1::2; do
    dig +tries=1 +time=1 @"$addr" control.example >/dev/null || true
    dig +tcp +tries=1 +time=1 @"$addr" control.example >/dev/null || true
done
sleep 1
systemctl stop ft-capture
for af in ip ip6; do for proto in tcp udp; do
    tcpdump -nr /root/control.pcap "$af and $proto" 2>/dev/null | grep -q .
done; done
tcpdump -nr /root/control.pcap 2>/dev/null | wc -l
"""
CAPTURE = r"""
systemd-run -q --unit=ft-window tcpdump --immediate-mode -U -Q out -ni any -w /root/window.pcap 'dst port 53 and not dst net 127.0.0.0/8 and not dst host ::1 or dst port 853'
sleep 1
systemctl is-active --quiet ft-window
"""
STOP = r"""
set -eu
sleep 1
systemctl is-active --quiet ft-window
systemctl stop ft-window
tcpdump -nr /root/window.pcap 'dst port 853' 2>/dev/null | grep -q .
tcpdump -nr /root/window.pcap 'dst port 53' 2>/dev/null | wc -l
"""


class Guest:
    def __init__(self, path, port):
        self.path = path
        self.ssh = ["ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=3",
                    "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR",
                    "-o", f"UserKnownHostsFile={path}/hosts", "-i", os.environ["FT_TEST_KEY"],
                    "-p", str(port), "ubuntu@127.0.0.1"]

    def run(self, cmd, data=None, check=True, timeout=180):
        result = subprocess.run(self.ssh + ["sudo bash -ec " + quote(cmd)], input=data,
                                capture_output=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f"VM exit {result.returncode}: " + (result.stdout + result.stderr).decode(errors="replace")[-1400:])
        return result.stdout.decode().strip()

    def wait(self):
        for _ in range(90):
            if self.run("echo online", check=False) == "online":
                return
            time.sleep(2)
        raise TimeoutError("Guest console unavailable")

    def upload(self):
        archive = subprocess.check_output(["tar", "cf", "-", "lib", "install.sh", "scripts",
                                            "tests/integration/dot_fixture.py", "docker-compose.yml",
                                            "VERSION", "docker/familytraffic"], cwd=ROOT)
        self.run("mkdir -p /root/src; tar xf - -C /root/src", archive)


def quote(value):
    import shlex
    return shlex.quote(value)


CONTEXT = """ETH0_MAC='52:54:00:12:34:56'
ETH0_METHOD='static'
ETH0_IP='10.0.2.15'
ETH0_MASK='255.255.255.0'
ETH0_NETWORK='10.0.2.0'
ETH0_GATEWAY='10.0.2.2'
ETH1_MAC='52:54:00:12:34:57'
ETH1_METHOD='static'
ETH1_IP='10.0.3.15'
ETH1_MASK='255.255.255.0'
ETH1_NETWORK='10.0.3.0'
SET_HOSTNAME='ft-opennebula-guest.edge-provider.example'
ETH0_DNS='192.0.2.2 192.0.2.3 192.0.2.4'
ETH0_SEARCH_DOMAIN=''
ETH1_DNS=''
ETH1_SEARCH_DOMAIN=''
"""
WAIT_CONTEXT = r"""
timeout 140 bash -ec '
    for service in one-context-local one-context-online one-context; do
        until systemctl is-active --quiet "$service"; do sleep 1; done
    done
    while test -d /run/one-context/one-context.lock; do sleep 1; done'
test "$(hostname)" = ft-opennebula-guest
"""


def context_image(work, name, contents):
    source = pathlib.Path(work) / name
    source.mkdir()
    (source / "context.sh").write_text(contents)
    image = source.with_suffix(".iso")
    subprocess.run(["genisoimage", "-quiet", "-R", "-J", "-V", "CONTEXT", "-o", image, source], check=True)
    return image


def replace_context(vm):
    image = context_image(vm.path, "updated", CONTEXT.replace("192.0.2.4", "192.0.2.6"))
    vm.run('test "$(blkid -s LABEL -o value /dev/sr0)" = CONTEXT; ! findmnt -rn -S /dev/sr0')
    with socket.socket(socket.AF_UNIX) as sock, sock.makefile("r") as stream:
        sock.settimeout(15)
        sock.connect(vm.path + "/qmp.sock")
        if "QMP" not in json.loads(stream.readline()):
            raise RuntimeError("Missing QMP greeting")

        def send(command, **arguments):
            sock.sendall((json.dumps({"execute": command, "arguments": arguments}) + "\r\n").encode())
            while True:
                reply = json.loads(stream.readline())
                if "event" not in reply:
                    if "return" not in reply:
                        raise RuntimeError(reply)
                    return

        send("qmp_capabilities")
        send("blockdev-open-tray", device="provider", force=True)
        send("blockdev-change-medium", device="provider", filename=str(image), format="raw")
    vm.run('udevadm settle; test "$(blkid -p -s LABEL -o value /dev/sr0)" = CONTEXT')


@contextlib.contextmanager
def guest(*, provider=False):
    base = pathlib.Path(os.environ["FT_TEST_BASE"]).resolve()
    if not base.is_file() or base.stat().st_mode & 0o222:
        raise ValueError("Require a read-only prepared qcow2 base")
    with tempfile.TemporaryDirectory() as work:
        overlay = pathlib.Path(work) / "node.qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
                        "-b", str(base), str(overlay)], check=True)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        args = ["qemu-system-x86_64", "-m", "1500" if provider else "896", "-smp", "2", "-display", "none",
                "-serial", f"file:{work}/boot.log", "-drive", f"file={overlay},if=virtio,format=qcow2"]
        nic = f"user,restrict=on,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{port}-:22"
        if provider:
            image = context_image(work, "initial", CONTEXT)
            args += ["-drive", f"file={image},format=raw,if=ide,index=2,media=cdrom,readonly=on,id=provider",
                     "-qmp", f"unix:{work}/qmp.sock,server=on,wait=off",
                     "-nic", nic + ",mac=52:54:00:12:34:56",
                     "-nic", "user,restrict=on,model=virtio-net-pci,mac=52:54:00:12:34:57,net=10.0.3.0/24"]
        else:
            args += ["-nic", nic]
        if os.access("/dev/kvm", os.W_OK):
            args += ["-enable-kvm", "-cpu", "host"]
        process = subprocess.Popen(args)
        try:
            vm = Guest(work, port)
            if provider:
                vm.ssh[1:1] = ["-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2"]
            vm.wait()
            if provider:
                vm.run(WAIT_CONTEXT)
            vm.upload()
            vm.run(SETUP.replace("DNS:dns.quad9.net", "DNS:dns.quad9.net,IP:93.184.216.34") if provider else SETUP)
            yield vm
        finally:
            process.terminate()
            process.wait(20)


FRESH = r"""
cd /root/src
export GHCR_IMAGE=familytraffic FT_IMAGE_TAG=proxy-security
sed '$d' install.sh >/root/src/lab.sh
source ./lab.sh
source_libraries >/dev/null
source lib/deployment_transaction.sh
export FT_SERVICE_MODE=proxy FT_HTTPS_PROXY_PORT=443 FT_VLESS_PUBLIC_PORT='' FT_HTTP_PLAIN_PORT='' FT_SOCKS_TLS_PORT='' FT_SOCKS_PLAIN_PORT=''
export ENABLE_PUBLIC_PROXY=true ENABLE_PROXY_TLS=true PROXY_NOTLS_ENABLED=false
export DOMAIN=proxy.example EMAIL=lab@proxy.example
export REALITY_DEST=example.com REALITY_DEST_PORT=443 VLESS_PORT=8443 DOCKER_SUBNET=172.29.2.0/24
export FT_INITIAL_PROXY_USERNAME=alice FT_INITIAL_PROXY_PASSWORD=controlled-synthetic
# No NTP, registry or ACME access is available on the isolated link.
timedatectl() { echo yes; }
docker() {
    if [[ $1 == compose && ${!#} == pull ]]; then command docker image inspect familytraffic:proxy-security >/dev/null
    elif [[ $1 == run && $3 == "$XRAY_IMAGE" ]]; then command docker run --rm --entrypoint xray familytraffic:proxy-security x25519
    else command docker "$@"; fi
}
run_deployment fresh "$INSTALL_ROOT"
configure_install_firewall ""
orchestrate_installation
phase verifying
complete_deployment
"""

CHECK_GUARD = r"""
cd /root/src
source lib/dns_policy.sh
dns_local_ok
if ! systemctl is-active --quiet NetworkManager; then
    resolvectl dns ens3 | grep -Eq '\(ens3\): 127\.0\.0\.1$'
fi
if [[ -f /root/fixture/interfaces.orig ]]; then
    ifquery --no-mappings ens3 | grep -Fxq 'dns-nameservers: 127.0.0.1'
    cmp /root/fixture/interfaces.orig <(sed '/^[[:space:]]*dns-nameservers /d' /etc/network/interfaces)
    cmp /root/fixture/gateway.orig <(ip -4 route show default)
    cmp /root/fixture/address.orig <(ip -4 -o addr show dev ens3 | awk '{print $4}')
fi
for addr in 192.0.2.2 2001:db8:1::2; do
    dig +tries=1 +time=1 @"$addr" blocked.example >/dev/null && exit 1
    dig +tcp +tries=1 +time=1 @"$addr" blocked.example >/dev/null && exit 1
done
getent ahostsv4 "test-$(date +%s%N).example" | grep -q 93.184.216.34
docker exec familytraffic nslookup example.org >/dev/null
"""
CACHE = r"""
cd /root/fixture
test "$(dig +short @127.0.0.1 shared.example)" = 93.184.216.34
before=$(grep -c '06736861726564' queries)
docker exec familytraffic nslookup -type=A shared.example | grep -q 93.184.216.34
after=$(grep -c '06736861726564' queries)
test "$before" -gt 0
test "$before" = "$after"
"""
FAILOVER = r"""
cd /root/src
source lib/dns_policy.sh
ip -n upstream addr del 1.1.1.1/32 dev lo
dns_probe healthy.example
dns_lookup_ok single.example
ip -n upstream addr add 1.1.1.1/32 dev lo
python3 -B - <<'PY'
from lib.managed_dns import probe_dot
import ssl
try:
    probe_dot("1.1.1.1","invalid.example","invalid.example")
except ssl.SSLCertVerificationError:
    pass
else:
    raise RuntimeError("Wrong server name accepted")
PY
dns_lookup_ok stale.example
systemctl stop dot-test
sleep 3
dns_lookup_ok stale.example
dns_check absent.example && exit 1 || test $? = 2
systemctl kill -s SIGKILL familytraffic-unbound
sleep 4
dns_local_ok
systemd-run -q --unit=dot-test ip netns exec upstream python3 /root/src/tests/integration/dot_fixture.py
sleep 2
dns_check recovered.example
"""
LOAD = r"""
cd /root/src
source lib/dns_policy.sh
seq 1 2000 | sed 's/^/load-/;s/$/.example/' | dig +tries=1 +time=5 +short @127.0.0.1 -f - >/root/load
test "$(grep -cx 93.184.216.34 /root/load)" -eq 2000
dns_check loaded.example
systemctl show familytraffic-unbound -p MemoryPeak -p NRestarts
grep VmHWM /proc/$(systemctl show familytraffic-unbound -p MainPID --value)/status
awk '$1=="oom_kill"{print $2}' /proc/vmstat
"""

PROMPT = r"""
cd /root/src
timedatectl() { echo yes; }
export -f timedatectl
export COMPOSE_ANSI=never COMPOSE_PROGRESS=plain
menu() { printf '%b' "$1" | script -qec 'bash install.sh' /dev/null > /root/menu.log; }
"""
CANCEL = r"""
cd /opt/familytraffic
sha256sum .env data/users.json config/nginx/nginx.conf config/xray_config.json >/root/baseline
cd /root/src
if bash install.sh </dev/null >/root/rejected 2>&1; then exit 1; fi
grep -q 'interactive terminal' /root/rejected
! grep -q 'To retry installation' /root/rejected
menu '3\n'
menu '\n'
menu '2\n9443\n\nno\n'
menu '2\n22\n' && exit 1
grep -q 'Reserved port' /root/menu.log
cd /opt/familytraffic
sha256sum -c /root/baseline
"""
CHANGE = r"""
cd /opt/familytraffic
sha256sum data/users.json >/root/users
cd /root/src
menu '2\n9443\n\nYES\n'
grep -q 'Deployment verified' /root/menu.log
cd /opt/familytraffic
sha256sum -c /root/users
grep -q ':9443' data/clients/alice/http_config.txt
test -z "$(ss -H -ltn 'sport = :443')"
test -n "$(ss -H -ltn 'sport = :9443')"
ufw status | grep -q '^9443/tcp '
if ufw status | grep -q '^443/tcp '; then exit 1; fi
sha256sum .env data/users.json config/nginx/nginx.conf config/xray_config.json >/root/active
docker inspect --format '{{.Image}}' familytraffic >/root/image
"""
ROLLBACK = r"""
cp lib/deployment_transaction.sh /root/saved.sh
trap 'cp /root/saved.sh /root/src/lib/deployment_transaction.sh' EXIT
sed -i '/^check_generation() {/a\    return 1' lib/deployment_transaction.sh
if menu '2\n8449\n\nYES\n'; then exit 1; fi
grep -q 'Previous deployment restored' /root/menu.log
cd /opt/familytraffic
sha256sum -c /root/active
test "$(docker inspect --format '{{.Image}}' familytraffic)" = "$(cat /root/image)"
ufw status | grep -q '^9443/tcp '
test ! -e .reinstall-pending
"""
TRAFFIC = r"""
cd /opt/familytraffic
curl --silent --fail --resolve proxy.example:9443:127.0.0.1 --proxy https://proxy.example:9443 \
    --proxy-user alice:controlled-synthetic https://example.com | grep -qx fixture
test "$(curl -s --resolve proxy.example:9443:127.0.0.1 --proxy https://proxy.example:9443 \
    --output /dev/null -w '%{http_connect}' https://example.com/ || true)" = 407
grep -q FT_AUTH_FAILURE logs/xray/auth.log
"""
OUTAGE = r"""
cp lib/deployment_transaction.sh /root/saved.sh
trap 'cp /root/saved.sh /root/src/lib/deployment_transaction.sh' EXIT
sed -i '/^check_generation() {/a\    systemctl stop dot-test\n    systemctl restart familytraffic-unbound\n    sleep 1' lib/deployment_transaction.sh
if menu '1\nYES\n'; then exit 1; else test $? = 2; fi
backup=$(cat /opt/familytraffic/.reinstall-pending)
test "$(jq -r .phase "$backup/state.json")" = pending
nft list table inet familytraffic_dns
systemd-run -q --unit=dot-test ip netns exec upstream python3 /root/src/tests/integration/dot_fixture.py
cp /root/saved.sh lib/deployment_transaction.sh
sleep 3
menu '2\nYES\n'
test ! -e /opt/familytraffic/.reinstall-pending
"""
PROBES = r"""
source lib/dns_policy.sh
dns_lookup_ok() { return 1; }
if dns_check localfailure.example; then exit 1; else test $? = 1; fi
systemctl stop dot-test
if dns_probe preflight.example; then exit 1; else test $? = 2; fi
systemd-run -q --unit=dot-test ip netns exec upstream python3 /root/src/tests/integration/dot_fixture.py
sleep 2
"""
RELOAD = r"""
if systemctl is-active --quiet NetworkManager; then
    nmcli device reapply ens3
elif [[ -f /root/fixture/interfaces.orig ]]; then
    systemctl restart systemd-resolved
else
    networkctl renew ens3
fi
ufw reload
systemctl is-active --quiet familytraffic-dns-guard
"""


def run_matrix():
    with guest() as negative:
        control = int(negative.run(CONTROL))
        if control < 4:
            raise RuntimeError("Missing capture controls")
    evidence = {"control_packets": control, "cases": {}}
    with guest() as vm:
        def check(name, command):
            print("Checking", name, flush=True)
            try:
                return vm.run(command, timeout=300)
            except RuntimeError:
                print(vm.run("tail -8 /root/menu.log 2>/dev/null || true", check=False))
                raise

        check("fresh", FRESH)
        check("cancel", PROMPT+CANCEL)
        evidence["cases"][1] = True
        check("capture", CAPTURE)
        check("replace", PROMPT+CHANGE)
        evidence["cases"][2] = True
        check("rollback", PROMPT+ROLLBACK)
        check("new management session", "systemctl is-active ssh")
        evidence["rollback_matches"] = True
        evidence["cases"][3] = True
        check("CONNECT", TRAFFIC)
        evidence["cases"][4] = True
        check("cache", CACHE)
        # Unbound emits per-thread cache counters on a controlled shutdown.
        hits = check("cache counters", r"""
systemctl restart familytraffic-unbound
sleep 1
journalctl -u familytraffic-unbound --no-pager -o cat | sed -nE 's/.* queries, ([0-9]+) answers from cache.*/\1/p' | tail -1
""")
        evidence["shared_cache_hits"] = int(hits)
        check("delayed UDP reply", "dig +time=4 +tries=1 +short @127.0.0.1 delayed.example A | grep -Fxq 93.184.216.34")
        check("reload", RELOAD+CHECK_GUARD)
        check("provider and local failures", FAILOVER+CHECK_GUARD)
        check("stale age limit", AGE_BOUNDARY)
        evidence["cases"][6] = True
        evidence["cases"][7] = True
        check("pending and retry", PROMPT+OUTAGE+PROBES)
        evidence["cases"][8] = True
        memory = check("memory", LOAD)
        print(memory, flush=True)
        evidence["oom_kills"] = int(memory.splitlines()[-1])
        evidence["cases"][9] = True
        packets = int(check("capture before reboot", STOP))
        vm.run("systemctl reboot", check=False)
        time.sleep(6)
        vm.wait()
        check("boot", "systemctl is-active --quiet familytraffic-dns-guard; nft list table inet familytraffic_dns")
        check("capture after reboot", CAPTURE)
        check("restore peer", SETUP)
        # A static guest can query before the peer exists. Keep capturing during Unbound's retry interval.
        check("automatic DNS recovery", r"""
cd /root/src
source lib/dns_policy.sh
dns_local_ok
timeout 30 bash -c 'until getent ahostsv4 "boot-$(date +%s%N).example" | grep -q 93.184.216.34; do sleep 1; done'
""")
        check("post-boot guard", CHECK_GUARD)
        evidence["external_port_53_packets"] = packets + int(check("finish capture", STOP))
        evidence["cases"][5] = True
    print(evidence, flush=True)
    return evidence

AGE_BOUNDARY = r"""
cd /root/src
source lib/dns_policy.sh
dns_lookup_ok stale-bound.example
systemctl stop dot-test
sleep 3
dns_lookup_ok stale-bound.example
timedatectl set-ntp false
original=$(date +%s)
date -s "@$((original+86410))" >/dev/null
if dig +tries=1 +time=5 +short @127.0.0.1 stale-bound.example | grep -q 93.184.216.34; then exit 1; fi
date -s "@$((original+8))" >/dev/null
systemd-run -q --unit=dot-test ip netns exec upstream python3 /root/src/tests/integration/dot_fixture.py
sleep 2
systemctl restart familytraffic-unbound
sleep 2
dns_lookup_ok post-clock.example
"""


def mode_case(mode):
    with guest() as vm:
        before = vm.run("sha256sum /etc/resolv.conf")
        script = FRESH.replace("FT_SERVICE_MODE=proxy", "FT_SERVICE_MODE=" + mode)
        script = script.replace("FT_VLESS_PUBLIC_PORT=''", "FT_VLESS_PUBLIC_PORT=8447")
        script = script.replace("export FT_INITIAL_PROXY_USERNAME", "# export FT_INITIAL_PROXY_USERNAME")
        if mode == "vpn":
            script = script.replace("FT_HTTPS_PROXY_PORT=443", "FT_HTTPS_PROXY_PORT=''")
            script = script.replace("ENABLE_PUBLIC_PROXY=true ENABLE_PROXY_TLS=true",
                                    "ENABLE_PUBLIC_PROXY=false ENABLE_PROXY_TLS=false")
            script = script.replace("DOMAIN=proxy.example", "DOMAIN=''")
        vm.run(script, timeout=300)
        vm.run("test -n \"$(ss -H -ltn 'sport = :8447')\"")
        if mode == "vpn":
            if before != vm.run("sha256sum /etc/resolv.conf"):
                raise RuntimeError("VPN-only install changed resolver settings")
            vm.run("! nft list table inet familytraffic_dns")
        else:
            vm.run(CHECK_GUARD)
            vm.run("cd /root/src; source lib/service_modes.sh; load_service_settings /opt/familytraffic; source lib/proxy_security.sh; proxy_config_is_pending /opt/familytraffic/config/xray_config.json")
        print(mode, "fresh mode verified", flush=True)


def refresh_management_dns(vm):
    if vm.run("test -f /root/fixture/interfaces.orig && echo static", check=False) == "static":
        vm.run("systemctl restart systemd-resolved")
        vm.run(CHECK_GUARD)
        return
    if vm.run("systemctl is-active NetworkManager", check=False) != "active":
        vm.run("networkctl renew ens3")
        time.sleep(3)
        vm.run("networkctl status --json=short ens3 | jq -e '.DHCPv4Client != null'")
        vm.run(CHECK_GUARD)
        return
    # Run inside the guest so the command can complete while the SSH link is down.
    vm.run("systemd-run -q --unit=lab-renew --on-active=1s nmcli connection up netplan-ens3")
    time.sleep(6)
    vm.wait()
    vm.run("nmcli -g DHCP4.OPTION device show ens3 | grep -q lease_time")
    vm.run(CHECK_GUARD)


def failed_boot(vm):
    vm.run("echo invalid > /etc/familytraffic-dns.nft; systemctl reboot", check=False)
    time.sleep(6)
    vm.wait()
    vm.run("""
systemctl is-failed --quiet familytraffic-dns-guard
if systemctl start docker; then exit 1; fi
if systemctl is-active --quiet docker; then exit 1; fi
if ss -H -ltn 'sport = :9443' | grep -q .; then exit 1; fi
""")


def fault_cases(vm):
    vm.run(PROMPT + FAULTS, timeout=360)
    vm.run(TRAFFIC)


FAULTS = r"""
cp lib/deployment_transaction.sh /root/safe.sh
trap 'cp /root/safe.sh lib/deployment_transaction.sh' EXIT
sha256sum /opt/familytraffic/{.env,data/users.json,config/xray_config.json,config/nginx/nginx.conf} >/root/digest
sed -i '/^    deployment_snapshot unchanged/i\    printf x >> "$BACKUP/manifest.json"' lib/deployment_transaction.sh
if menu '2\n9553\n\nYES\n'; then exit 1; fi
grep -q 'Manifest checksum mismatch' /root/menu.log
sha256sum -c /root/digest
test ! -e /opt/familytraffic/.reinstall-pending
echo "damage rejected"
for point in dns services; do
    cp /root/safe.sh lib/deployment_transaction.sh
    if [[ $point == dns ]]; then
        sed -i '/^        dns_activate .*|| return 1/a\        kill -TERM "$$"' lib/deployment_transaction.sh
    else
        sed -i '/^    apply_endpoints .*|| return 1/a\    kill -TERM "$$"' lib/deployment_transaction.sh
    fi
    if menu '2\n9553\n\nYES\n'; then exit 1; fi
    grep -q 'Previous deployment restored' /root/menu.log
    sha256sum -c /root/digest
    test ! -e /opt/familytraffic/.reinstall-pending
    echo "$point interruption restored"
done
cp /root/safe.sh lib/deployment_transaction.sh
sed -i '/^        dns_activate .*|| return 1/a\        return 1' lib/deployment_transaction.sh
sed -i '/^restore_generation() {/a\    return 1' lib/deployment_transaction.sh
if menu '2\n9553\n\nYES\n'; then exit 1; else test $? -eq 2; fi
test -e /opt/familytraffic/.reinstall-pending
nft list table inet familytraffic_dns | grep -q 'udp dport 53 drop'
cp /root/safe.sh lib/deployment_transaction.sh
menu '1\nYES\n'
grep -q 'Previous deployment restored' /root/menu.log
test ! -e /opt/familytraffic/.reinstall-pending
sha256sum -c /root/digest
echo 'failed restore guarded and retried'
"""


def legacy_case():
    with guest() as vm:
        vm.run(FRESH.replace("FT_SOCKS_TLS_PORT=''", "FT_SOCKS_TLS_PORT=1080"), timeout=300)
        vm.run(PROMPT + r"""
cd /opt/familytraffic
sed -i -E '/^FT_(SERVICE_MODE|.*_PORT|MANAGED_DNS|DNS_CONFIG_SHA256)=/d' .env
sha256sum data/users.json /etc/resolv.conf /etc/familytraffic-dns.nft >/root/legacy
cd /root/src
menu '1\nYES\n'
grep -q 'Deployment verified' /root/menu.log
cd /opt/familytraffic
if grep -q '^FT_MANAGED_DNS=' .env; then exit 1; fi
sha256sum -c /root/legacy
""")
        print("legacy recovery retained the original host policy", flush=True)

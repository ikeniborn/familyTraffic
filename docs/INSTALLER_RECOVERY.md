# Installer firewall and deferred proxy setup

## Recover the selected services

Keep the deployment's `.env`, nginx configuration, Xray configuration, user database and keys together.
The `FT_SERVICE_MODE` value and the five `FT_*_PORT` fields describe the selected external services. Empty port fields disable individual endpoints.
A proxy-only installation has no Reality keys. A healthy proxy with no users has a private setup account and a blocking route.

Run the installer from a complete, reviewed checkout. Keep a second management session open during changes.

```bash
sudo bash install.sh
```

| Existing deployment | Effect |
|---|---|
| Enter, 3 or timeout | Exit without applying a change. |
| 1 — Recover saved settings | Reconcile the current service mode, enabled ports and saved DNS policy. A missing DNS marker keeps legacy host resolution. |
| 2 — Reinstall and select ports | Enter a new TCP port for each enabled service or press Enter to keep its value. Proxy and combined modes enable managed DNS even when ports stay unchanged. |

Review the proposed endpoints, interruption warning and backup location.
For recovery, reinstall, restoration and retry, type the full word `yes` in any letter case.
A single `y` or a typo repeats the question. Press Enter or type `no` to cancel.
During fresh setup, ordinary yes/no prompts also accept `y` and `n` in either case. Enter selects the displayed default.
Cancellation, EOF and noninteractive reruns cannot authorize changes. Old cleanup flags cannot remove a deployment.
If saved settings, listener ownership or legacy resources conflict, resolve the reported discrepancy first.
Do not delete the database or the previous configuration. Recovery needs the deployment's local Docker image and matching files.
Use the separate security reconciler below when an older image needs an upgrade.

The installer acquires deployment and user locks. It saves a private snapshot under `/var/backups/familytraffic/<id>`.
Treat the backup as a secret. It can contain private keys, client credentials and network profiles.
Keep earlier backups until verification is complete. A local activation error returns failure even after a successful rollback.
After a port change, update client profiles from the regenerated exports. An existing account keeps its credentials.

## Managed DNS and interrupted work

Fresh proxy and combined installs use a shared Unbound cache. VPN-only setup keeps the host DNS policy.
A successful managed installation records `FT_MANAGED_DNS=1` in the deployment's `.env`.
The host and host-network container use loopback. Unbound verifies Cloudflare, Google and Quad9 over TCP 853.
Check time synchronization, the system CA store, TCP 853 access, and available RAM first.
The installer refuses unsupported resolver owners, conflicting listeners, split DNS or incompatible firewall management.
It supports static resolver files and compatible NetworkManager and systemd-resolved configurations.
Review the active profiles before proceeding. Automatic DNS from DHCP is ignored on managed profiles.
On NetworkManager hosts, keep DNS settings in the active connection profile.
A separate Netplan override can add external servers back to that profile and trigger a rollback.

On a Netplan host with systemd-networkd and systemd-resolved, the installer checks each interface that supplies DNS.
The active network profile must be visible in the JSON output of networkctl.
The installer saves the current DNS addresses and backs up each affected drop-in before activation.
It applies loopback DNS to the running link with resolvectl. It does not restart the link or edit Netplan YAML.
For subsequent boots, it installs `/etc/systemd/network/<profile>.network.d/99-familytraffic-dns.conf`.
This file disables DNS from DHCPv4, DHCPv6 and IPv6 router advertisements. Other network settings stay in effect.

On an ifupdown host, a running networkd service can report the active interface as unmanaged.
The installer checks the ifupdown state and the executable resolved hook in `/etc/network/if-up.d/`.
It supports a single static IPv4 stanza per affected interface in the root-owned file `/etc/network/interfaces`.
The stanza must have one `dns-nameservers` line that matches the active link DNS.
The installer tests the proposed change with ifquery and backs up the file before activation.
It replaces only the DNS line and updates the running resolver without cycling the link.
Rollback restores the original file and the previous DNS addresses.

If the installer reports `Unsupported per-link DNS owner` or `Review split DNS before activation`, inspect the resolver and link ownership from the current SSH session.

```bash
readlink -f /etc/resolv.conf
resolvectl dns
resolvectl domain
networkctl --json=short list
if command -v ifquery >/dev/null; then ifquery --no-mappings --state; fi
```

Compare the two resolver lists by interface. The catch-all route `~.` alone is supported.
Both a search suffix such as `office.example` and a route such as `~office.example` can direct queries to a link's DNS servers.
Check whether those servers answer private names before switching to public upstreams.
Keep settings required by private networks or VPNs. Resolve unknown owners, conflicting overrides or split DNS requirements before retrying.
Keep the resolver symlink and backup intact. A failure during this check occurs before DNS activation.

The RRset and message caches are sized at 64 MiB and 32 MiB. Allow additional memory for the process and other services.
If Unbound supports `discard-timeout`, the installer sets it to 4,000 ms to match the local lookup check.
This keeps a local UDP client eligible for a reply while Unbound tries another encrypted provider.
The [Unbound manual](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html#unbound-conf-discard-timeout) explains why a late upstream answer can arrive after the local client has been dropped.
After refresh failure or delay, an eligible entry can remain usable for at most 86,400 seconds past expiry.
Entries can be evicted earlier. Restarting Unbound clears the cache.
The dedicated nftables output table blocks external UDP and TCP destination port 53 over IPv4 and IPv6.
This affects every host process and host-network container, including applications with hard-coded DNS servers.
The table leaves forwarded networks and SSH input rules alone. Docker startup requires the DNS guard.
Client DNS settings and the route to the proxy remain independent of this host policy.

If encrypted providers stop responding, uncached queries can fail. The guard stays active.
After a complete outage, Unbound can temporarily return `SERVFAIL` while it retries the providers.
Check a fresh name again after connectivity returns. Keep the DNS guard active during recovery.
Exit status 2 during verification indicates unfinished work. Read the reported backup's `state.json`.
Keep the `.reinstall-pending` marker. Run the installer again in a terminal.
Choose 2 to retry verification after an outage. A retry may restart Unbound to clear failed upstream state.
Choose 1 to restore the previous snapshot after an interruption. This can restore a plaintext resolver.
Do not make concurrent configuration or account changes during recovery.
If restoration fails, keep the backup and guard. Investigate the failed step before retrying.

Verify a second SSH connection and the expected public ports. On a managed host, inspect the policy and test both DNS paths.

```bash
sudo systemctl is-active familytraffic-dns-guard familytraffic-unbound
sudo nft list table inet familytraffic_dns
resolvectl dns
dig @127.0.0.1 example.org A
sudo docker exec familytraffic cat /etc/resolv.conf
sudo docker exec familytraffic nslookup example.org
sudo familytraffic-security check
```

Skip the resolved query on static hosts without systemd-resolved. Never inject outages on a live server.

## SSH and UFW

The installer accepts one trusted IPv4 or IPv6 address or CIDR. This source can
reach all inbound host ports over all protocols in its address family. Leave the
field empty to allow TCP port 22 from any address. For unattended installation,
set `FT_SSH_ALLOW_FROM` to the trusted source or to an empty string for the SSH default.

The installer also preserves the current SSH peer on its actual TCP port, including
when sudo removed `SSH_CONNECTION` from its environment. It places these managed
permissions before existing blocking rules. Existing service and operator rules
remain in place. Repeating setup with the same source does not duplicate the grant.

For an active firewall, each affected address family's input chain is replaced
in one iptables-restore transaction. Output and forwarding chains remain unchanged.
The installer retains current live rules, including entries added outside UFW.
It validates both replacements before applying either one. If writing
or applying rules fails, it restores the saved files and previous live input rules.
IPv4 and IPv6 replacements are separate transactions with recovery on failure.
An inactive firewall is enabled only after the requested inbound permissions pass
verification. Invalid input or an application failure still stops installation;
ordinary existing-rule conflicts are resolved automatically.

Reinstallation retires superseded project grants. Custom grants require operator review.

```bash
sudo env FT_SSH_ALLOW_FROM=192.0.2.7 ./install.sh
sudo env FT_SSH_ALLOW_FROM= ./install.sh
```

## Proxy users after installation

Selecting public proxies still configures TLS, nginx listeners, private Xray
receivers, UFW, and authentication monitoring. Installation no longer requires
the first user. The selected TLS and no-TLS modes are preserved.

Until a proxy-enabled user exists, a private setup credential keeps authentication
enabled and a first routing rule blocks both proxy receivers through the blackhole
outbound. This credential is not a saved user and is not exported as a client
configuration. Empty HTTP accounts are never used as an enabled proxy configuration.

Create users after installation and choose VPN, proxy, or both:

```bash
sudo familytraffic add-user alice
```

When creating a proxy-enabled user (`proxy` or `both`), a 32-character hexadecimal
proxy password is generated by default. To restore an existing username and password
on a new server with the same domain, choose the custom password option during
creation (16–128 ASCII characters: letters, digits, `.`, `_`, `+`, `-`) or supply
the password via stdin:

```bash
printf '%s\n' "$PREVIOUS_PROXY_PASSWORD" | sudo familytraffic add-user alice proxy --proxy-password-stdin
```

When `--proxy-password-stdin` is used, stdin is reserved for the password (other
prompts read from `/dev/tty`, or use defaults when no terminal is attached; in
`both` service mode without a terminal, pass `proxy` or `both` explicitly) and
the command omits the proxy password and proxy URIs from its output, showing the
saved proxy configuration directory path instead (in `both` mode, VPN/VLESS
details are still displayed).

A VPN-only user receives no proxy password and leaves the setup lock in place.
The first proxy-enabled user replaces the private setup credential and removes
the blocking rule. Proxy service then accepts that user's credentials without
reinstallation. Anonymous requests remain rejected.

`FT_INITIAL_PROXY_USERNAME` (with optional `FT_INITIAL_PROXY_PASSWORD`) remains supported for explicit unattended provisioning.
Removing the last proxy-enabled user is permitted. The removal transaction restores
the closed setup state before committing the empty users database. Anonymous and
previous credentials cannot reach proxy destinations. A later proxy-enabled user
reactivates access. Failed application or persistence restores the previous user
and configuration. Concurrent removals are serialized and can remove every user.

## Journal-only hosts

Some Debian hosts enable the sshd Fail2ban jail without `/var/log/auth.log`.
When the effective SSH backend is `auto` and its log path is the standard auth
log, installation writes `jail.d/familytraffic-sshd.local` with `backend = systemd`.
Fail2ban's own parser resolves distribution includes and backend substitutions.
Custom backends and custom log paths remain unchanged.

## Recover an incomplete deployment

Preserve existing users, keys, configurations, and recovery backups. Do not rerun
fresh installation against an existing users database. Use the security reconciler
with the immutable identity of a reviewed local image.

```bash
sudo fail2ban-client -t
read -r -p "Reviewed local image ID: " reviewed_image_id
sudo familytraffic-security reconcile --image "$reviewed_image_id"
sudo familytraffic-security check
sudo familytraffic status
```

A recovery is verified only after a new SSH connection, healthy container state, security inspection,
and unchanged saved identity hashes.

The controlled authentication probe retries connection refusal during container
startup. It still requires an HTTP 407 response and a fresh matching journal
event. A listener that is not ready must not cause immediate deployment rollback.

Run the delayed-listener regression without Docker:

```bash
python3 tests/integration/test_security_probe_startup.py
```

## Focused verification

Use existing local application and test-node images. The integration tests create
only disposable containers. UFW runs in a separate network namespace.

```bash
bats tests/unit/test_installer_security_setup.bats tests/unit/test_pending_proxy_setup.bats tests/unit/test_proxy_fail2ban.bats
FT_TEST_IMAGE=familytraffic:proxy-auth-username python3 tests/integration/test_deferred_proxy.py
FT_UFW_TEST_IMAGE=familytraffic-security-node:local python3 tests/integration/test_installer_firewall.py
```

## Fail2ban trusted addresses

The installer accepts space-separated numeric IPv4/IPv6 addresses and CIDRs for SSH and proxy authentication exclusions. Set `FT_FAIL2BAN_ALLOWLIST` for noninteractive input. Empty input preserves existing exclusions. New entries extend each jail's current exclusions; repeated installations preserve them.

The installer stores exclusions in `/etc/fail2ban/jail.d/zz-familytraffic-allowlist.local`. This setting does not grant firewall access. Existing ban thresholds remain unchanged. Invalid addresses are rejected before this file is written.

## Disposable acceptance environment

Use a dedicated Ubuntu 24.04 cloud image in qcow2 format. Never attach a production disk.
Prepare a test-only SSH key for the cloud image's ubuntu account. The guest account needs passwordless sudo.
Use systemd-resolved on ens3, no swap and no automatic package upgrades.
Run the suite on separate images for networkd, NetworkManager and static ifupdown.
Use DHCP on the first two images. Name the NetworkManager connection netplan-ens3.
Give the test profile the addresses `192.0.2.53` and `2001:db8::53` as DNS servers before shutdown.
Use Netplan on the networkd base. On the NetworkManager base, set these addresses with nmcli on the named connection.
Restricted QEMU networking can omit DNS from its DHCP lease. The networkd test needs an existing per-link DNS setting.
On the third image, configure ens3 in `/etc/network/interfaces` with address `10.0.2.15/24` and gateway `10.0.2.2`.
Use the ifupdown resolved hook and one `dns-nameservers` line with two IPv4 addresses.
Keep networkd active with no matching profile for ens3. Confirm that ifquery reports `ens3=ens3` in its state output.
Before isolation, install docker.io, docker-compose-v2, dnsutils, ufw, nftables, tcpdump, unbound, jq, fail2ban, qrencode, certbot and openssl.
Install network-manager only on the NetworkManager base.
Disable the stock Unbound unit. Load the reviewed local familytraffic:proxy-security image into the guest.
Shut down the guest and make the base read-only. Point FT_TEST_BASE and FT_TEST_KEY at that image and the test private key.
Keep both files outside the checkout. The runner needs qemu-img, qemu-system-x86_64, tar and the OpenSSH client.

```bash
python3 tests/integration/test_reinstall_vm.py
```

Each case creates a temporary overlay with 896 MiB of RAM and restricted user networking.
A loopback-only SSH forward reaches the guest. The synthetic CA, TLS endpoints, fault injections and clock changes stay inside the guest.
The tests substitute a prepared certificate, the preloaded image and a clock synchronization response for external bootstrap services.
Test the live certificate and image supply paths separately before rollout.

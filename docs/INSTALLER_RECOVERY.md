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
| 1 — Recover saved settings | Reconcile the saved mode, ports and DNS policy. If `FT_MANAGED_DNS` is missing or `0`, host DNS stays unchanged. |
| 2 — Reinstall (ports and proxy DNS) | Review the enabled ports. In proxy and combined modes, choose encrypted DNS even if the ports stay unchanged. |

If the menu offers **Restore previous backup**, follow [Interrupted operations](#interrupted-operations) instead.

To enable managed DNS on an existing HTTPS proxy and keep port 443, follow these steps.

1. At **Choose an action [3]**, type **2**. Enter alone exits.
2. At **HTTPS port [443]**, press Enter. To change the port, enter a number from 1 to 65535.
3. At **Choose DNS**, press Enter to keep the current selection. The initial default is **Automatic**.
4. Check **CONFIGURATION SUMMARY**. Review the endpoint, DNS policy, possible interruption and backup location.
5. At **Reinstall?**, type **yes** and press Enter. Enter alone cancels the operation.
6. Wait for **Deployment verified**. Check the final endpoint and keep the backup path.

Before reinstalling a public proxy, check that its domain has an A record and no AAAA records.
Reinstall stops before activation if it finds an AAAA record or cannot verify the DNS response.
For VPN or numeric proxy connections, reinstall validates `SERVER_IP` in the staged settings.
If needed, it detects a replacement over IPv4. A failed lookup leaves the active files unchanged.
Recovery and backup restoration retain their existing DNS policy.

For an older MTProxy installation, use **Reinstall** or repeat MTProxy setup with the original fake domain.
Reinstall migrates the generated wildcard binding in the staged configuration. It preserves the secret and managed DNS settings.
Check the IPv4 forwarding rule behind NAT. If the local address changes, repeat MTProxy setup.
Update wildcard configurations before starting or restarting mtg or rotating secrets through the CLI.
Restoring an old backup can restore the wildcard binding. Check the listener and UFW rules after recovery.

For an existing profile with a broken numeric address, check `SERVER_IP` in `/opt/familytraffic/.env`.
Set it to the correct reachable IPv4 address or use **Reinstall** to replace an invalid value.
Regenerate the affected profile and import it again on the device. Replace `alice` with the account name.

```bash
sudo familytraffic regenerate alice
```

Regeneration does not rewrite `.env`. If QR generation is unavailable, use the new URI and discard old QR images.

Fresh setup and reinstall use the same service names and summary format. Reinstall keeps the saved accounts and skips disabled ports.
An invalid number repeats the port prompt in a terminal. Reserved, duplicate or busy ports still stop the operation before activation.
If you change port 443 to 9443, the review shows `HTTPS: proxy.example:9443 (was 443)`.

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

### Xray verification on a fresh install

The installer checks the mounted configuration with the Xray binary inside the running `familytraffic` container.
This check needs no separate image. The installer reports a rejection without printing raw Xray output.
If Xray fails while a required DNS group is unavailable, proxy and combined installations keep the guard and backup.
Follow [Interrupted operations](#interrupted-operations). If Xray still fails after DNS recovers, the retry rolls back and returns failure.

## Managed DNS and interrupted work

Fresh proxy and combined installs use a shared Unbound cache. VPN-only setup keeps the host DNS policy.
A successful managed installation records `FT_MANAGED_DNS=1` in the deployment's `.env`.
The host and host-network container use loopback. Unbound authenticates upstream servers using DNS over TLS on TCP 853.
Until first activation, the host keeps its previous DNS policy during package setup and server checks.
The installer probes the selected addresses over TLS. Other applications can still use the previous resolver until the DNS guard starts.
Check time synchronization, the system CA store, TCP 853 access, and available RAM first.
The installer refuses unsupported resolver owners, conflicting listeners, pre-existing private DNS routes or incompatible firewall management.

### Recover host time before DNS activation

A running NTP service can still have an unsynchronized clock.
Before preparing encrypted DNS, the installer checks the clock and waits up to 15 seconds for synchronization.
If the check fails, the installer stops before changing the active DNS policy.

1. Check the clock and time service. For systemd-timesyncd, inspect the selected server and its recent replies.

```bash
timedatectl
timedatectl timesync-status
sudo journalctl -u systemd-timesyncd -b -n 20
```

2. If the server times out, check outbound UDP port 123 and the return path. Use a reachable time source allowed by your host policy.
3. In a terminal, the installer can offer Cloudflare if systemd-timesyncd is active and has only fallback servers.
   Type **yes** to persist the change and restart the service. Press Enter to decline.
   Without a terminal, the installer only waits and prints recovery instructions.
4. If the installer stopped, confirm that the following command prints **yes** before running the installer again.

```bash
timedatectl show -p NTPSynchronized --value
```

The change affects the entire host. Cloudflare receives NTP requests at 162.159.200.1 or 162.159.200.123.
The original fallback servers follow these addresses. Explicit network or system NTP settings retain priority.
The installer leaves other time services and existing drop-ins alone.
If restart fails or synchronization remains unconfirmed after 30 seconds, the installer removes its new file and restarts the service.
If synchronization succeeds, the setting survives reboot and later deployment failures.

To undo a successful change, first confirm that the original servers are reachable.
Inspect `/etc/systemd/timesyncd.conf.d/60-familytraffic-ntp.conf`. Remove only the installer-created file.
Restart systemd-timesyncd and verify synchronization again.

### Choose DNS for the whole server

In the terminal, select a provider before confirming proxy or combined setup.
The choice affects every application using the shared resolver, including the VPN in combined mode.
It cannot fix a TCP timeout between a client and the proxy address.

| Choice | Where the resolver sends external queries |
|---|---|
| 1 — Automatic | Use the existing encrypted pool of Cloudflare, Google and Quad9. The installer reports the quickest authenticated reply during setup. [Unbound adapts to response times and timeouts](https://unbound.docs.nlnetlabs.nl/en/latest/reference/history/info-timeout-server-selection.html) during use. |
| 2 — Custom DNS servers | Enter the provider's endpoints. Then choose which domains to send to them. |

For **Custom DNS servers**, enter one to three distinct server IP addresses, separated by commas.
If you enter one address, add a second IP at **Backup DNS server IP** or type **yes** in any letter case to proceed without a backup.
Enter alone repeats this question. Keeping or recovering a saved choice skips it. The summary identifies a single-server group.
Enter the TLS certificate name from the provider for each address. Use a numeric IPv4 or IPv6 address and a DNS name.
URLs, plaintext DNS and certificates that fail authentication cannot supply a working endpoint.

Choose independent servers that support the same policy. Unbound can use any address in the group during normal operation.
Two IPs on one server can fail together. If only one of several servers passes verification, the installer warns that no backup is verified.
Check the reported IP and certificate name. If all servers in a group fail, uncached queries for that group cannot resolve.
The installer never adds a public provider to a custom group.

After entering the TLS names, choose **Domain routing**.

1. **All domains** (Enter) sends all external queries to your provider. Use this for a provider-managed catalog.
2. **Selected domains and subdomains** sends only matching queries to your provider. Other names use the automatic encrypted pool.

Saved Smart DNS settings appear under **Custom DNS servers**. Press Enter at the provider menu to keep the endpoints and routing unchanged.
For selected domains, use addresses outside the automatic pool. Enter names such as `example.org, example.net`.
Include a separate domain if a site needs assets or aliases elsewhere. A rule for `example.org` covers `www.example.org` and excludes `notexample.org`.
Use ASCII or Punycode. Omit schemes, paths and wildcards. The provider must support the requested destination.
Keep local names private. The installer rejects rules that overlap the OpenNebula guest suffix.
[Forwarding zones](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html#forward-zone-options) disable fallback to a broader zone on failure.

### Apply and recover a provider change

1. Keep a second SSH session open. Check the current resolver owner, outbound TCP 853 and the selected servers' TLS names.
2. Select **Reinstall** to edit the provider. Press Enter at the DNS menu to retain the entire saved choice, including domains.
   **Recover saved settings** skips DNS entry. Unattended fresh input retains Automatic. VPN-only setup keeps its existing DNS wizard.
3. Review the whole-server scope and the backup path. Expect a service restart. Confirm only the intended change.
4. Before activation, at least one authenticated server must respond in each required group. A failure at this point leaves the active DNS settings intact.
   In custom routing, an authenticated negative response at a domain apex can confirm that the group answers. It does not prove that the site works.
5. After activation, [verify DNS and proxy access](#verify-dns-and-proxy-access). Test a supported site and an unrelated site from the intended client.
   Check for the expected DNS answers and authenticated traffic. Confirm access again after the next scheduled network refresh or reboot.
6. If a group becomes unavailable during verification, keep the guard and follow [Interrupted operations](#interrupted-operations).
   With healthy DNS, a local activation error triggers automatic rollback. After a verified change, use **Reinstall** to choose a different provider.

The root-only `/etc/unbound/familytraffic.conf` contains the selection and rendered zones.
The installer seals the staged file with the backup and records its SHA-256 digest in `FT_DNS_CONFIG_SHA256` after verification.
Earlier managed deployments without a digest must match the original generated configuration to receive Automatic.
If the files disagree, stop and compare the saved deployment with the last verified backup.
Keep the guard, settings and backup together. Do not remove the marker or edit the generated zones to bypass this check.

### OpenNebula guests

The installer checks OpenNebula first if it finds `/etc/netplan/50-one-context.yaml`, `/run/one-context` or `/etc/one-context.d`.
Missing or conflicting evidence stops activation without a fallback to another owner.

| Component | Required state before first activation |
|---|---|
| Guest agent | Ubuntu 24.04 with `one-context` 6.10.0-1. The `one-context-local`, `one-context-online` and `one-context` services are active. The provider scripts are root-owned and executable. All three stages agree on the assigned hostname and nameservers. |
| Interfaces | The generated Netplan file is the only profile. Its static addresses match the active systemd-networkd configuration. No competing owner, override, per-link DNS server, search domain or DNS route is present. |
| NetworkManager | The service is active with `dns=none` and `unmanaged-devices=*`. All devices report `unmanaged`. |
| Hostname | The short name matches the guest hostname. Both the short and fully qualified names have loopback aliases in `/etc/hosts`. The assigned suffix has at least two labels. |
| Resolver | A regular, root-owned `/etc/resolv.conf` lists the provider nameservers in order, followed by one matching `domain` line. No separate search list is allowed. Active systemd-resolved reports those global servers and either that suffix or no global domain. |
| Listeners | Only systemd-resolved listens on port 53. It owns both TCP and UDP sockets on `127.0.0.53` and `127.0.0.54`. |

If you see `OpenNebula DNS conflict`, inspect the following state locally. Keep runtime context files private.

```bash
dpkg-query -W one-context
systemctl is-active one-context-local one-context-online one-context systemd-networkd systemd-resolved NetworkManager
networkctl status
nmcli -f DEVICE,STATE device status
ls -l /etc/resolv.conf
cat /etc/resolv.conf
resolvectl dns
resolvectl domain
sudo ss -luntp 'sport = :53'
```

Before activation, check for an unexpected listener, a symlink, conflicting resolved settings or a foreign hook at either managed path below.
Repeat runs verify the saved DNS marker, managed files, hooks and socket owners. The installer never overwrites a foreign hook.
The nftables rules file, both dedicated service units and the Docker dependency drop-in must match the generated contents and permissions exactly.
Repeat runs leave these four files in place.
If private DNS is required, keep the existing policy. Do not remove provider files or bypass a refusal.
The installer rechecks ownership before activation and uses the guest agent's lock during file changes and restoration.
If the context is busy, wait for the agent to finish. Leave its lock intact.

#### Package installation

If `unbound-checkconf`, `nft`, `dig` and the system CA bundle are available, the installer skips DNS package setup.
Otherwise, automatic installation on OpenNebula requires Unbound to be absent and the existing `/usr/sbin/policy-rc.d` to match the tested policy.
The policy must be a regular file with one link, owner and group `root:root` and mode `0755`.
Its entire content must be `exit 0` followed by one newline.
Do not replace an operator policy to pass this check.

The installer creates a temporary systemd preset and sets `SYSTEMD_OFFLINE=1` only for the package command.
It removes the preset and checks that the policy is unchanged.
Both distribution units, `unbound.service` and `unbound-resolvconf.service`, must remain inactive and disabled with no recorded start.
Conflicting units, overrides or preset priorities stop setup. Installed packages can remain after a failure or rollback.

#### Local names and provider updates

The host, Docker and Xray use the systemd-resolved listener at `127.0.0.1:53` over UDP and TCP.
It sends public queries to the shared `familytraffic-unbound` cache at `127.0.0.2:53`.
The stub has no cache or fallback servers. LLMNR and multicast DNS are off.
The short and qualified hostnames resolve locally. Unknown names under the assigned suffix return `NXDOMAIN` without reaching encrypted providers.
Unknown bare single-label A and AAAA queries stay local and can return `SERVFAIL`.
Bare TXT, SRV and HTTPS queries can reach encrypted providers.
Direct queries to the internal cache bypass the stub's single-label filter. Applications with their own encrypted resolvers can bypass this policy.

The nftables guard starts before the resolver switch and before `one-context-local` at boot.
It blocks external TCP and UDP port 53 over IPv4 and IPv6. Each provider rewrite can briefly interrupt DNS.
Two root-owned executable hooks in `/etc/one-context.d` atomically restore the regular resolver file after compatible writes.

| Stage | Provider writer | Managed hook |
|---|---|---|
| Local and online, once each | `loc-10-network` | `loc-11-familytraffic-dns` |
| Network | `net-15-hostname` | `net-16-familytraffic-dns` |

The installer leaves provider scripts, context files, Netplan, interface settings and `/etc/hosts` intact. It does not restart the management link.
After a reboot or provider update, check all three hook results and repeat the resolver checks above.

```bash
sudo journalctl -b -t one-contextd --no-pager -o cat | grep -E '^Script (loc-10-network|loc-11-familytraffic-dns|net-15-hostname|net-16-familytraffic-dns): Finished with exit code '
```

Expect exit code 0 after each writer and hook. Check for `nameserver 127.0.0.1` and the original `domain` in `/etc/resolv.conf`.
The resolved global server should be `127.0.0.2`, with the original suffix and `~.` as global domains.
An active agent alone does not prove DNS works. A failed hook, changed suffix or extra search domain can leave DNS unavailable while the guard remains active.
Keep the guard active. Ask the provider to restore compatible settings and regenerate the context.
Then [verify DNS and proxy access](#verify-dns-and-proxy-access).

### Other supported DNS owners

The installer supports static resolver files and compatible NetworkManager and systemd-resolved configurations.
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

If `/etc/resolv.conf` is a regular file and resolved reports per-link DNS, only one interface may supply DNS.
The file must belong to root, have one hard link and contain only plain `nameserver` lines and blank lines.
Use mode 644. The server addresses and their order must match both the global and interface lists in `resolvectl dns`.
The installer backs up both files and sets both to loopback DNS. Rollback restores both files.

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

### Shared cache and firewall guard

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

### Interrupted operations

If encrypted providers stop responding, uncached queries can fail. The guard stays active.
After a complete outage, Unbound can temporarily return `SERVFAIL` while it retries the providers.
Check a fresh name again after connectivity returns. Keep the DNS guard active during recovery.
Exit status 2 during verification indicates unfinished work. Read the reported backup's `state.json`.
Keep the `.reinstall-pending` marker. Run the installer again in a terminal.

| Interrupted operation | When to use it |
|---|---|
| 1 — Restore previous backup | Restore the verified snapshot after partial activation or interrupted restoration, including after reboot. Use this option to abandon pending verification. |
| 2 — Retry pending verification | Only at checkpoint `pending`, after encrypted connectivity returns. A retry may restart Unbound to clear failed upstream state. |
| Enter, 3 or timeout | Exit and keep the recovery record. |

At other checkpoints, including `applying-dns` and `restoring`, only explicit restoration is available.
DNS and proxy service can remain interrupted until recovery succeeds.
On OpenNebula, the snapshot includes both hook paths. Restoration checks the resolver and the previous hooks or their absence.
An already managed deployment keeps its guard. Restoring an unmanaged deployment releases the new guard only after resolver verification.
The installer removes the Docker dependency first, then the guard unit and finally its rules file.
**Plaintext DNS may resume after restoration.**
Do not make concurrent configuration or account changes during recovery.
If restoration fails, keep the backup and guard. Investigate the failed step before retrying.

### Verify DNS and proxy access

After the container starts, the installer waits for the local HTTPS landing page on each configured HTTPS and VLESS port.
A connection refusal can occur while nginx starts. The installer retries up to ten times at one-second intervals.
If verification fails, check the reported port and the final curl error or page mismatch before retrying.
This check uses loopback and the configured domain name. Verify external access separately.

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

Skip the resolved query on static hosts without systemd-resolved. For an existing proxy account, verify authenticated CONNECT and anonymous HTTP 407.
Never inject outages on a live server.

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
bats tests/unit/test_installer_security_setup.bats tests/unit/test_pending_proxy_setup.bats tests/unit/test_proxy_fail2ban.bats tests/unit/test_xray_verification.bats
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
Keep the base image and test key outside the checkout. The runner needs Python 3, qemu-img, qemu-system-x86_64, tar and the OpenSSH client.
Each case uses a temporary overlay, restricted user networking and a loopback-only SSH forward.
The synthetic CA, TLS endpoints, fault injections and clock changes stay inside the guest.
The tests substitute a prepared certificate, the preloaded image and a clock synchronization response for external bootstrap services.
Test the live certificate and image supply paths separately before rollout.

### Ordinary resolver guests

Run the suite on separate images for networkd, NetworkManager and static ifupdown.
Use DHCP on the first two images. Name the NetworkManager connection netplan-ens3.
Give the test profile the addresses `192.0.2.53` and `2001:db8::53` as DNS servers before shutdown.
Use Netplan on the networkd base. On the NetworkManager base, set these addresses with nmcli on the named connection.
Restricted QEMU networking can omit DNS from its DHCP lease. The networkd test needs an existing per-link DNS setting.
On the third image, configure ens3 in `/etc/network/interfaces` with address `10.0.2.15/24` and gateway `10.0.2.2`.
Use the ifupdown resolved hook and one `dns-nameservers` line with two IPv4 addresses.
On the ifupdown image, use a regular `/etc/resolv.conf` with the same two addresses in the same order.
Keep networkd active with no matching profile for ens3. Confirm that ifquery reports `ens3=ens3` in its state output.
Before isolation, install docker.io, docker-compose-v2, dnsutils, ufw, nftables, tcpdump, unbound, jq, fail2ban, qrencode, certbot and openssl.
Install network-manager only on the NetworkManager base.
Disable the stock Unbound unit. Load the reviewed local familytraffic:proxy-security image into the guest.
Shut down the guest and make the base read-only. Export `FT_TEST_BASE` and `FT_TEST_KEY` with the paths to that image and test private key.
Each guest uses 896 MiB of RAM.

```bash
python3 tests/integration/test_reinstall_vm.py
python3 -B tests/integration/test_dns_selection_vm.py -v
```

The DNS selection suite uses two isolated DNS over TLS endpoints alongside the simulated ordinary pool.
It blocks each endpoint in turn and checks where fresh names resolve. It also checks routing, certificate failures,
legacy migration, saved choices, outage recovery, configuration drift and rollback.
The reinstall suite checks rollback when the running Xray binary rejects a configuration with valid JSON.

### OpenNebula test guest

Prepare a separate Ubuntu 24.04 amd64 base. Install `genisoimage` on the runner. Allow 1500 MiB of RAM per guest.

1. Install the same guest tools as above, except Unbound. Include NetworkManager, ca-certificates and `one-context` 6.10.0-1.
2. Configure the [OpenNebula guest services and policy](#opennebula-guests). Let the agent generate the only Netplan profile and the regular resolver file.
3. Use only synthetic metadata. The [launcher](../tests/integration/reinstall_guest.py) supplies two static interfaces, ens3 and ens4, and changes the `CONTEXT` CD through QMP.
4. Prepare the [tested package policy](#package-installation) on this disposable base. Cache signed APT metadata, the Unbound package and all required dependencies for offline installation.
5. Load the reviewed local `familytraffic:proxy-security` image. Shut down the guest and make the base read-only.
6. Export `FT_TEST_BASE` for this image and `FT_TEST_KEY` for its test private key. Run the provider suite from the checkout root.

```bash
python3 -B tests/integration/test_opennebula_dns_vm.py -v
```

The five provider cases exercise fresh proxy and combined installs, conversion and repeat on port 443, per-domain routing, reboot, context refresh, refusals and rollback.
They check package state, local names, shared cache hits, delayed replies, failover, outage retry and explicit restoration after reboot.
Managed capture windows require encrypted traffic and zero external port 53 packets. Ordinary guest regressions cover VPN-only setup, legacy recovery and DNS rollback.

In a separate synthetic update, an extra search domain caused three hook refusals. A compatible update restored all three passes and proxy traffic.
An interrupted activation also required explicit restoration after reboot.

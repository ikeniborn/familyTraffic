---
chain:
  intent: docs/superpowers/intents/2026-12-16-opennebula-managed-dns-intent.md
review:
  spec_hash: 08e90da5702a8677
  last_run: 2026-12-16
  phases:
    structure: { status: passed }
    coverage: { status: passed }
    clarity: { status: passed }
    consistency: { status: passed }
  findings: []
---
# Managed DNS on OpenNebula guests

**Date:** 2026-12-16

## Scope and decisions

The [approved intent](../intents/2026-12-16-opennebula-managed-dns-intent.md) covers an Ubuntu guest with one OpenNebula hostname suffix.
The installer owns managed resolution and its rollback. The provider keeps ownership of the hostname, devices, routes and Netplan files.
Operators use the existing installer menu. No new switch, service mode, public listener or image is required.

| Decision | Evidence and trade-off |
| --- | --- |
| Use two ordered guest-agent hooks. | A file-only change disappears on reboot and regeneration. The hooks run after both writers. A watcher would add a service and a reaction delay. Editing packaged scripts would tie recovery to overwritten vendor files. |
| Keep the existing application endpoint. | A local negative zone alone still sends bare address questions upstream. A resolved listener filters them for host and container. This adds a dependency on the Ubuntu stub. |
| Suppress the two distribution services during package installation. | In a disposable guest, offline mode alone left both services enabled. A temporary preset plus offline mode kept both inactive and disabled. This route requires the tested package policy. |

## R1. Establish ownership before takeover

Apply this path only to managed DNS candidates. Preserve VPN-only behavior and legacy recovery with unmanaged DNS.
When OpenNebula network, runtime or hook markers are present, validate the provider before the generic NetworkManager and split DNS checks.
Stop on incomplete evidence. Never retry another owner after a provider conflict.

1. Require Ubuntu 24.04 with the installed one-context 6.10.0-1 package and its active context services.
   Check the trusted hook directory, network and hostname writers, and completed context stages.
2. Require the generated Netplan networkd profile and configured static interfaces with no DNS or routing domains on any link.
   Check active networkd state, the effective NetworkManager policy and device ownership. NetworkManager must leave DNS and devices unmanaged.
   Reject competing interface owners and conflicting resolved settings.
3. Read only the required literal hostname and network fields from the three protected runtime context files.
   Do not execute, copy into the backup, or print their contents. Reject duplicate or malformed selected fields, search lists and disagreement between stages.
   Match the short hostname and qualified name to loopback aliases in the local hosts database.
   Accept a validated multi-label hostname suffix. Use no provider-specific name or server address constant.
4. Require a regular, root-owned resolver file. Before activation, require the provider nameservers and exactly the assigned domain.
   Allow an empty global domain during initial resolved discovery or that single matching domain.
   Reject any unrelated server, suffix, DNS route, listener, symlink or conflicting managed file.
   On repeat runs require the managed marker, the expected local configuration, verified hooks and the managed listeners.
5. Bind the validated owner and suffix to staging. Recheck them against the snapshot before changes.
   On refusal, identify the failing condition without logging context values. Point the operator to the resolver and link checks.

The acceptance check exercises both initial discovery states and a saved deployment.
Incompatible ownership, per-link DNS, conflicting domains or changed staging inputs must prevent takeover and preserve the original files.

## R2. Stage packages without starting another resolver

Keep the existing fast path for installed dependencies. Keep existing package behavior for other DNS owners.
For the tested OpenNebula guest with missing Unbound and an existing policy, require the trusted regular permissive policy containing only `exit 0`.
Reject an unknown policy, competing units, overrides or preset precedence that could defeat suppression.
Never replace the policy or change its metadata.

1. Create a private, uniquely named runtime [systemd preset](https://www.freedesktop.org/software/systemd/man/255/systemd.preset.html) disabling only `unbound.service` and `unbound-resolvconf.service`.
2. Limit offline service handling to the dependency installation command. Remove only the new preset on success, failure and handled interruption.
3. Reload unit definitions. Verify that both distribution units are inactive and disabled and that the policy is unchanged.
   Stop before DNS activation if any check fails. Package provisioning can leave installed dependencies available for retry.

Verify both units have zero start timestamps during a clean installation. Check the policy bytes, ownership and mode and the absence of a leftover preset.
Exercise a failing package command separately.

## R3. Keep the shared cache and protect local names

The installer keeps the existing host, Docker, Xray and proxy DNS endpoint at `127.0.0.1:53`.
On the new path, [systemd-resolved](https://www.freedesktop.org/software/systemd/man/255/resolved.conf.d.html) owns this additional UDP and TCP listener.
Use only `127.0.0.2` as its upstream. Reset server and domain lists, route the root and retain the assigned search suffix.
Disable fallback servers, stub caching, single-label unicast address queries, LLMNR and multicast DNS. Keep local hosts lookup enabled.

Bind managed Unbound only to `127.0.0.2:53` for this path.
Add an [Unbound local zone](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html) with the `always_nxdomain` action for the validated suffix.
Keep authenticated TLS forwarding, the shared cache, delayed UDP behavior and existing failover policy.
Write the regular resolver file atomically with the local application endpoint and one domain.
Preserve the hostname and both local aliases. Unknown names in the suffix cannot use the encrypted forwarders.

Verify the active stub and Unbound sockets, configuration, resolver state, guard and local aliases independently of upstream availability.
Test host and container lookups against controlled TLS peers. Verify a repeated name uses the shared cache and a new name survives one peer failure.
Verify zero suffix questions and zero bare A or AAAA questions upstream.
Bare TXT, SRV and HTTPS queries can use the encrypted upstream. The policy covers clients using the managed path.
It cannot constrain arbitrary direct queries to the internal cache or application-specific encrypted resolvers.

## R4. Preserve managed DNS across provider writes

Install executable, root-owned hooks in `/etc/one-context.d`.
Run the local hook after `loc-10-network` during local and online processing. Run the network hook after `net-15-hostname`.
Use the validated suffix and replace the regular resolver file atomically. Keep the hooks independent of the checkout and the application container.
Never edit provider scripts, context files, Netplan, interface settings or the hosts database.
Detect incompatible inputs and report a conflict. Do not adopt a new private namespace automatically.

Load the existing nftables guard before early provider networking. Keep Docker dependent on the guard.
The guard blocks external TCP and UDP port 53 over both IP families while the provider rewrites the file.
Lookups can fail briefly during regeneration. The hooks must restore the local endpoint and original suffix after compatible changes.
A failed hook can leave DNS unavailable. Verify actual resolver state instead of relying on the agent's exit status.

Test a real reboot and a changed synthetic context on a two-interface guest. Confirm the new context was processed.
Check the hook order, effective resolver, guard, proxy access, a new SSH session, unchanged management addresses, routes and unrelated firewall rules.
Capture encrypted traffic and zero external port 53 packets during managed test windows.

## R5. Integrate with backup, recovery and delivery

Preserve the existing confirmation, locks, backup verification and pending-operation workflow.
Include the two hook paths and all changed resolver and service files in the protected snapshot.
Do not overwrite foreign hooks. Serialize the file transition and restoration with the guest agent using its runtime lock.
Acquire it only for the critical changes. Leave an existing lock intact. Release only the lock acquired by this operation.
Recheck ownership before applying changes. Do not restart the management link.

Apply the guard before the resolver switch. Preserve port 443 and existing credentials when the operator retains the endpoint.
On upstream loss after activation, keep the guard and pending verification. Use the existing retry or explicit restoration.
On a local error, restore the verified files, previous hooks or their absence, active resolver policy and service state.
Verify restoration before removing a new guard. A previously managed deployment keeps its guard.
Return failure after a successful automatic rollback. Keep the recovery record if restoration cannot be verified.

Verify managed and legacy rollback, a repeated operation and upstream recovery in disposable guests.
Compare credentials and settings with their saved values. Require authenticated CONNECT and anonymous HTTP 407.
Check fresh proxy and combined mode, VPN-only and ordinary owners through the affected regression paths.
Document requirements, interruption, privacy limits and recovery in the installer guide and project wiki.
After result verification, use pull requests to test and then master. Do not update servers or publish an image.

## Acceptance (from intent)

### Desired Outcomes

- On compatible OpenNebula guests, a proxy or combined installation can activate managed DNS. A reinstall can keep HTTPS on 443 and retain existing accounts.
- The host and the application container can resolve public names through the shared encrypted cache after installation, repeat runs, reboot and provider network regeneration.
- The server keeps its short name, qualified name and provider suffix. The managed resolver answers names in that suffix locally. Unknown names there do not resolve.
- Address lookups for unknown single-label names do not reach the encrypted providers. Bare non-address requests, including TXT, SRV and HTTPS, can still use encrypted upstreams.
- If the system cannot establish compatible DNS ownership, it explains the conflict before taking over DNS. A local activation failure restores the previous settings.

### Done when

- Done when: disposable guests demonstrate installation, repeat operation, reboot, network regeneration, incompatible-owner refusal and induced rollback with the health metrics preserved.

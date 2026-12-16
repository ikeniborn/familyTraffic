---
workflow:
  route: chain
  continuation: full
review:
  intent_hash: e96529f3b452458d
  last_run: 2026-12-16
  phases:
    structure: { status: passed }
    completeness: { status: passed }
    clarity: { status: passed }
    consistency: { status: passed }
    alignment: { status: passed }
  findings:
    - id: F-001
      phase: clarity
      severity: WARNING
      section: "Objective"
      section_hash: "000d07522b9e79a3"
      fragment: "on a compatible OpenNebula proxy host"
      text: "The original draft omitted the tested guest and ownership conditions."
      fix: "Name the reference guest, its DNS source and the limits of automatic support."
      verdict: fixed
---
# Intent: Managed DNS on OpenNebula guests

**Date:** 2026-12-16
**Status:** approved

## Objective

Let an operator enable the existing system-wide encrypted DNS policy on a compatible OpenNebula proxy host.
A provider-generated hostname suffix currently stops reinstallation. The guest agent can replace the resolver file during boot or a network update.
The affected host has an existing package policy and lacks Unbound.

The reference guest runs Ubuntu 24.04 and one-context 6.10.0-1. Netplan and networkd manage static interfaces.
NetworkManager leaves DNS and the devices unmanaged. The regular resolver file has one global domain from the assigned hostname.
The guest has no separate search list, private DNS route or per-link DNS.

## Desired Outcomes

- On compatible OpenNebula guests, a proxy or combined installation can activate managed DNS. A reinstall can keep HTTPS on 443 and retain existing accounts.
- The host and the application container can resolve public names through the shared encrypted cache after installation, repeat runs, reboot and provider network regeneration.
- The server keeps its short name, qualified name and provider suffix. The managed resolver answers names in that suffix locally. Unknown names there do not resolve.
- Address lookups for unknown single-label names do not reach the encrypted providers. Bare non-address requests, including TXT, SRV and HTTPS, can still use encrypted upstreams.
- If the system cannot establish compatible DNS ownership, it explains the conflict before taking over DNS. A local activation failure restores the previous settings.

## Health Metrics

- The isolated upstream sees no query under the protected suffix and no bare single-label A or AAAA question from the managed path.
- During managed operation, captures show encrypted traffic and zero external TCP or UDP packets on port 53. An upstream outage retains the guard.
- A public lookup succeeds on both clients. A repeated lookup uses the shared cache. A fresh lookup succeeds after one encrypted provider fails.
- Existing credentials still work. An anonymous CONNECT receives HTTP 407. A new SSH connection succeeds. Unrelated addresses, routes and firewall rules survive.
- The existing package policy retains its contents, owner and permissions. The distribution's unbound and unbound-resolvconf services stay stopped and disabled during package setup.
- A verified local rollback restores the original resolver file, managed settings and user data. The installer reports failure even when restoration succeeds.

## Strategic Context

- Interacts with: install.sh, the deployment transaction, OpenNebula one-context, Netplan, systemd-networkd, systemd-resolved, NetworkManager, apt, Unbound, nftables, Docker and Xray.
- Priority trade-off: preserve operator access, existing data and DNS confidentiality. Stop on ambiguous ownership or private DNS requirements.

## Constraints

### Steering

- Keep the existing installation menu, backup, recovery and verification workflow. Explain compatibility limits and the remaining single-label behavior.
- Use disposable guests and synthetic names for experiments. Keep customer names, network details and secrets out of published artifacts.

### Hard

- Limit automatic support to the verified OpenNebula configuration with a provider hostname suffix. Reject conflicting domains, per-link DNS or unknown ownership on that path.
- Keep provider scripts, guest network management, existing package policy and unrelated network settings intact. Do not cycle the management link during installer activation.
- Preserve the existing automatic DNS policy for other supported owners. Keep VPN-only installs and recovery of legacy unmanaged DNS unchanged.
- Keep the managed resolver on loopback. Preserve authenticated DNS over TLS, the firewall guard, shared cache and pending verification during upstream failure.
- Preserve explicit consent and a verified backup before modifying an existing deployment. Keep the guard until the previous resolver is safely restored on rollback.
- After result verification, publish through pull requests to test and then master. Do not update live hosts or create an image release.

## Autonomy Zones

- Full autonomy: inspect source, perform read-only diagnosis and run isolated experiments.
- Guarded: after approval, edit the installer, supporting modules, tests and guides. Verify the reviewed changes before the authorized pull requests.
- Proposal-first: changes to DNS privacy, supported ownership, provider management, rollback or published scope beyond this intent.
- No autonomy: production changes, deletion of user data, changes to hosting accounts or direct integration into protected branches.

## Stop Rules

- Halt if: ownership is uncertain, private routes conflict, the backup cannot be verified or management access cannot be preserved.
- Escalate if: the tested resolver policy cannot survive provider updates, a required test is unavailable or rollback cannot restore the verified state.
- Done when: disposable guests demonstrate installation, repeat operation, reboot, network regeneration, incompatible-owner refusal and induced rollback with the health metrics preserved.

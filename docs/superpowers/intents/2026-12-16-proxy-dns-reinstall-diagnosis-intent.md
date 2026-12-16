---
workflow:
  route: chain
  continuation: full
review:
  intent_hash: b547d0cb3c5fb88d
  last_run: 2026-12-16
  phases:
    structure: { status: passed }
    completeness: { status: passed }
    clarity: { status: passed }
    consistency: { status: passed }
    alignment: { status: passed }
  findings: []
---
# Intent: Safe proxy reinstallation and system-wide encrypted DNS

**Date:** 2026-12-16
**Status:** approved

## Objective

Let an operator repair an existing deployment or change its public ports without losing identities or management access.
Give the host and familyTraffic a shared DNS cache with encrypted upstream redundancy.
DNS caching cannot restore a failed TCP path to a proxy address.

## Desired Outcomes

- On an existing deployment, interactive install.sh offers exit, recovery with saved settings, and reinstallation with port selection. Exit is the default.
- Cancellation and unattended reruns leave existing data and services untouched. The installer explains recovery instead of suggesting the same failed command.
- Before a change, the operator sees the affected services, possible interruption, DNS policy and backup location. An invalid or occupied replacement port leaves the running deployment intact.
- Recovery preserves the saved ports. After reinstallation, authenticated clients can use the selected ports with their existing credentials. Client connection details reflect the new ports.
- A failed activation restores the prior deployment and resolver state. The installer reports failure, the rollback result and the backup location.
- Fresh proxy and combined installations and their reinstallations enable system-wide Unbound caching for host and container lookups. Recovery preserves the saved DNS policy.
- Repeated queries can use cached answers. New names resolve through another authenticated DNS over TLS provider when one provider fails.
- During total upstream failure, eligible cached records remain available for up to 24 hours after expiry. Uncached names fail. Resolution resumes after upstream recovery.

## Health Metrics

- Saved users, passwords, keys, certificates, domain, service mode and routing survive the operation. Existing SSH access and unrelated firewall rules survive activation and rollback.
- Authenticated proxy requests succeed. Unauthenticated CONNECT requests receive HTTP 407. Existing VLESS service remains usable in combined mode.
- Host and container lookups use the managed resolver after DHCP renewal and reboot. No managed DNS query leaves the host over plaintext UDP or TCP port 53 during normal service or outages.
- A repeated test lookup records a cache hit. Memory observations on a representative low-memory test host show no out-of-memory termination during cache and failover tests.

## Strategic Context

- Interacts with: install.sh, service settings, Docker Compose, nginx, Xray, UFW, Fail2ban, NetworkManager, systemd-resolved and Unbound.
- Priority trade-off: preserve operator access and identities. Prefer DNS confidentiality over resolving an uncached name during a total encrypted upstream outage.

## Constraints

### Steering

- Reuse the existing recovery and service validation paths where they preserve these guarantees.
- Explain the effects of system-wide DNS and port changes before asking the operator to proceed.

### Hard

- Require an explicit operator choice and a restorable protected backup before modifying an existing deployment. Never offer destructive cleanup as a shortcut.
- Preserve the fresh installation path and the existing DNS behavior of VLESS-only installations.
- Bind the resolver to loopback only. Use authenticated DNS over TLS with Cloudflare, Google and Quad9. Disable plaintext fallback in the managed resolver path.
- Allocate 64 MiB for RRsets and 32 MiB for messages. Enable prefetch. Bound expired answer use to 24 hours during upstream failure.
- Preserve the original resolver files, links and network manager settings for rollback. Disclose any return to the original plaintext policy on rollback. An upstream outage alone must never trigger rollback to plaintext.
- Keep provider selection, client changes, SSH tunneling and production deployment outside this change.

## Autonomy Zones

- Full autonomy: inspect repository sources and run isolated local checks.
- Guarded: after approval, edit the installer, supporting files, tests and documentation within this scope. Verify failure paths on disposable systems.
- Proposal-first: changes to existing deployment contracts beyond the approved menu, DNS policy or data preservation rules.
- No autonomy: production changes, deletion of existing installations, publication or changes to hosting accounts.

## Stop Rules

- Halt if: saved settings conflict, the backup cannot be verified or the existing management path cannot be preserved.
- Escalate if: rollback cannot restore the previous state or a required environment cannot be tested safely.
- Done when: disposable deployments demonstrate fresh setup, cancellation, recovery, port changes, repeat runs and rollback after an induced failure with the health metrics preserved.
- Done when: host and container probes demonstrate cache hits, encrypted failover, bounded expired answers, uncached failure and recovery without plaintext fallback.

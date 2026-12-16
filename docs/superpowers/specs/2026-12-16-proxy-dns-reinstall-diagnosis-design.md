---
chain:
  intent: docs/superpowers/intents/2026-12-16-proxy-dns-reinstall-diagnosis-intent.md
review:
  spec_hash: 0a551bcdbe18ae10
  last_run: 2026-12-16
  phases:
    structure: { status: passed }
    coverage: { status: passed }
    clarity: { status: passed }
    consistency: { status: passed }
  findings:
    - id: F-001
      phase: clarity
      severity: WARNING
      section: "5. Privacy and failure behavior (R5)"
      section_hash: 139514ac323b5031
      fragment: "If a fresh name fails through the managed resolver during activation"
      text: "The original design did not distinguish upstream outages from local activation failures with a repeatable check."
      fix: "Compare local and authenticated direct probes. Retain the guard when diagnosis is uncertain."
      verdict: fixed
      verdict_at: 2026-12-16
    - id: F-002
      phase: clarity
      severity: WARNING
      section: "6. Verification and release evidence (R1–R6)"
      section_hash: 923bc2a2701e03ce
      fragment: "the second UFW input family, the atomic dual-stack DNS table update"
      text: "The original fault injection points did not distinguish UFW input changes from the DNS output table."
      fix: "Test each change separately. Isolate disruptive checks from activation."
      verdict: fixed
      verdict_at: 2026-12-16
---
# Safe proxy reinstallation and system-wide encrypted DNS

**Status:** approved

## 1. Scope and ownership

The [approved intent](../intents/2026-12-16-proxy-dns-reinstall-diagnosis-intent.md) defines the acceptance criteria. One installer operation owns the backup, activation decision and rollback. Independent commits could leave DNS and proxy settings from different generations. Removing the installation first would destroy the working recovery source.

| Requirement | Owner | Observable check |
|---|---|---|
| R1. Select an operation safely | install.sh and lib/service_settings.py | Exit, cancel, invalid ports and unattended reruns preserve state. |
| R2. Preserve identity and recover failed changes | Installer transaction and scripts/familytraffic-security | Restore the previous generation after each injected failure. |
| R3. Activate the selected endpoints | Service settings, proxy generators and firewall reconciliation | Existing credentials work at the selected ports. SSH and unrelated rules survive. |
| R4. Share a private resolver | Host Unbound service and resolver integration | Host and container use the cache after DHCP renewal and reboot. |
| R5. Enforce encrypted upstreams | Resolver configuration and host output policy | A provider failure permits fresh lookups. Total failure emits no external plaintext DNS. |
| R6. Verify activation and recovery | Installer verification and disposable integration tests | All checks in section 6 produce observable results before release. |

Keep existing HTTPS over TCP, including the selected port. Changing the transport or hosting provider and configuring clients are outside this design. Server DNS does not repair TCP reachability to the server.

## 2. Entry and preflight (R1)

Inspect deployment markers immediately after the privilege check and before migration, dependency installation or cleanup. Preserve the guards inside lib/orchestrator.sh. Existing deployments never enter fresh provisioning or legacy cleanup, even with old automation variables.

| State or selection | Action |
|---|---|
| No deployment or legacy markers | Follow fresh setup. Activate managed DNS for proxy and both modes only. |
| Existing deployment with no terminal | Return a diagnostic and nonzero status without mutation. Point to recovery instructions. Suppress the generic retry hint. |
| Interactive exit, empty selection, timeout, EOF or cancellation before confirmation | Leave the deployment untouched. Make exit the default. |
| Recover saved settings | Reconcile the saved mode, enabled services, ports and DNS policy. Preserve legacy unmanaged DNS. |
| Reinstall with port selection | Offer the current values for enabled public endpoints. Keep mode, domain, schemes and disabled endpoints. Enable managed DNS for proxy and both even if all ports stay unchanged. |
| Conflicting or incomplete evidence | Report the conflicting field and source. Preserve existing files and backups. Require recovery from a consistent set before mutation. |

Read the five public port fields and service mode through the existing settings resolver. For legacy layouts, require agreement among flags, nginx listeners and Xray receivers. Reject duplicate, invalid or occupied ports, including conflicts with SSH, ACME, internal listeners and the proposed resolver. Allow an unchanged listener owned by the deployment. Validate the candidate across both address families.

Read the managed DNS marker from the saved deployment settings. Its absence on a legacy deployment means the existing host policy applies. Record the marker only for a successfully activated managed installation. Reject inconsistent managed settings instead of guessing.

Show the service and port differences, host-wide DNS effects, possible interruption, backup path and rollback policy. Require explicit confirmation for recovery or reinstallation. Keep existing fresh unattended provisioning semantics. Log no credentials.

## 3. Transaction and endpoints (R2, R3)

1. Serialize deployment changes. Coordinate with the user database lock. Recheck the inspected inputs and listener ownership before mutation. Abort on concurrent changes.
2. Create a root-only backup outside the installation tree. Save a manifest with checksums, types, permissions, ownership, link targets and absent paths. Verify the backup before activation. Preserve the old image by immutable identity.
3. Include users, exports, keys, certificates and links, environment, routing, service files, Compose overrides, nginx, Xray, optional MTProxy, managed firewall and Fail2ban state. Capture resolver files, network profiles, resolver service state and the previous DNS policy. Preserve earlier backups.
4. Stage and validate candidate settings. Keep the existing deployment intact during validation. Prepare dependencies using the original host policy before switching DNS. Prevent package defaults from exposing a listener or sending unmanaged queries during activation.
5. Apply sections 4 and 5 for managed DNS. Use one transaction boundary around DNS and service activation. Reuse the security reconciler's checks and rollback primitives. Keep the outer backup until verification finishes. Retain the standalone reconciler's existing behavior.
6. Apply new listeners, publication rules, authentication protection and client exports from the same settings. Keep private backend ports private. Preserve traffic attribution, account identities and routing. Retire only superseded managed grants. Leave SSH and unrelated firewall rules intact.
7. Run only the activation checks in section 6 before committing the change. Report the resulting endpoints and protected backup location. Repeating the operation must not duplicate rules or create new credentials.

On a confirmed local activation error or a handled interruption, stop candidate changes. For upstream outages or inconclusive DNS checks, follow section 5 before initiating rollback. Restore affected service files, exports, prior image, security policy and resolver configuration from the verified backup. Restore the original network manager settings before removing the new outbound guard. If the previous policy used plaintext, warn the operator explicitly before activation and on rollback. If restoration fails, keep the DNS guard until the original resolver policy can be restored safely. Verify the restored state. Always report a failed operation as failed, even after successful rollback.

Record the last completed activation step in the protected backup. On an interrupted operation, block fresh writes until the operator explicitly restores or reconciles the recorded state. Preserve the backup and identify failed restoration steps if rollback cannot complete. Never delete existing user data to retry. On a fresh host restore pre-existing host settings and remove only resources created by the failed operation.

## 4. Resolver integration (R4)

Use one host Unbound service. A container-only cache would omit host clients. Editing only /etc/resolv.conf would leave per-link DNS, direct application settings and DHCP updates outside the policy.

- Bind TCP and UDP port 53 to 127.0.0.1 only. Use ::1 only where IPv6 loopback is configured. Refuse conflicts with existing unmanaged resolver configurations before changing them. Check the configuration and authenticate the upstreams before switching clients.
- Detect the active resolver owner and the type of /etc/resolv.conf. Preserve existing links and their owner. Configure NetworkManager profiles to ignore automatic DNS for both address families and use loopback. Preserve addresses, routes and SSH. Apply DNS changes without cycling the network link.
- For active systemd-resolved, direct global and applicable link DNS to Unbound and clear fallback servers. Keep its stub addresses distinct from Unbound. For a static resolver file, install the loopback setting atomically. Reject unsupported ownership or conflicting split DNS before mutation.
- Configure the host-network familyTraffic service explicitly with a loopback resolver. Preserve base Compose behavior for unmanaged deployments and VLESS-only mode. Include the managed DNS setting in each applicable Compose invocation, including the security override and rollback.
- Retain the existing Xray routing strategy. Point its explicit DNS list at loopback. Replace direct public resolver use in the managed installer, certificate checks, verification and enabled MTProxy configuration. Preserve optional service settings. Avoid public DNS probes during managed reruns.
- Start the protected resolver path before dependent services. A failed guard load must prevent managed clients from starting with a public resolver. Restart Unbound on failure. Verify effective upstreams and resolver targets after network profile reapplication. Never select a public plaintext secondary resolver.

## 5. Privacy and failure behavior (R5)

Use a root forwarding zone with numeric addresses and verified TLS certificate names. Authenticate Cloudflare, Google and Quad9 using the host trust bundle over TCP 853. Disable recursive fallback outside that zone. Check time and trust availability before activation. Require at least one authenticated probe to succeed before the switch. Abort without changing resolver policy if all probes fail. Never disable certificate validation to recover connectivity.

Allocate 64 MiB to the RRset cache and 32 MiB to the message cache. Enable prefetch. Permit expired records only when refresh fails or exceeds the configured response wait. Limit service to 86,400 seconds past the original expiry. Disable renewal of the stale window on a failed lookup. The memory cache may evict records and does not survive process restart.

Use a dedicated nftables inet table for both address families with a host output hook. Load it atomically from a systemd unit before networking and dependent services. Never flush the host ruleset. Reject a conflicting table or unsupported firewall backend before making changes. Allow loopback access to the local resolver. Block non-loopback TCP and UDP destination port 53 before broader output allowances, including established connections. Cover host processes and the host-network familyTraffic container. Preserve input and forwarding rules unrelated to the selected endpoints. Leave unrelated routed container networks outside this change. Check for conflicting local services and disclose the effect on applications using external port 53.

Apply protection before activating the managed clients. Keep it effective through firewall reload and boot. Verify both address families or verify that an unavailable family cannot send packets. Stop activation if the policy cannot be enforced. On rollback, restore any prior managed table or remove only the newly installed table.

| Failure after successful activation | Expected result |
|---|---|
| One provider unavailable or its certificate fails verification | Another authenticated provider resolves a previously unseen name. |
| All providers fail | Serve eligible records within the stale limit. Fail uncached or over-age queries. Keep the output guard. |
| Local resolver stops | Restart it. Keep plaintext blocked even with an empty cache. |
| Upstreams recover | Resolve a new name and refresh stale answers without operator action. |

An outage after successful activation never triggers restoration of the previous DNS policy. If a fresh name fails through the managed resolver during activation, repeat the same lookup directly against each configured numeric upstream using authenticated DoT. Keep the output guard in place throughout this check.

- If an authenticated upstream returns the expected answer but the local path still fails, treat this as local activation failure and follow section 3. A failed configuration check or an invalid local listener also establishes local failure.
- If no upstream returns the expected answer and local checks pass, record incomplete verification. Keep the backup and guard. Stop without committing, return a failure status and offer a retry after connectivity returns. Apply the same rule to an inconclusive diagnosis.
- Never restore plaintext automatically for an upstream outage alone. Require an explicit recovery choice and a warning before restoring a prior plaintext policy from this pending state.

## 6. Verification and release evidence (R1–R6)

Run destructive and network isolation checks only on disposable systems. Never use production endpoints to inject faults. Run the first two checks at activation for the services selected. Run disruptive checks only during isolated release testing. A successful activation does not imply that the release tests passed.

- At activation, validate service configuration, actual listeners, container health, SSH policy, managed firewall rules and host and container DNS. In isolated testing, verify a new SSH session from the management test peer after both activation and rollback. Compare identity hashes and unrelated policy before and after the operation.
- With an enabled proxy user, verify an authenticated tunnel and HTTP 407 for an unauthenticated CONNECT. Verify the existing authentication journal check. For a deployment awaiting its first user, verify closed forwarding and preserve that state. Exercise VLESS independently in combined mode.
- Cover clean installation, recovery of legacy and managed settings, reinstallation with unchanged and changed ports, duplicate runs, unavailable ports, cancellation and noninteractive invocation. Check client exports and verify old managed endpoints retire. Verify VLESS-only DNS remains unchanged.
- Inject failure after each mutation boundary, including the second UFW input family, the atomic dual-stack DNS table update and final local verification. Test DNS loss between preflight and commit separately. Confirm that undetermined failures retain the guard and that retry completes after recovery. Compare the restored files, link targets, image, policies and service behavior. Exercise interruption, failed restore and retry. Confirm a failed backup prevents mutation.
- Use controlled TLS resolvers and distinct test names. Check upstream query counts and cache hit counters across host and container. Test invalid certificates, one unavailable upstream, all unavailable, stale records inside and outside the limit, restart and recovery. Use controlled TTLs and an isolated clock for the age boundary.
- Capture external interface traffic during tests. While the managed policy is active, require zero external plaintext DNS queries over IPv4 and IPv6, including direct application attempts on TCP and UDP port 53. Verify local lookups and authenticated upstream traffic. Repeat after DHCP renewal, firewall reload and reboot.
- Exercise the cache under load on a low-memory disposable system comparable to the target hosts. Record peak memory, service restarts and kernel OOM events. Require no OOM termination. Record commands, exit codes and revision. Escalate missing environment coverage.
- Update the installer recovery guide and relevant wiki guidance with the implemented behavior before release. Distinguish the existing inbound SSH rules from the managed outbound DNS restrictions.

## Acceptance (from intent)

### Desired Outcomes

- On an existing deployment, interactive install.sh offers exit, recovery with saved settings, and reinstallation with port selection. Exit is the default.
- Cancellation and unattended reruns leave existing data and services untouched. The installer explains recovery instead of suggesting the same failed command.
- Before a change, the operator sees the affected services, possible interruption, DNS policy and backup location. An invalid or occupied replacement port leaves the running deployment intact.
- Recovery preserves the saved ports. After reinstallation, authenticated clients can use the selected ports with their existing credentials. Client connection details reflect the new ports.
- A failed activation restores the prior deployment and resolver state. The installer reports failure, the rollback result and the backup location.
- Fresh proxy and combined installations and their reinstallations enable system-wide Unbound caching for host and container lookups. Recovery preserves the saved DNS policy.
- Repeated queries can use cached answers. New names resolve through another authenticated DNS over TLS provider when one provider fails.
- During total upstream failure, eligible cached records remain available for up to 24 hours after expiry. Uncached names fail. Resolution resumes after upstream recovery.

### Done when

- Done when: disposable deployments demonstrate fresh setup, cancellation, recovery, port changes, repeat runs and rollback after an induced failure with the health metrics preserved.
- Done when: host and container probes demonstrate cache hits, encrypted failover, bounded expired answers, uncached failure and recovery without plaintext fallback.

---
chain:
  intent: docs/superpowers/intents/2026-12-16-opennebula-managed-dns-intent.md
  spec: docs/superpowers/specs/2026-12-16-opennebula-managed-dns-design.md
review:
  plan_hash: 62d74787c4327f1c
  last_run: 2026-12-16
  phases:
    structure: { status: passed }
    coverage: { status: passed }
    dependencies: { status: passed }
    verifiability: { status: passed }
    consistency: { status: passed }
  findings:
    - id: F-001
      phase: verifiability
      severity: WARNING
      section: "Task 5. Prove the installer on isolated guests (R1–R5)"
      section_hash: "0049ad117b0b4dd6"
      fragment: "vm.wait()"
      text: "An available SSH session alone could precede processing of the updated context."
      fix: "Wait for the changed synthetic nameserver and release of the agent lock before checking the resolver."
      verdict: fixed
      verdict_at: 2026-12-16
result_check:
  verdict: OK
  source: plan
  plan_hash: 62d74787c4327f1c
  last_run: 2026-12-16
  reviewed: true
  docs_checked: true
---
# OpenNebula Managed DNS Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans for inline execution. Use subagent-driven-development only with explicit authorization. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enable managed DNS on verified OpenNebula guests without losing the provider suffix, proxy credentials or management access.

**Architecture:** Validate the provider before selecting the resolver owner. Preserve the client-facing listener with systemd-resolved and run Unbound behind it. Use the existing transaction to install two ordered hooks, verify operation and restore the previous policy.

**Tech Stack:** Bash, Python 3, systemd, one-context, Netplan, Unbound, nftables, Docker, Bats, unittest and disposable QEMU guests.

**Spec:** [Approved OpenNebula design](../specs/2026-12-16-opennebula-managed-dns-design.md)

**Intent:** [Approved requirements](../intents/2026-12-16-opennebula-managed-dns-intent.md)

## Global Constraints

- Require Ubuntu 24.04 with the installed one-context 6.10.0-1 package and its active context services.
- Apply this path only to managed DNS candidates. Preserve VPN-only behavior and legacy recovery with unmanaged DNS.
- Never edit provider scripts, context files, Netplan, interface settings or the hosts database.
- Preserve the existing confirmation, locks, backup verification and pending-operation workflow.
- Keep the existing host and container endpoint at `127.0.0.1:53`. Use `127.0.0.2:53` for the provider-specific Unbound listener.
- Keep the guard until verified restoration. Do not restart the management link.
- Use only synthetic metadata, test keys and disposable guests for experiments.
- After result verification, use pull requests to test and then master. Do not update servers or publish an image.

## File ownership and evidence

| Files | Responsibility |
| --- | --- |
| `lib/opennebula_dns.py`, `tests/unit/test_opennebula_dns.py` | Read trusted system state, validate the owner and render provider files. |
| `lib/managed_dns.py`, `tests/unit/test_managed_dns.py` | Select the internal cache address and protect the suffix. |
| `lib/dependencies.sh`, `tests/unit/test_opennebula_dns.bats` | Control package startup and check shell integration. |
| `lib/managed_dns.sh`, `lib/dns_policy.sh`, `lib/deployment_transaction.sh` | Connect the owner to staging, activation, checks, the agent lock and rollback. |
| `tests/integration/reinstall_guest.py`, `tests/integration/test_opennebula_dns_vm.py` | Boot isolated provider guests and prove the outcomes. |
| `docs/INSTALLER_RECOVERY.md` and the deployment and scenario wiki pages | Explain the supported case, limits, tests and recovery. |

Use the verified topic worktree. Record checks, status, revision and relevant file hashes in the task ledger.
Keep the checked documents immutable during execution. Track completed steps in the ledger.
For each commit, use git-workflow, stage only reviewed task files and check the staged diff.
For a failed check, identify the failing assertion and change the diagnostic approach before another run.
HUMAN CHECKPOINT — Obtain checked-plan approval and the execution choice before work. Stop for a human decision if the approved ownership, privacy or recovery contract needs to change.

### Task 1. Identify the guest without trusting executable context (R1)

**Files** — Create `lib/opennebula_dns.py` and `tests/unit/test_opennebula_dns.py`.
**Interfaces** — Consume protected system files and command output. Produce `owner(managed: bool) -> str` and a CLI operation `owner 0|1`.
Return `opennebula:<qualified-hostname>` on success. Return a nonzero status and a redacted diagnostic on refusal.

- [ ] **Step 1.** Add a synthetic fixture for three completed contexts, loopback aliases, a global domain and two static links.
Use unittest subtests for conflicting evidence. Test the literal field parser and the complete owner decision.
Exercise invalid labels, missing records, duplicate keys, a nonempty search list, unsafe paths, conflicting profiles and per-link DNS or domains.
Keep unrelated context values out of the selected fields and all diagnostic text.

```python
with self.assertRaises(ValueError):
    context("SET_HOSTNAME='node.edge.example'\nETH0_METHOD='static'\n"
            "ETH0_DNS='192.0.2.2'\nETH0_SEARCH_DOMAIN='private.example'\n")
```

- [ ] **Step 2.** Run the new tests. Require a missing owner implementation before adding it.

```bash
python3 -B -m unittest discover -s tests/unit -p 'test_opennebula_dns.py'
```

- [ ] **Step 3.** Implement `context(text: str)` with a literal assignment allowlist for hostname, DNS, method and search fields.
Validate labels before using them in files. Compare effective DNS addresses and names across local, online and network contexts.
Require regular root-owned inputs and trusted parents. Read the OS, package state, services, generated configuration, link state and local aliases.
Require the correct NetworkManager policy, no competing owner, and no unrelated resolved configuration.
Read commands with fixed argument lists and the C locale. Reject a failed command without echoing its output.

```python
labels = fqdn.split(".")
if len(fqdn) > 253 or len(labels) < 3 or not all(
        re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
        for label in labels):
    raise ValueError("Invalid assigned hostname")
```

- [ ] **Step 4.** Check the initial resolver file and both observed global discovery states.
Reject competing writers and foreign hook paths. Keep the saved path closed until Task 2 validates the generated files and sockets.
Run the Step 2 command again. Require the exact owner only for the compatible fixture and redacted refusals for all conflicts.
- [ ] **Step 5.** Commit the validated reader and unit tests as `feat(dns): verify OpenNebula resolver ownership`.

### Task 2. Render and verify local DNS and provider hooks (R1, R3, R4)

**Files** — Modify both Python modules and their unit tests from the file map.
**Interfaces** — Consume the validated qualified name. Add `local_suffix: str | None` to `render_unbound`.
Provide `opennebula_dns.py render <fqdn> <stage>` for the resolved drop-in, regular resolver file and two executable hooks.
Reuse the rendering functions in the managed owner check.

- [ ] **Step 1.** Test the isolated cache, unchanged generic renderer, safe interpolation and the generated hook behavior.
Run hook tests against temporary files only. Reject an unexpected hostname, unsafe destination or conflicting search list.
Test missing or modified hooks and incorrect UDP or TCP socket ownership on a saved installation.

```python
config = dns.render_unbound(True, local_suffix="edge.example")
self.assertIn('local-zone: "edge.example." always_nxdomain', config)
self.assertIn("interface: 127.0.0.2", config)
self.assertNotIn("interface: ::1", config)
self.assertNotIn("interface: 127.0.0.1", config)
```

- [ ] **Step 2.** Run the focused renderer and owner tests. Require failure on the missing option or managed renderer.

```bash
python3 -B -m unittest discover -s tests/unit -p 'test_*dns.py'
```

- [ ] **Step 3.** Add the validated suffix option to the Unbound renderer and its CLI. Preserve the TLS targets and cache settings.
Render the resolved drop-in with the following directives and substitute the validated suffix for the synthetic value.

```ini
[Resolve]
DNS=
DNS=127.0.0.2
FallbackDNS=
Domains=
Domains=~. edge.example
DNSStubListenerExtra=127.0.0.1
ResolveUnicastSingleLabel=no
LLMNR=no
MulticastDNS=no
Cache=no
```

- [ ] **Step 4.** Render the two self-contained hooks for `loc-11-familytraffic-dns` and `net-16-familytraffic-dns`.
Check the exported hostname, search fields and file safety. Use an atomic replacement in the same directory.
Use only the validated suffix in the output. Leave no temporary file after handled failure.

```bash
temporary=$(mktemp /etc/.familytraffic-resolver.XXXXXX) || exit 1
trap 'rm -f -- "$temporary"' EXIT
printf 'nameserver 127.0.0.1\ndomain %s\n' "$suffix" >"$temporary" || exit 1
chmod 644 "$temporary" && mv -fT "$temporary" /etc/resolv.conf
```

- [ ] **Step 5.** Match exact hook bytes and modes, resolver settings and active listeners on repeat runs.
Require both local services on their own addresses over UDP and TCP. Repeat Step 2.
Require the intended managed state to pass and each conflicting fixture to fail. Check the original renderer tests.
- [ ] **Step 6.** Commit as `feat(dns): keep provider names local behind the shared resolver`.

### Task 3. Stage the distribution package safely (R2)

**Files** — Modify `lib/dependencies.sh`. Create `tests/unit/test_opennebula_dns.bats`.
**Interfaces** — Add an optional owner argument to `install_dns_dependencies`. The caller in Task 4 supplies the owner kind.
Keep the ordinary path and the installed dependency fast path. Use isolated helper tests for package command failure.

- [ ] **Step 1.** Add a failing Bats case using a temporary preset directory and a mocked package command.
Verify that a failed command propagates failure, preserves an unrelated preset and removes the temporary one.
Check the two disable directives and the offline setting from inside the mock.

```bash
apt-get() {
    [[ $SYSTEMD_OFFLINE == 1 ]] || return 2
    grep -Fxq 'disable unbound.service' "$BATS_TEST_TMPDIR"/00-familytraffic-*.preset || return 2
    grep -Fxq 'disable unbound-resolvconf.service' "$BATS_TEST_TMPDIR"/00-familytraffic-*.preset || return 2
    touch "$BATS_TEST_TMPDIR/observed"
    return 1
}
run opennebula_install_packages "$BATS_TEST_TMPDIR"
[ "$status" -eq 1 ]
[ -f "$BATS_TEST_TMPDIR/observed" ]
```

- [ ] **Step 2.** Run the test and require failure because the package helper is missing.

```bash
bats tests/unit/test_opennebula_dns.bats
```

- [ ] **Step 3.** Check the existing policy, unit state, overrides and preset ordering before installation.
Keep the production preset directory fixed at `/run/systemd/system-preset`.
Use a subshell for `opennebula_install_packages <preset-directory>` so cleanup cannot replace the deployment traps.

```bash
preset=$(mktemp "$1/00-familytraffic-XXXXXX.preset") || return 1
trap 'rm -f -- "$preset"' EXIT
trap 'exit 1' INT TERM HUP
printf 'disable unbound.service\ndisable unbound-resolvconf.service\n' >"$preset" || return 1
SYSTEMD_OFFLINE=1 DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends unbound nftables dnsutils ca-certificates
```

- [ ] **Step 4.** Verify the policy metadata and digest and require both distribution units disabled and inactive.
Run the syntax and focused checks. Require exit zero. Task 5 checks real package installation and start timestamps.

```bash
bash -n lib/dependencies.sh
bats tests/unit/test_opennebula_dns.bats
```

- [ ] **Step 5.** Commit as `fix(installer): preserve the OpenNebula package policy during DNS setup`.

### Task 4. Connect staging, guarded activation and restoration (R1–R5)

**Files** — Modify `lib/managed_dns.sh`, `lib/dns_policy.sh`, `lib/deployment_transaction.sh` and `tests/unit/test_opennebula_dns.bats`.
**Interfaces** — Use the owner token, file renderer and package helper from Tasks 1–3.
Keep `dns_owner`, `dns_prepare <stage>`, `dns_activate <stage> <backup>`, `dns_local_ok` and `dns_restore <backup>` compatible with their callers.

- [ ] **Step 1.** Add shell tests for provider dispatch ahead of NetworkManager, failed provider validation without fallback, both hook paths in the snapshot and staging drift.
Exercise the lock helper against a temporary directory, including refusal of a busy lock and release after a failing operation.

```bash
dns_opennebula_present() { return 0; }
dns_opennebula_owner() { echo 'OpenNebula DNS conflict' >&2; return 1; }
systemctl() { return 0; }
run dns_owner
[ "$status" -ne 0 ]
[[ "$output" == *'OpenNebula DNS conflict'* ]]
```

- [ ] **Step 2.** Run the Bats file from Task 3 and require a failure specific to missing provider dispatch or inventory.
- [ ] **Step 3.** Add the marker check and call the Python owner reader before generic discovery.
Preserve existing behavior when the markers are absent. Save the selected owner in the protected staging directory.
Snapshot both hooks only for this owner. Compare the staged token with fresh discovery before using it.
Seal the owner with the inventory and keep existing recovery records readable.

```bash
if dns_opennebula_present; then
    dns_opennebula_owner "${SAVED_DNS:-0}"
    return
fi
```

- [ ] **Step 4.** In DNS preparation, use the validated provider kind for dependencies and the qualified name for rendering.
Keep the time, Unbound configuration, certificate, TLS reachability and firewall checks.
Handle verified stub and cache sockets only for this owner. Keep its connection-profile list empty.

```bash
install_dns_dependencies "${owner%%:*}" || return 1
if [[ $owner == opennebula:* ]]; then
    python3 -B "$DNS_LIB/opennebula_dns.py" render "${owner#*:}" "$stage" || return 1
    options+=("suffix=${owner#*.}")
fi
```

- [ ] **Step 5.** Serialize DNS changes and restoration with the guest agent's directory lock `/run/one-context/one-context.lock`.
Use atomic directory creation, scoped cleanup and an explicit failure on contention.
Recheck the owner and live snapshot before marking a new operation active. Avoid rollback of data that the installer never changed.
Keep package downloads and normal service verification outside the activation lock.

```bash
mkdir -- "$lock" || { echo 'OpenNebula context is busy' >&2; return 1; }
trap 'rmdir -- "$lock"' EXIT
trap 'exit 1' INT TERM HUP
```

- [ ] **Step 6.** Order the guard before the provider's early networking service.
Load the guard before switching resolvers. Install the two staged executable files and the resolved drop-in.
Restart the dedicated resolver and resolved without touching the interfaces. Replace the resolver file atomically.
Require the managed owner checks inside `dns_local_ok`. Preserve the existing local failure, pending and retry outcomes.

```bash
if [[ $owner == opennebula:* ]]; then
    printf 'Before=one-context-local.service\n'
fi
```

- [ ] **Step 7.** Restore the verified snapshot under the provider lock. Check the original file and resolver state before releasing the guard.
Verify the previous managed owner on managed rollback. Keep the pending record on a failed restore.
Run the following checks and require exit zero, including the original per-link, outage and prompt tests.

```bash
for file in lib/{managed_dns,dns_policy,deployment_transaction,dependencies}.sh; do bash -n "$file" || exit 1; done
bats tests/unit/test_{opennebula_dns,dns_policy,resolved_links,deployment_transaction,dns_consumers,installer_prompts}.bats
python3 -B -m unittest discover -s tests/unit -p 'test_*dns.py'
```

- [ ] **Step 8.** Commit as `feat(installer): protect OpenNebula DNS transitions and rollback`.

### Task 5. Prove the installer on isolated guests (R1–R5)

**Files** — Modify `tests/integration/reinstall_guest.py`. Create `tests/integration/test_opennebula_dns_vm.py`.
**Interfaces** — Extend `guest()` with an optional provider fixture. Preserve ordinary overlays.
Reuse `Guest.run`, `SETUP`, `FRESH`, `PROMPT`, `CONTROL`, `CAPTURE`, `STOP`, `TRAFFIC`, `CACHE` and `OUTAGE`.

- [ ] **Step 1.** Add the failing acceptance checks for the real owner, the package policy and a saved proxy on 443.
Verify the original policy digest, owner and mode. Require inactive and disabled distribution units with zero start timestamps after package staging.
Use the controlled TLS fixture and preloaded local image. Require a read-only Ubuntu base with cached packages, the guest agent, an existing permissive policy and no installed Unbound.
Set `FT_TEST_BASE` and `FT_TEST_KEY` to the prepared test files outside the checkout.
Run the provider test command in Step 4. Confirm the new fixture requirement is exercised before extending the launcher.

```python
vm.run(PROMPT + r"menu '2\n\nyeS\n'")
self.assertEqual(vm.run("grep -x FT_MANAGED_DNS=1 /opt/familytraffic/.env"), "FT_MANAGED_DNS=1")
vm.run(TRAFFIC.replace("9443", "443"))
```

- [ ] **Step 2.** Boot the isolated overlay with two static virtual NICs and a synthetic CONTEXT disk.
Use restricted QEMU networking and a local QMP socket. Wait for the completed context services before testing.
Replace the synthetic final nameserver 192.0.2.4 with 192.0.2.6 on the updated disk. Open the tray, switch the medium and trigger agent reconfiguration.
Verify the new DNS value appears in the agent state and the original local suffix and resolver return.

```python
vm.run("systemctl start --no-block one-context-reconfigure")
vm.wait()
vm.run("""timeout 100 bash -c 'until grep -Fq 192.0.2.6 /run/one-context/context.sh.network && ! test -d /run/one-context/one-context.lock; do sleep 1; done'""")
vm.run("grep -Fxq 'nameserver 127.0.0.1' /etc/resolv.conf")
vm.run("grep -Fxq 'domain edge-provider.example' /etc/resolv.conf")
```

- [ ] **Step 3.** Check public lookups, local aliases, non-resolution of unknown local names, shared cache, delayed UDP and one-provider failover.
Require positive capture controls, encrypted traffic and zero external TCP or UDP port 53 packets during managed operation.
Require zero matching synthetic upstream records for the suffix and the bare address test names. Include both host and container.
Reboot, restore the isolated peers and repeat checks. Verify new SSH, unchanged addresses, routes, unrelated firewall rules, accounts, authenticated CONNECT and anonymous 407.

```python
self.assertGreaterEqual(int(vm.run(CONTROL)), 4)  # Before activation.
vm.run(FRESH, timeout=300)
vm.run(CAPTURE)  # After activation.
vm.run(CACHE)
self.assertEqual(int(vm.run(STOP)), 0)
```

- [ ] **Step 4.** Induce ownership conflicts, a local failure with both prior DNS states, and a TLS outage.
Require nonzero status on rollback, exact restored files and credentials, and the correct previous guard state.
Require pending verification during the outage and a successful retry. Check fresh proxy and combined mode.
Run the provider acceptance tests. Require every scenario to pass with no skips.

```bash
python3 -B tests/integration/test_opennebula_dns_vm.py -v
```

- [ ] **Step 5.** Use the ordinary prepared Ubuntu guest for VPN-only, legacy and normal resolver regressions.
Run the relevant existing cases with the ordinary base and test key. Require unchanged legacy settings and verified rollback.

```bash
python3 -B tests/integration/test_reinstall_vm.py -v GuestAcceptance.test_vpn_only GuestAcceptance.test_legacy_recovery GuestAcceptance.test_fresh_dns_rollback
```

- [ ] **Step 6.** Commit as `test(dns): verify OpenNebula reboot, regeneration and recovery`.

### Task 6. Verify and deliver the reviewed installer (R1–R5)

**Files** — Update `docs/INSTALLER_RECOVERY.md`, `concept/deployment` and `specification/proxy-dns-reinstall-diagnosis`.
**Interfaces** — Use the Task 5 observations, the approved acceptance section and the existing wiki selectors.

- [ ] **Step 1.** Document supported ownership, installation, package policy, guarded interruption, hook order, privacy limits, test preparation and recovery.
Record the new scenario with implementation and test selectors. Preserve existing scenario contracts.
Check the operator guide against the observed managed and refusal paths. Verify links, run wiki lint and check scenario resolution when available.
- [ ] **Step 2.** On the final stable code and test inputs, run the complete unit suites once and the ShellCheck gate.
Use a detached session with no SSH environment for tests that infer the management peer.
Require zero failed tests, report skips and require zero ShellCheck errors within the baseline.

```bash
setsid --fork --wait env -u SSH_CONNECTION -u SSH_CLIENT bats --print-output-on-failure tests/unit/
python3 -B -m unittest discover -s tests/unit -p 'test_*.py'
bash tests/lint.sh
git diff --check
```

- [ ] **Step 3.** Commit the guide as `docs(installer): explain OpenNebula DNS requirements and recovery`.
Review the complete integration diff separately. Compare the actual VM measurements with every intent metric and R1–R5.
Require a clean diff check, matching review hashes and no open implementation defect.

```bash
git diff --check origin/test...HEAD
git diff --stat origin/test...HEAD
```

- [ ] **Step 4.** Run check-chain result against the approved plan commit.
Record the checked result in the plan frontmatter. Preserve the plan body.
Use git-workflow for the authorized development PR to test followed by the promotion PR to master.
Verify CI, merged trees and guarded cleanup. Record delivery and final lint in the task ledger.
Keep the task pending if either PR, evidence or durable recording remains incomplete.

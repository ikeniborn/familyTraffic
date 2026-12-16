---
result_check:
  verdict: OK
  source: plan
  plan_hash: e2d072d361ca3338
  last_run: 2026-12-16
  reviewed: true
  docs_checked: true
chain:
  intent: docs/superpowers/intents/2026-12-16-proxy-dns-reinstall-diagnosis-intent.md
  spec: docs/superpowers/specs/2026-12-16-proxy-dns-reinstall-diagnosis-design.md
review:
  plan_hash: e2d072d361ca3338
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
      section: "File ownership and evidence"
      section_hash: cf3a4b40f5f1c422
      fragment: "In step 3 rerun that command for the stated intermediate result."
      text: "Intermediate checks lacked specific expected results."
      fix: "Identify the assertion and command for each partial rerun."
      verdict: fixed
      verdict_at: 2026-12-16
    - id: F-002
      phase: coverage
      severity: WARNING
      section: "Task 5. Protect host DNS and restore the prior network policy (R2, R4, R5)"
      section_hash: b39b0528eb9610d3
      fragment: "Make successful guard startup a prerequisite for managed clients."
      text: "Boot failure protection and the DNS diagnosis outcomes were underspecified."
      fix: "Require guard readiness, explicit DNS return codes and a boot fault test."
      verdict: fixed
      verdict_at: 2026-12-16
    - id: F-003
      phase: coverage
      severity: CRITICAL
      section: "Task 7. Connect the menu and the activation decision (R1, R2, R3, R4, R5, R6)"
      section_hash: d6d656976f07a4fb
      fragment: "if commit_generation; then return 0; fi"
      text: "A commit failure could exit without restoration."
      fix: "Test a single rollback after a failed final write. Report incomplete restoration separately."
      verdict: fixed
      verdict_at: 2026-12-16
    - id: F-004
      phase: verifiability
      severity: WARNING
      section: "Task 8. Prove service and DNS behavior on disposable guests (R1, R2, R3, R4, R5, R6)"
      section_hash: 8cdebfa0d0e29ab0
      fragment: "self.assertGreater(evidence[\"control_packets\"], 0)"
      text: "A broken capture or absent matrix results could appear successful."
      fix: "Check positive controls and require all nine observed results."
      verdict: fixed
      verdict_at: 2026-12-16
    - id: F-005
      phase: dependencies
      severity: CRITICAL
      section: "Task 9. Verify the release and document the operator workflow (R1–R6)"
      section_hash: cc02a5278c3b5ea6
      fragment: "Build the persistent test node with nftables explicitly"
      text: "The security lab removes its temporary node and the UFW fixture lacked nftables."
      fix: "Build and inspect the shared image explicitly and keep dual-stack output assertions in the guest."
      verdict: fixed
      verdict_at: 2026-12-16
---
# Safe proxy reinstallation and system-wide encrypted DNS Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover or reinstall a deployment with its identities intact and provide private cached DNS to the VPS and proxy.

**Architecture:** A single installer operation commits the selected settings, deployment and DNS policy together. The existing security reconciler continues to own proxy validation. A host Unbound service and a dedicated nftables output table protect the system resolver independently of proxy restarts.

**Tech Stack:** Bash, Python 3 standard library, Docker Compose v2, nginx, Xray, UFW, Fail2ban, Unbound, nftables, systemd, NetworkManager, BATS and QEMU.

**Spec:** [Approved design](../specs/2026-12-16-proxy-dns-reinstall-diagnosis-design.md) (0a551bcdbe18ae10). Read it with the [approved intent](../intents/2026-12-16-proxy-dns-reinstall-diagnosis-intent.md) (b547d0cb3c5fb88d).

## Global Constraints

- Use the verified dev-proxy-dns-reinstall-diagnosis worktree based on test. Keep VERSION unchanged.
- Existing deployments never enter fresh provisioning or legacy cleanup, even with old automation variables.
- Keep existing HTTPS over TCP, including the selected port. Preserve VLESS-only DNS and the saved DNS policy on recovery.
- Allocate 64 MiB to the RRset cache and 32 MiB to the message cache. Enable prefetch.
- Limit service to 86,400 seconds past the original expiry. Disable renewal of the stale window on a failed lookup.
- Authenticate Cloudflare, Google and Quad9 using the host trust bundle over TCP 853.
- Block non-loopback TCP and UDP destination port 53 before broader output allowances, including established connections.
- Run destructive and network isolation checks only on disposable systems. Never use production endpoints to inject faults.
- HUMAN CHECKPOINT — Obtain checked-plan approval and the execution choice before work. Stop for unresolved loss of SSH, conflicting saved state, an unverifiable backup, failed restoration or unavailable required test infrastructure. Follow the intent for proposals outside scope. Production changes and publication remain excluded.

## File ownership and evidence

Tasks 1–3 define operations, backups and endpoint staging. Tasks 4–6 define resolver configuration, the outbound guard and consumers. Task 7 connects these units under one transaction. Task 8 tests the combined system. Keep new entry points disconnected from live installation until Task 7. Use the exact files in each task. Keep tests in temporary paths with synthetic secrets.

Each task identifier binds every step to its listed requirements. All results below are expected outcomes. Record the observed exit code, command, revision and relevant input hashes during execution. Run commands from the topic root unless the test explicitly runs inside a guest. Add the named assertions to the indicated test file before the production change. Run the stated test command at red and green. A missing dependency, parse error or skipped scenario does not prove a red or green result.

For Tasks 1–8, check step 1 with the exact command in step 2. Require discovery of the named regression case and the expected failure. A missing test file or a zero-test run is a harness failure. In step 3 rerun that command for the stated intermediate result. Step 4 requires the complete focused suite to pass. In step 5 inspect the staged diff and names before committing. Require a clean whitespace check, no extra paths and a new local commit.

Before committing each implementation task, run Bash syntax checks on changed shell entry points and libraries. Compile changed Python modules in an isolated cache. Stage only task paths after verifying the topic branch. Review the staged diff and require the whitespace check to pass. Retain the local commit ID. Never stage guest disks, secrets, captures or backups.

## Implementation tasks

### Task 1. Recognize deployments without mutation (R1)

**Files**

- Create `lib/reinstall.sh`.
- Modify `lib/service_settings.py`, `lib/interactive_params.sh`.
- Test `tests/unit/test_reinstall_entry.bats`.

**Interfaces**

- Consumes load_service_settings ROOT and validate_service_settings in lib/service_modes.sh.
- Produces classify_deployment ROOT LEGACY_ROOT prints fresh, existing, interrupted or conflict. choose_operation STATE prints exit, recover or reinstall. preflight_ports ROOT validates exported candidate fields. All return zero on success and nonzero on refusal.

- [ ] **1.1 — R1.** Add the following regression case. Cover a user database without .env, legacy paths, interrupted backup, broken links, duplicate settings and mismatched listeners. Use a pseudo-terminal for all three choices, empty input, timeout and EOF. Assert a noninteractive rerun cannot select cleanup even with FT_AUTO_CLEANUP=2. Compare file hashes before and after each refusal.

```bats
@test "an environment marker blocks fresh setup" {
  mkdir -p "$BATS_TEST_TMPDIR/node"
  touch "$BATS_TEST_TMPDIR/node/.env"
  source lib/reinstall.sh
  run classify_deployment "$BATS_TEST_TMPDIR/node" "$BATS_TEST_TMPDIR/old"
  [ "$output" = existing ]
}
```

- [ ] **1.2 — R1.** Run the focused check. Expect failure because of this condition — marker reported as fresh or classifier absent.

```bash
bats tests/unit/test_reinstall_entry.bats tests/unit/test_service_modes.bats
```

- [ ] **1.3 — R1.** Classify markers before loading any mutating module. Resolve interrupted state before the normal menu. Read .env as data. Reuse read_settings and legacy_settings. Keep the optional FT_MANAGED_DNS marker separate from the six required mode fields. Treat absence as unmanaged unless managed files conflict. Reject unknown values. Handle legacy application paths, missing marker targets and deployment trees with an incomplete inventory before treating any node as fresh. This predicate covers the common existing markers only. Run the command in step 1.2 and verify that the environment marker case returns existing without any file changes.

```bash
[[ -e "$root/.env" || -L "$root/.env" || -e "$root/data/users.json" || -e "$legacy/data/users.json" ]]
```

- [ ] **1.4 — R1.** Prompt only for enabled port fields using their current values. Allow unchanged ports only when owned by the deployment. Compare both families against listeners, SSH, ACME, private receivers, Unbound and optional services. Reject duplicates and invalid values before confirmation. Run the focused check. Require exit zero. Expected result — existing, interrupted, legacy, cancelled and conflict cases preserve state. Fresh mode and all five port checks pass.

```bash
bats tests/unit/test_reinstall_entry.bats tests/unit/test_service_modes.bats
```

- [ ] **1.5 — R1.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/reinstall.sh lib/service_settings.py lib/interactive_params.sh tests/unit/test_reinstall_entry.bats
git diff --cached --check
git commit -m "feat(installer): classify deployments and validate saved endpoints"
```

### Task 2. Protect a restorable deployment generation (R2)

**Files**

- Create `lib/deployment_snapshot.py`.
- Modify `lib/reinstall.sh`.
- Test `tests/unit/test_deployment_snapshot.py`.

**Interfaces**

- Consumes Task 1 classification and the existing /var/lock/familytraffic_users.lock convention.
- Produces snapshot(directory: Path, paths: list) and restore(directory: Path) return None or raise on failure. verify(directory: Path) checks every recorded object. checkpoint(directory: Path, phase: str) persists progress. The directory is a new root-owned child of /var/backups/familytraffic.

- [ ] **2.1 — R2.** Add the following regression case. Add assertions for a symlink and its target, permissions, a deliberately truncated backup, an interrupted checkpoint and a concurrent user update. Prove a damaged manifest fails before the first restore write. Assert an unrelated neighboring file survives.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from lib.deployment_snapshot import snapshot, restore
class SnapshotTest(unittest.TestCase):
    def test_absence(self):
        with TemporaryDirectory() as t:
            root = Path(t)
            file = root / "candidate"
            snapshot(root / "backup", [file])
            file.write_text("changed")
            restore(root / "backup")
            self.assertFalse(file.exists())
```

- [ ] **2.2 — R2.** Run the focused check. Expect failure because of this condition — snapshot API unavailable or restoration differs.

```bash
python3 -m unittest discover -s tests/unit -p test_deployment_snapshot.py
```

- [ ] **2.3 — R2.** Use a restrictive umask and unique directory. Lock deployment changes, then acquire the same user lock used in lib/user_management.sh. Re-read fingerprints under lock. Avoid taking that lock recursively during exports. Record absolute managed paths, types, modes, uid/gid, hashes, link targets and absence. Refuse paths outside the operation inventory. Use the existing /var/lock/familytraffic_users.lock with the deployment lock held. Import os. Define staged_journal as a flushed temporary file in directory. Expose all four snapshot functions before the partial rerun. Hold both locks through activation. Sync the parent directory after the atomic rename. Limit production backups to the protected root. Use caller-owned temporary directories in unit tests. Run the command in step 2.2 and verify that the manifest lists the absent path and preserves the link target before the restore exercise.

```python
os.replace(staged_journal, directory / "state.json")
```

- [ ] **2.4 — R2.** Capture settings, users, exports, keys, certificate links and targets, generated files, service state, prior immutable image ID, firewall deltas and resolver ownership. Capture dynamically selected paths before changing them. Flush a temporary journal and replace it atomically at each phase. Record in-progress changes before writes. Verify all bytes before restoring. Restore symlinks without following them. Preserve earlier backups. Run the focused check. Require exit zero. Expected result — restored bytes and metadata match. Corrupted backups, lock contention and unrelated paths cannot modify originals.

```bash
python3 -m unittest discover -s tests/unit -p test_deployment_snapshot.py
```

- [ ] **2.5 — R2.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/deployment_snapshot.py lib/reinstall.sh tests/unit/test_deployment_snapshot.py
git diff --cached --check
git commit -m "feat(installer): persist protected recovery snapshots and phase state"
```

### Task 3. Stage port changes using saved identities (R1, R2, R3)

**Files**

- Create `lib/reinstall_endpoints.sh`.
- Modify `lib/nginx_stream_generator.sh`, `lib/user_management.sh`, `lib/proxy_security.sh`, `scripts/familytraffic-security`.
- Test `tests/unit/test_reinstall_endpoints.bats`.

**Interfaces**

- Consumes Task 1 validated settings and Task 2 snapshot inventory.
- Produces stage_endpoints ROOT STAGE renders only into STAGE. apply_endpoints ROOT STAGE and restore_endpoints ROOT BACKUP return zero only after the selected endpoint generation is active.

- [ ] **3.1 — R1, R2, R3.** Add the following regression case. In BATS setup create node, stage and before under BATS_TEST_TMPDIR. Build proxy and both fixtures from the existing service mode tests with a saved user and export. Exercise old and unchanged ports, TLS and plaintext endpoints, a pending account and an unrelated firewall grant. Compare old and candidate exports with synthetic credentials. Initialize every disabled port field to an empty string. Test both a captured legacy configuration and the six-field settings format.

```bats
@test "staged endpoints use the selected HTTPS port" {
  source lib/reinstall_endpoints.sh
  export FT_SERVICE_MODE=proxy FT_HTTPS_PROXY_PORT=9443
  run stage_endpoints "$node" "$stage"
  [ "$status" -eq 0 ]
  grep -Eq 'listen +9443 +ssl' "$stage/config/nginx/nginx.conf"
  cmp "$node/data/users.json" "$before"
}
```

- [ ] **3.2 — R1, R2, R3.** Run the focused check. Expect failure because of this condition — candidate renderer missing or stale port emitted.

```bash
bats tests/unit/test_reinstall_endpoints.bats tests/unit/test_proxy_firewall.bats tests/unit/test_user_proxy_credentials.bats
```

- [ ] **3.3 — R1, R2, R3.** Render from one saved selection plus authorized port edits. Reuse render_proxy_listeners, the existing service generators and user export writers with explicit staging destinations. Keep disabled fields empty. Preserve unrelated .env keys, TLS flags, routing, authentication and private receivers. Do not run first-user setup on existing deployments. Pass the preserved certificate directory as cert_path and the effective plaintext flag as notls. Set disabled optional ports to empty strings before rendering. Run the command in step 3.2 and verify that the staged listener contains 9443 and the original user file matches its copy.

```bash
validate_service_settings || return 1
render_proxy_listeners "$cert_path" "$notls" > "$stage/proxy-listeners.conf" || return 1
```

- [ ] **3.4 — R1, R2, R3.** Validate staged nginx and Xray with the selected local image before publication. Preserve the previous immutable image. Reuse security_stage_nginx, security_reconcile_policy and reconcile_proxy_firewall. Track only managed changes to UFW and Fail2ban. Record old managed endpoints before reading the new selection. Validate the staged nginx file against the new port map. Activate selected grants, verify new listeners, then retire superseded grants. Return errors to the outer transaction for a single restore. Implement restore_endpoints without calling it from apply_endpoints. Keep the standalone security command contract. Run the focused check. Require exit zero. Expected result — new endpoint and client exports agree. User and key hashes, closed pending accounts and unrelated rules remain unchanged.

```bash
bats tests/unit/test_reinstall_endpoints.bats tests/unit/test_proxy_firewall.bats tests/unit/test_user_proxy_credentials.bats
```

- [ ] **3.5 — R1, R2, R3.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/reinstall_endpoints.sh lib/nginx_stream_generator.sh lib/user_management.sh lib/proxy_security.sh scripts/familytraffic-security tests/unit/test_reinstall_endpoints.bats
git diff --cached --check
git commit -m "feat(proxy): stage and reconcile selected ports without rotating credentials"
```

### Task 4. Prepare and authenticate the shared resolver (R4, R5)

**Files**

- Create `lib/managed_dns.py`, `lib/managed_dns.sh`.
- Modify `lib/dependencies.sh`.
- Test `tests/unit/test_managed_dns.py`.

**Interfaces**

- Consumes Task 2 snapshot and the saved DNS marker from Task 1.
- Produces render_unbound() returns text. probe_dot(address, hostname, name) returns an authenticated DNS answer or raises. dns_prepare STAGE verifies ownership, saves a proposed change set and validates the configuration without switching clients.

- [ ] **4.1 — R4, R5.** Add the following regression case. Assert loopback-only listeners, bounded expiry, no recursion outside the root forward zone and exact authenticated targets. Mock a wrong TLS name, expired certificate, malformed reply, one healthy upstream and total failure. Verify zero mutation of resolver files when all probes fail.

```python
import unittest
from lib.managed_dns import render_unbound
class DNSConfigTest(unittest.TestCase):
    def test_strict(self):
        config = render_unbound()
        for setting in ("forward-tls-upstream: yes", "forward-first: no",
                        "rrset-cache-size: 64m", "msg-cache-size: 32m",
                        "serve-expired-ttl-reset: no"):
            self.assertIn(setting, config)
        self.assertEqual(config.count("forward-addr:"), 3)
```

- [ ] **4.2 — R4, R5.** Run the focused check. Expect failure because of this condition — missing renderer or a public plaintext target.

```bash
python3 -m unittest discover -s tests/unit -p test_managed_dns.py
```

- [ ] **4.3 — R4, R5.** Render a standalone managed Unbound configuration. Bind 127.0.0.1 and only bind ::1 where available. Use the system CA bundle, prefetch, serve-expired, serve-expired-ttl 86400 and a positive refresh wait before serving stale answers. Reject a conflicting existing resolver, unsupported ownership or split DNS. Require accurate time, trusted CA files and a checked service configuration. Initialize lines with the server options, CA bundle, forward-zone, root name, forward-first: no and forward-tls-upstream: yes. Join the entries with newlines. Run the command in step 4.2 and verify that the strict configuration assertions pass with exactly three authenticated forwarders.

```python
targets = (("1.1.1.1", "cloudflare-dns.com"),
           ("8.8.8.8", "dns.google"), ("9.9.9.9", "dns.quad9.net"))
for address, hostname in targets:
    lines.append(f"  forward-addr: {address}@853#{hostname}")
```

- [ ] **4.4 — R4, R5.** Use a verified TLS context with the numeric address and the provider name as server_hostname. Send length-prefixed DNS wire queries. Check transaction ID, response flags, question and answer. Require one positive probe before switching. Prepare Unbound, nftables and CA dependencies before the switch. Suppress automatic package starts during staging and restore the old start policy on every exit. Run the focused check. Require exit zero. Expected result — three named TLS targets, expiry bound and certificate rejection pass. Require unbound-checkconf on the staged guest file before activation.

```bash
python3 -m unittest discover -s tests/unit -p test_managed_dns.py
```

- [ ] **4.5 — R4, R5.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/managed_dns.py lib/managed_dns.sh lib/dependencies.sh tests/unit/test_managed_dns.py
git diff --cached --check
git commit -m "feat(dns): stage a loopback cache with authenticated upstreams"
```

### Task 5. Protect host DNS and restore the prior network policy (R2, R4, R5)

**Files**

- Create `lib/dns_policy.sh`.
- Modify `lib/managed_dns.sh`, `lib/managed_dns.py`.
- Test `tests/unit/test_dns_policy.bats`.

**Interfaces**

- Consumes Task 2 verified snapshot, Task 4 dns_prepare and the selected network owner.
- Produces render_dns_guard emits nft syntax. dns_activate STAGE BACKUP and dns_restore BACKUP return zero only after verifying the resulting policy. dns_check NAME returns 0 for success, 1 for confirmed local failure and 2 for uncertain or upstream failure.

- [ ] **5.1 — R2, R4, R5.** Add the following regression case. Use command doubles for nft, nmcli, systemctl and resolvectl. Reject conflicting tables and unknown resolver owners. Test static files, symlinks, active resolved and NetworkManager. Check both address families, second application, partial failure and exact recovery order. Verify no reload of an unrelated interface.

```bats
@test "DNS protection leaves forwarded traffic alone" {
  source lib/dns_policy.sh
  run render_dns_guard
  [ "$status" -eq 0 ]
  [[ "$output" == *"hook output"* ]]
  [[ "$output" != *"hook forward"* ]]
  [[ "$output" != *"flush ruleset"* ]]
}
```

- [ ] **5.2 — R2, R4, R5.** Run the focused check. Expect failure because of this condition — missing guard or outgoing DNS unprotected.

```bash
bats tests/unit/test_dns_policy.bats tests/unit/test_installer_security_setup.bats
```

- [ ] **5.3 — R2, R4, R5.** Validate the transaction with nft -c -f in an isolated namespace. Install only the owned inet table as one batch. Order its systemd unit before networking and dependent units. Make successful guard startup a prerequisite for managed clients. Abort before switching on an unsupported backend. When replacing an owned table, include removal and recreation in the same checked nft batch. Preserve the guard during reload. Start the checked resolver with automatic restart. Keep unmanaged rules and the global nftables service state intact. Use this output from render_dns_guard. Run the command in step 5.2 and verify that the rendered inet table has just one output hook and no forward chain.

```nft
table inet familytraffic_dns {
  chain output {
    type filter hook output priority -10; policy accept;
    oifname != "lo" udp dport 53 drop
    oifname != "lo" tcp dport 53 drop
  }
}
```

- [ ] **5.4 — R2, R4, R5.** Apply only DNS fields of active profiles, ignoring auto DNS for IPv4 and IPv6. Reapply without cycling SSH. Direct systemd-resolved global and link DNS to Unbound and clear fallback servers. Preserve managed symlinks. Atomically update static files. On restore verify prior profile values, links, service state and DNS targets before releasing the guard. If verification fails keep the guard and backup. Compare the same fresh name against direct authenticated probes from Task 4. A failed configuration check, invalid local listener or a successful authenticated upstream response alongside persistent local failure returns 1. When all upstreams fail and local checks pass, or the result is inconclusive, return 2. Never remove the guard for an outage. Restore a previous managed table if present. Run the focused check. Require exit zero. Expected result — one managed table, unchanged unrelated rules, correct return codes and rollback order. Confirm effective blocking in Task 8.

```bash
bats tests/unit/test_dns_policy.bats tests/unit/test_installer_security_setup.bats
```

- [ ] **5.5 — R2, R4, R5.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/dns_policy.sh lib/managed_dns.sh lib/managed_dns.py tests/unit/test_dns_policy.bats
git diff --cached --check
git commit -m "feat(dns): protect local resolution across reload and recovery"
```

### Task 6. Route every managed application lookup to loopback (R3, R4, R5)

**Files**

- Create `lib/managed_compose.sh`.
- Modify `lib/orchestrator.sh`, `lib/mtproxy_manager.sh`, `lib/interactive_params.sh`, `lib/certificate_manager.sh`, `lib/letsencrypt_integration.sh`, `lib/verification.sh`, `scripts/familytraffic`, `scripts/familytraffic-security`.
- Test `tests/unit/test_dns_consumers.bats`.

**Interfaces**

- Consumes Task 1 marker, Task 3 staged files and Task 5 active resolver.
- Produces managed_compose ROOT POLICY ARGS... runs Compose using managed or original settings. managed_lookup NAME queries loopback when FT_MANAGED_DNS=1. Use the previous policy for rollback.

- [ ] **6.1 — R3, R4, R5.** Add the following regression case. Capture Compose arguments on normal start, security apply and restoration with the old immutable image. Parse resolved Compose output. Assert managed host-network DNS contains only loopback. Verify legacy, vpn and recovery behavior. Assert no direct OpenDNS probe, public DNS benchmark or explicit public lookup on a managed rerun.

```bats
@test "managed certificate lookup targets loopback" {
  source lib/managed_compose.sh
  dig() { printf '%s\n' "$@"; }
  export FT_MANAGED_DNS=1
  run managed_lookup service.test
  [[ "$output" == *"@127.0.0.1"* ]]
}
```

- [ ] **6.2 — R3, R4, R5.** Run the focused check. Expect failure because of this condition — managed lookup absent or Compose omits the DNS override.

```bash
bats tests/unit/test_dns_consumers.bats tests/unit/test_install_acme.bats tests/unit/test_proxy_security_migration.bats
```

- [ ] **6.3 — R3, R4, R5.** Generate docker-compose.dns.yml for the familytraffic service with dns set to [127.0.0.1]. Pass it explicitly with the base file and any saved security and rollback overrides. Keep the final image override last. Preserve existing file precedence for unmanaged paths. Install helper modules with the CLI. Load the candidate policy explicitly during activation before committing its marker. Reuse the saved policy for normal commands and rollback. Source managed_compose.sh for shared lookups. Preserve fallback behavior only in the unmanaged branch. Run the command in step 6.2 and verify that the managed lookup double receives @127.0.0.1 and the Compose arguments retain the DNS override.

```bash
managed_lookup() {
    if [[ ${FT_MANAGED_DNS:-0} == 1 ]]; then
        dig +short @127.0.0.1 "$1" A
    else
        dig +short "$1" A
    fi
}
```

- [ ] **6.4 — R3, R4, R5.** Keep Xray AsIs. Generate loopback-only explicit DNS and preserve receiver and routing settings. Point enabled MTProxy DNS to udp://127.0.0.1. Use local lookups in certificate and verification helpers. Suppress the old public DNS chooser and direct public IP discovery query for managed operations. Keep original bootstrap resolution before activation. Run the focused check. Require exit zero. Expected result — all managed callers retain loopback and prior deployments keep their original resolver path.

```bash
bats tests/unit/test_dns_consumers.bats tests/unit/test_install_acme.bats tests/unit/test_proxy_security_migration.bats
```

- [ ] **6.5 — R3, R4, R5.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/managed_compose.sh lib/orchestrator.sh lib/mtproxy_manager.sh lib/interactive_params.sh lib/certificate_manager.sh lib/letsencrypt_integration.sh lib/verification.sh scripts/familytraffic scripts/familytraffic-security tests/unit/test_dns_consumers.bats
git diff --cached --check
git commit -m "feat(proxy): keep DNS settings across Compose and CLI operations"
```

### Task 7. Connect the menu and the activation decision (R1, R2, R3, R4, R5, R6)

**Files**

- Create `lib/deployment_transaction.sh`.
- Modify `install.sh`, `lib/reinstall.sh`, `lib/orchestrator.sh`, `lib/verification.sh`, `scripts/familytraffic-security`.
- Test `tests/unit/test_deployment_transaction.bats`.

**Interfaces**

- Consumes Tasks 1–6. Pass the inspected generation, selected operation and saved DNS policy to one coordinator. Keep the existing fresh-only guard inside orchestrate_installation.
- Produces run_deployment OP ROOT runs fresh, recover or reinstall. finish_activation DNS_RESULT returns 0 for commit, 1 for a rolled-back local failure and 2 for incomplete verification. commit_generation, restore_generation and retain_pending take no arguments and return a shell status. They publish verified state, restore the verified snapshot or persist incomplete verification respectively. An incomplete transaction preserves its backup and guard.

- [ ] **7.1 — R1, R2, R3, R4, R5, R6.** Add the following regression case. Set events="$BATS_TEST_TMPDIR/events" and create it empty in BATS setup. Add a case where commit_generation logs commit and returns 1. Expect exactly commit then restore with status 1. On a failed restore require status 2, the retained backup location and no success message. Replace the three decision actions with logging doubles after sourcing the library. Assert a confirmed local failure restores once. Check rollback failure, INT, TERM, missing backup, successful retry and normal exit. Use a simulated terminal here. Reserve real installer runs for Task 8.

```bats
@test "unconfirmed DNS loss keeps protection" {
  source lib/deployment_transaction.sh
  commit_generation() { echo commit >> "$events"; }
  restore_generation() { echo restore >> "$events"; }
  retain_pending() { echo pending >> "$events"; }
  run finish_activation 2
  [ "$status" -eq 2 ]
  grep -qx pending "$events"
  ! grep -qx restore "$events"
}
```

- [ ] **7.2 — R1, R2, R3, R4, R5, R6.** Run the focused check. Expect failure because of this condition — dispatch missing or pending branch restores plaintext.

```bash
bats tests/unit/test_deployment_transaction.bats tests/unit/test_installer_runtime.bats tests/unit/test_pending_proxy_setup.bats
```

- [ ] **7.3 — R1, R2, R3, R4, R5, R6.** Dispatch after check_root and before migration or old cleanup. Remove the misleading automatic cleanup hints for saved deployments. Leave clean provisioning interactive or unattended as before. Show the port and DNS differences, possible outage, backup location and plaintext rollback warning. Do not select an operation on cancellation. Make exit the default. Refuse noninteractive reruns with a nonzero diagnostic before dependencies or cleanup. Require explicit confirmation for recovery or reinstall. Recheck inputs under lock and verify a protected snapshot before mutations. For an unfinished journal allow only explicit retry or restoration of the recorded operation. Warn before restoring plaintext. Block unrelated writes. On a fresh failure remove only resources created during this attempt. Run the command in step 7.2 and verify that the test doubles show only the expected decision actions for each injected exit code.

```bash
finish_activation() {
    case "$1" in
        0) if commit_generation; then return 0; fi
           restore_generation || return 2
           return 1 ;;
        1) restore_generation || return 2
           return 1 ;;
        *) retain_pending || return 2
           return 2 ;;
    esac
}
```

- [ ] **7.4 — R1, R2, R3, R4, R5, R6.** For a proxy-enabled fresh or reinstall run, prepare and activate DNS, apply the selected generation and verify listeners, security, exports and authenticated traffic. Recovery uses its saved policy. Keep fresh pending users closed. Require a successful configuration check, healthy container, actual listeners, preserved SSH policy and matching identity hashes. Check anonymous 407 and the corresponding journal event where applicable. Verify VLESS independently in combined mode. Treat invalid configuration as local failure. Preserve the journal on uncertain failure. Write the marker only on commit. Restore the original image, service and resolver generation on local failure. Suppress the generic retry trap on existing deployments. Run final local checks before commit_generation. Publish settings atomically and persist the completion checkpoint. On a write error restore the previous generation once. Prevent signal and exit handlers from repeating a completed restore. Report the failing stage, backup path and rollback result without secrets. Define restore_generation to restore changed endpoints and any affected resolver state under the Task 2 checkpoint. Preserve the guard on incomplete restoration. Return 2 and identify the failed step. Never let a successful rollback report a successful install. Define retain_pending to persist the pending decision and print the protected path without secrets. Connect the fresh DNS transaction before changes to host network settings. Preserve the earlier bootstrap path only until the protected resolver is ready. Ensure disabled services and authentication pending mode cannot trigger an invalid traffic probe. Run the focused check. Require exit zero. Expected result — all decision traces match. Existing deployments never call cleanup. A handled interruption cannot commit or lose the backup.

```bash
bats tests/unit/test_deployment_transaction.bats tests/unit/test_installer_runtime.bats tests/unit/test_pending_proxy_setup.bats
```

- [ ] **7.5 — R1, R2, R3, R4, R5, R6.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- lib/deployment_transaction.sh install.sh lib/reinstall.sh lib/orchestrator.sh lib/verification.sh scripts/familytraffic-security tests/unit/test_deployment_transaction.bats
git diff --cached --check
git commit -m "feat(installer): coordinate recovery, port changes and DNS activation"
```

### Task 8. Prove service and DNS behavior on disposable guests (R1, R2, R3, R4, R5, R6)

**Files**

- Create `tests/integration/reinstall_guest.py`, `tests/integration/dot_fixture.py`.
- Modify `tests/integration/test_installer_firewall.py`, `tests/security_lab/node.Dockerfile`.
- Test `tests/integration/test_reinstall_vm.py`.

**Interfaces**

- Consumes Task 7 entry point and local reviewed application image. Use synthetic accounts, keys, a guest-only CA, a controlled client and three isolated TLS resolver fixtures.
- Produces run_matrix() in tests/integration/reinstall_guest.py returns a dict of observed values. tests/integration/test_reinstall_vm.py checks it. No fixture accepts an arbitrary remote target.

- [ ] **8.1 — R1, R2, R3, R4, R5, R6.** Add the following regression case. Provision a throwaway QEMU guest with a read-only Ubuntu 24.04 base and temporary writable overlay. Use software emulation if KVM is unavailable. Use isolated guest networks with an independent management peer, DHCP and the three DoT fixtures. Preload packages, application image and synthetic certificates before disconnecting external networking. Reject absent guest isolation. A missing fixture is a blocker. Pass the local qcow2 path through FT_TEST_BASE and resolve it to a pathlib.Path named base. Import tempfile, pathlib and subprocess. Refuse paths that are missing or writable production disks. Launch with 896 MiB RAM and no swap for the memory run. Run every guest command through a test-owned serial console or a socket belonging to this guest. Build the application image once before booting the guest. Create reinstall_guest.py and dot_fixture.py now. Implement run_matrix for the isolated negative control first. In that guest omit the DNS guard and send an explicit UDP test query to the fixture. Count captured packets and assert the resulting count is positive before evaluating the zero-leak expectation. Reuse its digest if its build inputs stay unchanged. Use a separate overlay for the normal run in step 8.3. Never count fixture control packets as managed traffic. Confirm capture is alive before each probe and require positive control packets for TCP and UDP over each enabled address family. Reject a missing capture, zero control packets or failed fixtures as inconclusive.


```bash
docker build -f docker/familytraffic/Dockerfile -t familytraffic:proxy-security .
test -r "$FT_TEST_BASE"
```

```python
import unittest
from reinstall_guest import run_matrix
class GuestAcceptance(unittest.TestCase):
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
```

- [ ] **8.2 — R1, R2, R3, R4, R5, R6.** Run the focused check. Expect failure because of this condition — the negative-control guest leaks the controlled port-53 packet and fails the assertion.

```bash
python3 tests/integration/test_reinstall_vm.py
```

- [ ] **8.3 — R1, R2, R3, R4, R5, R6.** Use a new guest overlay with the approved guard in place. Build the matrix below using a pseudo-terminal for choices. Assign the nine rows IDs 1 through 9 in order. Collect measured results. Require a live capture on the external guest interface throughout the managed window. Install nftables in tests/security_lab/node.Dockerfile. Extend tests/integration/test_installer_firewall.py with an isolated regression confirming that the existing SSH input grant survives a reload with the DNS guard present. Leave dual-stack output assertions in the VM because the existing UFW lab disables IPv6. Take before and after inventories with SHA-256, modes, links, socket and firewall state. Force failures with guest-only command doubles and isolated network controls. Collect exit codes and test peer observations without credentials. Verify the fixture can detect a known plaintext test packet before the managed policy starts. Reset capture counters at activation. Keep a small result for each matrix row and assert each expected outcome in the test. Use guest TLS endpoints bound to the fixture addresses with a guest-only trust bundle. Never install test roots on the development host. Run the command in step 8.2 and verify that the normal guest reports one result for every row and the isolated control captures at least one test query.

```python
with tempfile.TemporaryDirectory() as work:
    overlay = pathlib.Path(work) / "node.qcow2"
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(base.resolve()), str(overlay)], check=True)
```

- [ ] **8.4 — R1, R2, R3, R4, R5, R6.** Measure query counts from the controlled servers and Unbound. Record cold and warm lookup results. Simulate expiry on a disposable clock with valid certificates. Check for OOM with guest kernel records and cgroup counters. Retain the normal guard for this run. Verify guard loading before managed clients on reboot and inject a guard startup failure on a disposable overlay. Require no managed public resolver use when startup fails. Keep the negative control isolated from the managed packet counter. Include a second SSH session after activation and rollback. Run the focused check. Require exit zero. Expected result — all guest scenarios pass on the restored build. No skipped required scenario, plaintext query, identity mismatch or OOM event.

```bash
python3 tests/integration/test_reinstall_vm.py
```

- [ ] **8.5 — R1, R2, R3, R4, R5, R6.** Review and commit only these paths. Expect a clean staged whitespace check and a local commit.

```bash
git add -- tests/integration/reinstall_guest.py tests/integration/dot_fixture.py tests/integration/test_installer_firewall.py tests/security_lab/node.Dockerfile tests/integration/test_reinstall_vm.py
git diff --cached --check
git commit -m "test(installer): exercise rollback and private DNS under failure"
```

## Guest matrix for Task 8

| Requirement | Operation | Mandatory evidence |
|---|---|---|
| R1 | Run fresh proxy, combined and VPN-only installs. Repeat with a populated legacy tree. Select exit, EOF, invalid input and a noninteractive rerun. | Fresh modes remain available. No writes on rejection. No cleanup or retry prompt. VPN-only retains its original DNS. |
| R1, R3 | Select a busy port, a disabled endpoint, a duplicate and then a valid HTTPS port. Recover and reinstall twice. | Reject invalid candidates before mutation. New exported URL and actual socket agree. No duplicate grants. Recovery retains unmanaged DNS where applicable. |
| R2, R3 | Interrupt a change after DNS, listeners, each UFW family, the DNS table and final local verification. Repeat with backup corruption and a failed restore. | For a successful restore require matching identities, file hashes, ownership, permissions, links, immutable image, network settings, unrelated rules, service probes and a new SSH session. A corrupt backup prevents mutation. A failed restore exits nonzero, retains the guard and protected inventory, and identifies the failed stage. No earlier backup is overwritten. |
| R3 | Connect as a saved user and without credentials. Also test a closed installation awaiting its first user and connect over VLESS in combined mode. | Authenticated traffic reaches a controlled endpoint. Anonymous CONNECT receives 407 with a new journal event. The pending account cannot forward. VLESS still connects. |
| R4 | Query a new name on the host then from the container before expiry. Renew DHCP, reload UFW and reboot. Repeat probes after each transition. | The second lookup hits the shared cache. Capture only authenticated upstream traffic. No public resolver or public port 53 listener appears. |
| R5 | Fail one upstream, invalidate a certificate, then stop all three. Test a new name, a cached record within its stale window and a record older than 86,400 seconds past expiry. | Fresh queries survive one failure. Reject the wrong certificate. Only eligible stale data remains available with all providers down. No stale timer extension. |
| R5 | Fail the local resolver, restart it, then restore providers. Attempt direct TCP and UDP port 53 on both IP families. | Guard remains active through restart. No external plaintext packets. A fresh name resolves after recovery. No promise of a warm cache after restart. |
| R2, R5 | Fail all DoT probes before switch, then separately after switch and before commit. Fail only the local lookup while a direct authenticated probe succeeds. | Preflight preserves the original state. Uncertain failure after switch retains the guard and backup. Explicit retry works. Confirmed local failure rolls back and reports prior plaintext policy if applicable. |
| R6 | Fill the cache using distinct fixture names and repeat failover. | Observe peak RSS, restart count and zero OOM kills. Preserve redacted evidence and image digests. |

### Task 9. Verify the release and document the operator workflow (R1–R6)

**Files:** Modify `docs/INSTALLER_RECOVERY.md`, `README.md` and `.github/workflows/lint-and-test.yml`. Use the tests in Tasks 1–8 and the existing integration suites. Keep VM fault injection on isolated runners.

**Interfaces:** Consume the Task 8 evidence dict and the existing FT_TEST_IMAGE and FT_UFW_TEST_IMAGE conventions. Produce a reviewed guide and redacted results tied to one commit and dependency set.

- [ ] **9.1 — R1–R6.** Confirm the current guide lacks the new menu and strict policy. Check the CI unit job for Python discovery. Expect both initial checks to exit 1.

```bash
grep -F 'FT_MANAGED_DNS' docs/INSTALLER_RECOVERY.md
grep -F 'discover -s tests/unit' .github/workflows/lint-and-test.yml
```

- [ ] **9.2 — R1–R6.** Explain exit, repair, reinstall, protected backup location, pending-state retry, recovery after interruption and the plaintext rollback warning. Document loopback resolution, the host-wide port 53 restriction, stale limits, loss of cache on restart and the unchanged VPN-only path. Keep the existing SSH input policy separate from the DNS output table. Add the Python unit discovery step alongside BATS in CI. Require both commands below to succeed.

```bash
grep -F 'FT_MANAGED_DNS' docs/INSTALLER_RECOVERY.md
grep -F 'discover -s tests/unit' .github/workflows/lint-and-test.yml
```

- [ ] **9.3 — R1–R6.** On the final stable inputs run the full project CI suite once, including the new unit tests. Use the same isolated image and fixture versions for the acceptance tests. The security lab deletes its temporary node. Build the persistent test node with nftables explicitly and pass its tag to both monitoring and firewall tests. Record the inspected image ID. Reuse matching evidence from Task 8. Require exit zero per command. Record skipped tests separately. Missing prerequisites and skipped required cases remain unresolved.

```bash
./tests/lint.sh
bats --print-output-on-failure tests/unit/
bats --count tests/integration/
bats --count tests/performance/
go -C monitoring/exporter test -race ./...
docker run --rm --entrypoint promtool -v "$PWD/monitoring/prometheus:/work:ro" -w /work prom/prometheus:v3.11.3 check rules familytraffic.rules.yml
docker run --rm --entrypoint promtool -v "$PWD/monitoring/prometheus:/work:ro" -w /work prom/prometheus:v3.11.3 test rules familytraffic.rules.test.yml
python3 -m unittest discover -s tests/unit -p 'test_*.py'
python3 -m unittest discover -s tests/monitoring -p 'test_*.py'
bash docker/familytraffic/xray/test.sh focused
bash docker/familytraffic/xray/test.sh all
docker image inspect familytraffic:proxy-security --format '{{.Id}}'
FT_TEST_IMAGE=familytraffic:proxy-security bash tests/integration/test_service_mode_runtime.sh
bash tests/security_lab/run.sh --image familytraffic:proxy-security
docker build -f tests/security_lab/node.Dockerfile -t familytraffic-security-node:local .
FT_TRAFFIC_NODE_IMAGE=familytraffic-security-node:local FT_TRAFFIC_IMAGE=familytraffic:proxy-security bash tests/monitoring/run.sh
docker image inspect familytraffic-security-node:local --format '{{.Id}}'
FT_UFW_TEST_IMAGE=familytraffic-security-node:local python3 tests/integration/test_installer_firewall.py
FT_TEST_IMAGE=familytraffic:proxy-security python3 tests/integration/test_deferred_proxy.py
python3 tests/integration/test_security_probe_startup.py
```

- [ ] **9.4 — R1–R6.** Require exactly the deployment guide, README and CI workflow as staged paths. Record the resulting commit.

```bash
git add -- docs/INSTALLER_RECOVERY.md README.md .github/workflows/lint-and-test.yml
git diff --cached --check
git commit -m "docs(installer): document safe recovery and DNS verification"
```

- [ ] **9.5 — R1–R6.** Reconcile each matrix row against real observations. Use wiki_spec_search and wiki_spec_context before editing related scenarios. Preserve existing IDs for unchanged contracts. Add matching executable scenarios and bindings for the new observable behavior. Refresh the graph where available and run wiki_spec_resolve against a fresh snapshot. Otherwise record graph_unavailable and use source and test evidence. Update deployment guidance and task evidence through iwiki. Require wiki_lint without new task or documentation findings. Run check-chain result against this plan and the repository completion check. Escalate unresolved evidence. Do not publish.

```bash
python3 "$CODEX_HOME/hooks/chain-gate.py" --finish proxy-dns-reinstall-diagnosis
```

Expected final result: the completion check exits zero after reconciliation. No operation on a live VPS is authorized by this plan.

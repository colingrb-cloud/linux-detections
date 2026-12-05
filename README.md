# linux-detections

![sigma-validate](https://github.com/colingrb-cloud/linux-detections/actions/workflows/validate.yml/badge.svg)
![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Linux detection engineering and vulnerability telemetry research. I study how known Linux privilege escalation, credential access and persistence techniques — including publicly disclosed CVEs — manifest in `auditd` and syscall telemetry, then write high-fidelity Sigma and auditd rules to detect them. All work happens in an isolated home lab.

<!-- BEGIN GENERATED: summary -->
**15 rules** across 4 tactics · **10** backed by a lab event that CI replays · **20** replay cases on every push
<!-- END GENERATED: summary -->

**Jump to:** [How it works](#how-a-detection-gets-built-and-proven) · [Coverage](#coverage) · [Run the checks](#run-the-checks) · [Layout](#repository-layout) · [Known gaps](#known-gaps-and-roadmap)

## How a detection gets built and proven

```mermaid
flowchart LR
    T["Attack command<br/>tests/validation.md"] --> A["auditd on the target<br/>auditd/lab.rules"]
    A -->|"keyed audit event"| E["Event excerpt<br/>tests/sample-events/"]
    A -.->|"same key"| R["Sigma rule<br/>rules/"]
    E --> C{{"CI: replay_samples.py"}}
    R --> C
    R --> S{{"CI: sigma check"}}
```

1. **Trigger.** Every rule has an attack command in [`tests/validation.md`](tests/validation.md) that fires it on demand.
2. **Telemetry.** A watch or syscall rule in [`auditd/lab.rules`](auditd/lab.rules) tags the resulting event with a key.
3. **Rule.** A Sigma rule in [`rules/`](rules/) matches on that key, plus whatever filters the false positives need.
4. **Proof.** The event is saved under [`tests/sample-events/`](tests/sample-events/), and CI replays it against the rule on every push. A rule that misses its own trigger fails the build.

## Coverage

Generated from the rule files by `tools/gen_coverage.py` — CI fails if this table is out of date.

<!-- BEGIN GENERATED: coverage -->
### Persistence (7)

| Detection | ATT&CK | Data source | Status | Proof |
|---|---|---|---|---|
| [authorized_keys Modified](rules/persistence/lnx_auditd_authorized_keys_write.yml) | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | auditd: `persist_auth_keys` | test | captured event |
| [Cron Configuration Modified](rules/persistence/lnx_auditd_cron_modification.yml) | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | auditd: `persist_cron_mod` | test | captured event |
| [Kernel Module Load via init_module or finit_module Syscall](rules/persistence/lnx_auditd_kernel_module_load.yml) | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | auditd: `persist_kmod_load` | experimental | not yet |
| [Shell Startup File Append](rules/persistence/lnx_shell_rc_append.yml) | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | process creation (`proc_exec`) | experimental | not yet |
| [Shell Startup File Written](rules/persistence/lnx_auditd_shell_rc_write.yml) | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | auditd: `persist_shell_rc` | experimental | captured event |
| [Systemd Timer Unit Created or Modified](rules/persistence/lnx_auditd_systemd_timer_write.yml) | [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | auditd: `persist_systemd_unit` | experimental | logic only (2 synthetic cases) |
| [Systemd Unit File Created or Modified](rules/persistence/lnx_auditd_systemd_unit_write.yml) | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) | auditd: `persist_systemd_unit` | test | captured event |

### Privilege escalation (4)

| Detection | ATT&CK | Data source | Status | Proof |
|---|---|---|---|---|
| [File Capabilities Granted via setcap](rules/privilege_escalation/lnx_setcap_abuse.yml) | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | process creation (`proc_exec`) | test | captured event |
| [Sudoers File Edited via visudo](rules/privilege_escalation/lnx_auditd_sudoers_visudo_edit.yml) | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | auditd: `privesc_sudoers_mod` | experimental | logic only (2 synthetic cases) |
| [Sudoers File Modified Directly](rules/privilege_escalation/lnx_auditd_sudoers_modification.yml) | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | auditd: `privesc_sudoers_mod` | test | captured event, +2 filter cases |
| [UID/GID Transition Syscall Outside Known Admin Tools](rules/privilege_escalation/lnx_auditd_setuid_syscall.yml) | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | auditd: `privesc_setuid_syscall` | experimental | captured event, +1 filter case |

### Defense impairment (1)

| Detection | ATT&CK | Data source | Status | Proof |
|---|---|---|---|---|
| [Audit Rules Removed, Auditing Disabled or Audit Config Modified](rules/defense_impairment/lnx_auditd_audit_tampering.yml) | [T1685.004](https://attack.mitre.org/techniques/T1685/004/) | auditd: kernel `CONFIG_CHANGE` records, `impair_audit_tamper` | experimental | not yet |

### Credential access (3)

| Detection | ATT&CK | Data source | Status | Proof |
|---|---|---|---|---|
| [Process Memory Dump via /proc](rules/credential_access/lnx_proc_memory_dump.yml) | [T1003.007](https://attack.mitre.org/techniques/T1003/007/) | process creation (`proc_exec`) | experimental | captured event |
| [Read Access to /etc/shadow](rules/credential_access/lnx_auditd_etc_shadow_read.yml) | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | auditd: `cred_shadow_read` | test | captured event, +3 filter cases |
| [SSH Private Key Read by Non-SSH Process](rules/credential_access/lnx_auditd_ssh_private_key_read.yml) | [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | auditd: `cred_ssh_key_read` | test | captured event |
<!-- END GENERATED: coverage -->

**Status** is the Sigma status: `test` rules have fired in the lab, `experimental` rules are new or not yet tuned.
**Proof** says what backs the rule in CI: a *captured event* from the lab, *logic only* (hand-edited events that pin the rule's logic, not evidence it fires on the target), or *not yet*. *Filter cases* are extra events checking that a rule's exclusions drop what they should and nothing more.

## Run the checks

```bash
pip install -r requirements.txt

sigma check --fail-on-error --fail-on-issues rules/   # syntax, schema, ATT&CK taxonomy
python tests/replay_samples.py                         # every rule against its events
python tools/gen_coverage.py --check                   # README coverage matches the rules
```

After adding or changing a rule, run `python tools/gen_coverage.py` to refresh the coverage table.

## Repository layout

```
auditd/lab.rules            auditd policy for the target: watches and syscall rules, each with a key
rules/<tactic>/             Sigma rules, one folder per ATT&CK tactic
tests/validation.md         the attack command that fires each rule
tests/sample-events/        audit event excerpts from the lab, one per rule
tests/synthetic-events/     hand-edited variants that pin filter logic
tests/replay_samples.py     replays events against rules (CI)
tools/gen_coverage.py       builds the coverage table above (CI)
analysis/                   vulnerability telemetry write-ups
docs/lab-setup.md           lab topology, target setup, log pipeline
```

## Lab environment

Two VMs on a host-only network (no internet route):

- **Attacker:** Kali Linux (192.168.56.10)
- **Target:** Ubuntu 24.04 LTS (192.168.56.20), running `auditd` with the policy in `auditd/lab.rules`

Rules are developed against auditd telemetry on the target and triggered manually from the attacker VM. See [`docs/lab-setup.md`](docs/lab-setup.md) for the full setup.

## Design notes

- **auditd keys as the join.** The watches in `auditd/lab.rules` define the keys; the Sigma rules match on them. Change the watch, change the rule — they're one system, not two.
- **Layered coverage beats single-source coverage.** `setcap` abuse fires a process rule *and* the setuid syscall watch when you actually use the capability. Shell-rc persistence is covered by a process rule (appends delivered as a command line) *and* an auditd file-watch rule (builtin echo and editor writes). If one source goes quiet, the technique still shows up.
- **False positives are documented, not hidden.** Every rule lists what legitimately fires it and how the lab deployment handles it. A rule with no FP notes is a rule nobody has run.

## Testing

CI runs three checks on every push:

- `sigma check` — syntax, schema and ATT&CK taxonomy.
- `python tests/replay_samples.py` — replays event files against the rule named in each file's header comment. By default the rule must match; a file with an `# expect: no-match` header is a must-not-fire case and fails the build if the rule fires on it.
- `python tools/gen_coverage.py --check` — the coverage table above matches the rule files.

Two kinds of event file are replayed:

- `tests/sample-events/` — event excerpts from the lab. A rule with no sample it matches only passes while its status is `experimental`.
- `tests/synthetic-events/` — hand-edited variants of those events that pin filter logic: the nightly backup stays quiet, rsync from a sudo session still fires, and so on. Each header says exactly what was changed. They test what I believe an event looks like, not what the lab produces, and they never count as a rule's sample.

The replay rebuilds the coalesced view of an audit event from the raw records (see the docstring in the script), so it tests rule logic against raw auditd field names, not the live Auditbeat output.

## Known gaps and roadmap

**Waiting on a lab run**

- Kernel module load rule — needs a captured sample event and FP tuning against boot/hotplug loads before it leaves experimental.
- Systemd timer rule — needs a captured sample event.
- Audit tampering rule — needs a captured sample event.
- `lnx_shell_rc_append` (process_creation) — needs a captured execve where the append arrives as a command line (`bash -c` or `ssh host '...'`). An interactive `echo ... >> ~/.bashrc` is a shell builtin that creates no process, so until then only the file-watch rule is proven for this technique.
- 32-bit (`arch=b32`) syscall rules — not exercised yet; needs a 32-bit test binary built off-box.
- visudo edit rule — needs a captured sample event.
- The setuid watch now includes `setresuid`/`setresgid` — expect new noise from systemd and cron, and tune the rule's exe filter from what the lab shows.

**Not covered yet**

- Transient timers (`systemd-run --on-calendar`) leave no unit file under the watched paths and are only visible through `proc_exec`.
- Audit tampering by stopping or killing auditd, deleting `/var/log/audit/`, or adding a `never` rule that silences one watch.
- Log shipping off the target (syslog to the Kali box) — the audit tampering rule flags `auditctl -D`, but only while the local log itself survives.

**Open design questions**

- visudo vs. direct sudoers writes — now split by the writing process's exe (direct writes stay critical, visudo edits are low). An attacker can still drive visudo non-interactively (`EDITOR='tee -a' visudo`) and land in the low-severity rule; telling that apart from an admin edit needs more context than the exe.
- The shadow-read backup filter is cron-specific (`auid=0`, no tty) — if the nightly rsync ever moves to a systemd timer the job runs with an unset auid, so the filter needs rethinking rather than just a new value.

## Research notes

- [CVE-2021-3156 (sudo Baron Samedit) — what it looks like in telemetry](analysis/cve-2021-3156-sudo-telemetry.md)

## References

- [MITRE ATT&CK — Linux matrix](https://attack.mitre.org/matrices/linux/)
- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [GTFOBins](https://gtfobins.github.io/) — capability and SUID abuse primitives used in validation

## License

MIT — see [`LICENSE`](LICENSE).

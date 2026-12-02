# linux-detections

![sigma-validate](https://github.com/colingrb-cloud/linux-detections/actions/workflows/validate.yml/badge.svg)
![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Linux detection engineering and vulnerability telemetry research. I study how known Linux privilege escalation, credential access and persistence techniques — including publicly disclosed CVEs — manifest in `auditd` and syscall telemetry, then write high-fidelity Sigma and auditd rules to detect them. All work happens in an isolated home lab.

## Lab environment

Two VMs on a host-only network (no internet route):

- **Attacker:** Kali Linux (192.168.56.10)
- **Target:** Ubuntu 24.04 LTS (192.168.56.20), running `auditd` with the policy in `auditd/lab.rules`

Rules are developed against auditd telemetry on the target and triggered manually from the attacker VM. See `docs/lab-setup.md` for the full setup and `tests/validation.md` for how each rule was fired.

## Coverage

| Rule | MITRE | Data source | Status |
|---|---|---|---|
| Read access to /etc/shadow | T1003.008 | auditd (`cred_shadow_read`) | test |
| SSH private key read | T1552.004 | auditd (`cred_ssh_key_read`) | test |
| Process memory dump via /proc | T1003.007 | process_creation | experimental |
| Sudoers modification | T1548.003 | auditd (`privesc_sudoers_mod`) | test |
| UID/GID transition syscalls | T1548.001 | auditd (`privesc_setuid_syscall`) | experimental |
| setcap abuse | T1548.001 | process_creation | test |
| Cron modification | T1053.003 | auditd (`persist_cron_mod`) | test |
| Systemd unit write | T1543.002 | auditd (`persist_systemd_unit`) | test |
| Systemd timer unit write | T1053.006 | auditd (`persist_systemd_unit`) | experimental |
| Kernel module load | T1547.006 | auditd (`persist_kmod_load`) | experimental |
| authorized_keys write | T1098.004 | auditd (`persist_auth_keys`) | test |
| Shell rc append | T1546.004 | process_creation | experimental |
| Shell rc file write | T1546.004 | auditd (`persist_shell_rc`) | experimental |
| Audit rules removed / auditing disabled / audit config modified | T1685.004 | auditd (`CONFIG_CHANGE` records + `impair_audit_tamper`) | experimental |

## Design notes

- **auditd keys as the join.** The watches in `auditd/lab.rules` define the keys; the Sigma rules match on them. Change the watch, change the rule — they're one system, not two.
- **Layered coverage beats single-source coverage.** `setcap` abuse fires a process rule *and* the setuid syscall watch when you actually use the capability. Shell-rc persistence is covered by a process rule (appends delivered as a command line) *and* an auditd file-watch rule (builtin echo and editor writes). If one source goes quiet, the technique still shows up.
- **False positives are documented, not hidden.** Every rule lists what legitimately fires it and how the lab deployment handles it. A rule with no FP notes is a rule nobody has run.

## Testing

`tests/validation.md` contains the exact trigger command for every rule and the expected auditd key. CI runs two checks on every push:

- `sigma check` — syntax, schema and ATT&CK taxonomy.
- `python tests/replay_samples.py` — replays event files against the rule named in each file's header comment. By default the rule must match; a file with an `# expect: no-match` header is a must-not-fire case and fails the build if the rule fires on it.

Two kinds of event file are replayed:

- `tests/sample-events/` — events captured in the lab. A rule with no captured sample it matches only passes while its status is `experimental`.
- `tests/synthetic-events/` — hand-edited variants of captured events that pin filter logic: the nightly backup stays quiet, rsync from a sudo session still fires, and so on. Each header says exactly what was changed. They test what I believe an event looks like, not what the lab produces, and they never count as a rule's sample.

The replay rebuilds the coalesced view of an audit event from the raw records (see the docstring in the script), so it tests rule logic against raw auditd field names, not the live Auditbeat output.

## Roadmap / known gaps

- visudo vs. direct sudoers writes — currently the same signal; want parent-exe context to split admin edits from tampering
- kernel module load rule is untested — needs a captured sample event and FP tuning against boot/hotplug loads before it leaves experimental
- systemd timer rule is untested — needs a captured sample event; transient timers (`systemd-run --on-calendar`) leave no unit file under the watched paths and are only visible through `proc_exec`
- the shadow-read backup filter is cron-specific (`auid=0`, no tty) — if the nightly rsync ever moves to a systemd timer the job runs with an unset auid, so the filter needs rethinking rather than just a new value
- log shipping off the target (syslog to the Kali box) — the audit tampering rule now flags `auditctl -D`, but only while the local log itself survives
- audit tampering rule is untested and partial — no captured sample yet, and it does not cover stopping or killing auditd, deleting `/var/log/audit/`, or an added `never` rule that silences one watch
- `lnx_shell_rc_append` (process_creation) has no sample event — an interactive `echo ... >> ~/.bashrc` is a shell builtin that creates no process, so the rule needs a captured execve where the append arrives as a command line (`bash -c` or `ssh host '...'`). Until then only the file-watch rule is proven for this technique

## References

- [MITRE ATT&CK — Linux matrix](https://attack.mitre.org/matrices/linux/)
- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [GTFOBins](https://gtfobins.github.io/) — capability and SUID abuse primitives used in validation

## License

MIT — see `LICENSE`.

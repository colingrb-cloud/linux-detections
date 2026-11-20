# linux-detections

Linux detection rules (Sigma + auditd) covering privilege escalation, credential access and persistence, mapped to MITRE ATT&CK. Written and validated in an isolated home lab.

## Lab environment

Two VMs on a host-only network (no internet route):

- **Attacker:** Kali Linux (192.168.56.10)
- **Target:** Ubuntu 24.04 LTS (192.168.56.20), running `auditd` with the policy in `auditd/lab.rules`

Rules are developed against auditd telemetry on the target and triggered manually from the attacker VM. See `docs/lab-setup.md` for the full setup and `tests/validation.md` for how each rule was fired.

## Status

Early days. Coverage is deliberately narrow and deep rather than broad — every rule here has been triggered by a real attack command in the lab and tuned against at least one false positive.

# Lab setup

Everything in this repo is built and tested against this environment. It is intentionally small — one attacker, one target, no internet route.

## Topology

```
┌──────────────┐        host-only network        ┌──────────────┐
│  Kali Linux  │  ────  192.168.56.0/24  ────    │ Ubuntu 24.04 │
│  .56.10      │         (no default gw)          │  .56.20      │
│  (attacker)  │                                  │  (target)    │
└──────────────┘                                  └──────────────┘
```

- VirtualBox host-only adapter `vboxnet0`, DHCP disabled, static addresses
- Neither VM has a NAT adapter attached during test runs; tooling is installed beforehand
- Snapshots taken before each test session so the target can be rolled back to a clean state

## Target configuration (Ubuntu 24.04)

```bash
sudo apt install auditd audispd-plugins
sudo cp lab.rules /etc/audit/rules.d/lab.rules
sudo -u lab mkdir -p /home/lab/.config/systemd/user   # watched path must exist before the rules load
sudo augenrules --load
sudo systemctl restart auditd
```

Notes:

- The policy watches a single unprivileged user (`lab`). Adjust paths if your user differs.
- `-e 2` (immutable mode) is commented out at the bottom of `lab.rules` while iterating — enable it only once the policy settles, and reboot to change rules after that.
- Alert review is done on-box with `ausearch -k <key> -i` and `aureport -k`. Nothing leaves the host-only network.

## Attacker notes (Kali)

Most triggers are one-liners (`tests/validation.md` has the exact commands). `gcore` ships with `gdb`, so the only extra package needed is:

```bash
sudo apt install gdb
```

## Log pipeline

Raw auditd writes multi-record events (a `SYSCALL` line, then `CWD`, `PATH`, `PROCTITLE` lines sharing one event id). The Sigma rules match on fields that span those records (`key`, `exe`, `name`), so the target runs **Auditbeat** on top of auditd: it coalesces each audit event into a single document carrying all of those fields, and its process dataset covers the `process_creation` rules (backed by the `proc_exec` execve watch at the bottom of `lab.rules`). Everything stays on the host — Auditbeat writes to local files, nothing ships off the box.

For quick manual checks, `ausearch -k <key> -i` shows the same coalesced view on-box.

## Why this shape

The point of the lab is repeatability: every rule in `rules/` links to the exact attack command that fires it and the auditd key it matches. If a rule can't be triggered on demand, it doesn't ship.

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
sudo augenrules --load
sudo systemctl restart auditd
```

Notes:

- The policy watches a single unprivileged user (`lab`). Adjust paths if your user differs.
- `-e 2` (immutable mode) is commented out at the bottom of `lab.rules` while iterating — enable it only once the policy settles, and reboot to change rules after that.
- Alert review is done on-box with `ausearch -k <key> -i` and `aureport -k`. Nothing leaves the host-only network.

## Attacker notes (Kali)

Most triggers are one-liners (`tests/validation.md` has the exact commands). A few techniques need packages that aren't in the default Kali install — install them before detaching the NAT adapter:

```bash
sudo apt install gdb gcore2 2>/dev/null || sudo apt install gdb
```

## Why this shape

The point of the lab is repeatability: every rule in `rules/` links to the exact attack command that fires it and the auditd key it matches. If a rule can't be triggered on demand, it doesn't ship.

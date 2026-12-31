# linux-cis-auditor

<p align="left">
  <a href="https://github.com/AmirMA-git/linux-cis-auditor/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/linux-cis-auditor/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Bash-POSIX%2F4%2B-161314?style=flat-square&logo=gnubash&logoColor=E0A3AB" alt="Bash" />
  <img src="https://img.shields.io/badge/Python-3.8%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Output-JSON_%7C_SARIF_2.1.0-2FA37C?style=flat-square" alt="SARIF" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

Dependency-free Bash and Python CIS Linux hardening auditor with baseline drift detection and SARIF 2.1.0 reporting.

---

## Background

Linux servers accumulate configuration drift through maintenance windows, package upgrades, and ad-hoc troubleshooting. Heavy compliance agents are often a poor fit for bastion hosts, edge appliances, or segmented infrastructure.

`linux-cis-auditor` splits host collection from fleet comparison. `bin/bastion-audit.sh` runs read-only checks locally with standard coreutils (evaluating effective `sshd -T` and `/etc/ssh/sshd_config.d/*.conf` drop-ins, kernel `sysctl`, host firewalls, file permissions, and `auditd`) and emits a JSON snapshot with a 0–100 score. `tools/bastion_diff.py` compares current snapshots against an approved baseline, flags `PASS -> FAIL` regressions, and writes SARIF 2.1.0 output for CI gates and GitHub Code Scanning.

<p align="center">
  <img src="docs/audit-pipeline.svg" alt="Linux CIS Auditor Pipeline" width="100%" />
</p>

## CLI Drift Report Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="Linux CIS Auditor CLI Output" width="100%" />
</p>

---

## Audited Controls

| Domain | CIS Reference | Checks |
| :--- | :--- | :--- |
| SSH Daemon | `CIS 5.2.5 / 5.2.8 / 5.2.10 / 5.2.15` | `PermitRootLogin=no`, `PasswordAuthentication=no`, `MaxAuthTries=3`, `AllowTcpForwarding=no` via `sshd -T` / `sshd_config.d` |
| Kernel `sysctl` | `CIS 1.5.x / 3.1.x / 3.2.x` | `net.ipv4.ip_forward=0`, `tcp_syncookies=1`, `rp_filter=1`, `randomize_va_space=2`, `kptr_restrict=2`, `dmesg_restrict=1` |
| Filesystem Permissions | `CIS 5.2.1 / 6.1.3` | Octal mode ceilings on `/etc/shadow` (`<= 640`) and `/etc/ssh/sshd_config` (`<= 600`) |
| Firewall & Audit | `CIS 3.5 / 4.1` | Active `nftables`, `ufw`, or `firewalld` ruleset; running `auditd` service |
| Network Surface | `CIS 3.4` | Count of non-loopback TCP/UDP listeners via `ss` |

---

## Usage

Audit a Linux host and write a JSON snapshot:

```bash
git clone https://github.com/AmirMA-git/linux-cis-auditor.git
cd linux-cis-auditor

sudo ./bin/bastion-audit.sh --json /var/log/bastion-current.json --strict
```

Diff against a golden baseline and export SARIF 2.1.0:

```bash
python3 tools/bastion_diff.py \
  --baseline samples/baseline-host.json \
  --current samples/drifted-host.json \
  --sarif-out reports/bastion.sarif \
  --fail-on-regression
```

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Completed without strict failures or regressions. |
| `1` | Invalid arguments or unreadable input file. |
| `2` | `--strict` check failed or security regression found under `--fail-on-regression`. |

---

## Testing & Layout

```bash
make test
```

```text
linux-cis-auditor/
├── bin/bastion-audit.sh        # Read-only CIS Linux host auditor
├── tools/bastion_diff.py       # Fleet baseline drift checker & SARIF exporter
├── samples/                    # Baseline and drifted JSON fixtures
├── tests/test_bastion_diff.py  # Unit tests
├── docs/                       # Pipeline diagram and CLI preview
├── Makefile                    # lint, test, and sarif targets
└── .github/workflows/ci.yml    # Automated CI workflow
```

---

## Responsible Use & License

Intended strictly for authorized administration, compliance verification, and defensive hardening on hosts you own or have written permission to inspect. Users assume sole legal and operational responsibility; the author accepts no liability for unauthorized use. See [LEGAL_NOTICE.md](LEGAL_NOTICE.md) and [SECURITY.md](SECURITY.md).

MIT License. See [LICENSE](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).

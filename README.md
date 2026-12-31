# linux-cis-auditor

<p align="left">
  <a href="https://github.com/AmirMA-git/linux-cis-auditor/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/linux-cis-auditor/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Bash-POSIX%2F4%2B-161314?style=flat-square&logo=gnubash&logoColor=E0A3AB" alt="Bash" />
  <img src="https://img.shields.io/badge/Python-3.8%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Output-JSON_%7C_SARIF_2.1.0-2FA37C?style=flat-square" alt="SARIF" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

**Zero-dependency Bash and Python CIS-aligned Linux hardening auditor with baseline configuration-drift detection and SARIF 2.1.0 security reporting for enterprise server fleets.**

---

## Overview & Motivation

Production Linux servers drift over time as emergency maintenance, package upgrades, and configuration changes accumulate. Heavy compliance agents are often unsuitable for bastion hosts, air-gapped infrastructure, or lightweight edge appliances.

`linux-cis-auditor` separates host inspection from fleet analytics:
1. A portable, dependency-free **Bash auditor** (`bin/bastion-audit.sh`) evaluates core CIS Benchmark controls locally and produces a weighted hardening score (`0–100`) plus a machine-readable JSON snapshot.
2. A **Python drift engine** (`tools/bastion_diff.py`) compares current host snapshots against an approved golden baseline, flags security regressions (`PASS → FAIL`), and exports standard **SARIF 2.1.0** reports for GitHub Code Scanning and CI/CD gates.

<p align="center">
  <img src="docs/audit-pipeline.svg" alt="Linux CIS Auditor Pipeline" width="100%" />
</p>

## CLI Drift Report Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="Linux CIS Auditor CLI Output" width="100%" />
</p>

---

## Audited Control Matrix

| Domain | CIS Reference | Controls Verified |
| :--- | :--- | :--- |
| **SSH Daemon Hardening** | `CIS 5.2.5 / 5.2.8 / 5.2.10 / 5.2.15` | `PermitRootLogin=no`, `PasswordAuthentication=no`, `MaxAuthTries=3`, `AllowTcpForwarding=no` |
| **Kernel `sysctl` Posture** | `CIS 1.5.x / 3.1.x / 3.2.x` | `net.ipv4.ip_forward=0`, `tcp_syncookies=1`, `rp_filter=1`, full ASLR (`randomize_va_space=2`), `kptr_restrict=2`, `dmesg_restrict=1` |
| **Filesystem Integrity** | `CIS 5.2.1 / 6.1.3` | Strict octal permission ceilings on `/etc/shadow` (`<= 640`) and `/etc/ssh/sshd_config` (`<= 600`) |
| **Host Firewall & Auditing** | `CIS 3.5 / 4.1` | Active `nftables`, `ufw`, or `firewalld` enforcement; active `auditd` daemon verification |
| **Network Exposure** | `CIS 3.4` | Non-loopback listening TCP/UDP socket threshold check via `ss` |

---

## Usage Guide

### 1. Audit a Linux Host

```bash
git clone https://github.com/AmirMA-git/linux-cis-auditor.git
cd linux-cis-auditor

sudo ./bin/bastion-audit.sh --json /var/log/bastion-current.json --strict
```

### 2. Detect Configuration Drift & Generate SARIF 2.1.0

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
| `0` | Audit completed without strict violations or regressions. |
| `1` | Invalid CLI arguments or unreadable input file. |
| `2` | `--strict` check failed (`bastion-audit.sh`) or security regression detected (`--fail-on-regression`). |

---

## Testing & CI

```bash
bash -n bin/bastion-audit.sh
python3 -m unittest discover -s tests -v
```

Every pull request and push runs automated Bash syntax validation, a live runner snapshot, Python unit tests, and SARIF 2.1.0 schema export via `.github/workflows/ci.yml`.

---

## Repository Structure

```text
linux-cis-auditor/
├── bin/bastion-audit.sh        # Zero-dependency CIS Linux host auditor
├── tools/bastion_diff.py       # Fleet baseline drift analyzer & SARIF exporter
├── samples/                    # Golden baseline and drifted host fixtures
├── tests/test_bastion_diff.py  # Unit test suite
├── docs/audit-pipeline.svg     # Pipeline architecture diagram
└── .github/workflows/ci.yml    # Automated CI workflow
```

---

## Responsible Use & Legal Notice

This toolkit is intended strictly for **authorized system administration, compliance auditing, and defensive Linux hardening** on hosts you own or have written authorization to evaluate. Users assume sole legal and operational responsibility for compliance with applicable laws; the author accepts zero liability for unauthorized use. See [LEGAL_NOTICE.md](LEGAL_NOTICE.md).

## License

Released under the [MIT License](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).

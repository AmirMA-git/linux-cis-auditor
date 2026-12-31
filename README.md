# secops-bastion-audit

**Zero-dependency Bash + Python enterprise Linux hardening auditor (CIS Benchmark aligned) with fleet configuration-drift detection and SARIF 2.1.0 security reporting.**

> **LEGAL NOTICE & FULL USER LIABILITY DISCLAIMER**
>
> This toolkit is designed strictly for **authorized Linux system hardening, defensive auditing, and compliance governance**.
> **If you use this software to perform unauthorized reconnaissance, cause damage, or conduct illegal activities, you accept 100% sole legal and financial responsibility. The author (Amir M. Alimadadi) accepts zero liability.** See [LEGAL_NOTICE.md](LEGAL_NOTICE.md).

---

<p align="center">
  <img src="docs/audit-pipeline.svg" alt="SecOps Bastion Audit Pipeline" width="100%" />
</p>

## Architecture & Controls Audited

| Control Group | CIS Alignment | Verified Host Controls |
| :--- | :--- | :--- |
| **SSH Hardening** | `CIS 5.2.x` | `PermitRootLogin=no`, `PasswordAuthentication=no`, `MaxAuthTries<=3`, `AllowTcpForwarding=no` |
| **Kernel `sysctl`** | `CIS 1.5 / 3.2` | `ip_forward=0`, `tcp_syncookies=1`, `rp_filter=1`, `randomize_va_space=2`, `kptr_restrict=2`, `dmesg_restrict=1` |
| **Firewall & Audit** | `CIS 3.5 / 4.1` | Active `nftables`/`ufw`/`firewalld` policy verification, `auditd` service state |
| **Filesystem & Surface** | `CIS 3.4 / 6.1` | `/etc/shadow` & `/etc/ssh/sshd_config` strict permissions, non-loopback TCP/UDP listener count |

## CLI Usage

```bash
# 1. Run hardening audit on a Linux server and export JSON snapshot
sudo ./bin/bastion-audit.sh --json /var/log/bastion-current.json --strict

# 2. Detect configuration drift against an approved golden baseline & export SARIF 2.1.0
python3 tools/bastion_diff.py \
  --baseline samples/baseline-host.json \
  --current samples/drifted-host.json \
  --sarif-out reports/bastion.sarif \
  --fail-on-regression
```

## License

[MIT License](LICENSE) · Authored by [Amir M. Alimadadi](https://am-alimadadi.com).

# Contributing to linux-cis-auditor

1. Maintain zero external dependencies in `bin/bastion-audit.sh` (standard POSIX/Bash + coreutils only).
2. Validate syntax with `make lint` and unit tests with `make test`.
3. Map every new hardening check to a specific CIS Linux Benchmark control ID.

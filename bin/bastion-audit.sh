#!/usr/bin/env bash
# secops-bastion-audit — CIS-Aligned Enterprise Linux Hardening Auditor (CLI)
# Authorized defensive auditing and compliance verification ONLY.
set -euo pipefail

VERSION="1.0.0"
JSON_OUT=""
STRICT=0
HOSTNAME_VAL="$(hostname 2>/dev/null || echo 'unknown-host')"
TIMESTAMP_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo '2027-01-01T00:00:00Z')"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
FINDINGS_JSON=()

usage() {
  cat <<'EOF'
bastion-audit.sh — Zero-dependency CIS-Aligned Linux Hardening Auditor
Authorized defensive auditing and compliance verification ONLY.

Usage:
  ./bin/bastion-audit.sh [options]

Options:
  --json <path>    Write structured JSON audit snapshot for fleet drift analysis
  --strict         Exit with code 2 if any CRITICAL or HIGH check fails
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)
      JSON_OUT="${2:-}"
      shift 2
      ;;
    --strict)
      STRICT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/ }"
  printf '%s' "$s"
}

record_check() {
  local id="$1"
  local cis="$2"
  local severity="$3"
  local status="$4"
  local title="$5"
  local detail="$6"

  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
  esac

  printf "[%-4s] %-8s | %-7s | %-8s | %s — %s\n" \
    "$status" "$id" "$cis" "$severity" "$title" "$detail"

  FINDINGS_JSON+=("{\"id\":\"$(json_escape "$id")\",\"cis\":\"$(json_escape "$cis")\",\"severity\":\"$(json_escape "$severity")\",\"status\":\"$(json_escape "$status")\",\"title\":\"$(json_escape "$title")\",\"detail\":\"$(json_escape "$detail")\"}")
}

check_sshd_option() {
  local id="$1" cis="$2" sev="$3" key="$4" expected="$5" title="$6"
  local val=""
  if command -v sshd >/dev/null 2>&1; then
    val="$(sshd -T 2>/dev/null | awk -v k="${key,,}" '$1==k {print $2; exit}' || true)"
  fi
  if [[ -z "$val" ]]; then
    local files=()
    [[ -r /etc/ssh/sshd_config ]] && files+=(/etc/ssh/sshd_config)
    if [[ -d /etc/ssh/sshd_config.d ]]; then
      while IFS= read -r f; do
        [[ -r "$f" ]] && files+=("$f")
      done < <(find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' 2>/dev/null | sort)
    fi
    if [[ ${#files[@]} -eq 0 ]]; then
      record_check "$id" "$cis" "$sev" "WARN" "$title" "sshd_config unreadable or absent (run with sudo)"
      return
    fi
    val="$(awk -v k="$key" 'BEGIN{IGNORECASE=1} !/^[[:space:]]*#/ && tolower($1)==tolower(k) {v=$2} END{print v}' "${files[@]}")"
  fi
  if [[ -z "$val" ]]; then
    record_check "$id" "$cis" "$sev" "WARN" "$title" "$key not explicitly pinned in sshd config"
  elif [[ "${val,,}" == "${expected,,}" ]]; then
    record_check "$id" "$cis" "$sev" "PASS" "$title" "$key=$val"
  else
    record_check "$id" "$cis" "$sev" "FAIL" "$title" "$key=$val (expected $expected)"
  fi
}

check_sysctl() {
  local id="$1" cis="$2" sev="$3" param="$4" expected="$5" title="$6"
  local sysfile="/proc/sys/${param//./\/}"
  if [[ ! -r "$sysfile" ]]; then
    record_check "$id" "$cis" "$sev" "WARN" "$title" "Kernel parameter $param unavailable on this platform"
    return
  fi
  local actual
  actual="$(tr -d '[:space:]' < "$sysfile")"
  if [[ "$actual" == "$expected" ]]; then
    record_check "$id" "$cis" "$sev" "PASS" "$title" "$param=$actual"
  else
    record_check "$id" "$cis" "$sev" "FAIL" "$title" "$param=$actual (expected $expected)"
  fi
}

check_file_perm() {
  local id="$1" cis="$2" sev="$3" path="$4" max_octal="$5" title="$6"
  if [[ ! -e "$path" ]]; then
    record_check "$id" "$cis" "$sev" "WARN" "$title" "$path not found"
    return
  fi
  local mode
  mode="$(stat -c '%a' "$path" 2>/dev/null || echo '')"
  if [[ -z "$mode" ]]; then
    record_check "$id" "$cis" "$sev" "WARN" "$title" "Could not stat $path"
  elif [[ "$((8#$mode))" -le "$((8#$max_octal))" ]]; then
    record_check "$id" "$cis" "$sev" "PASS" "$title" "$path mode=$mode"
  else
    record_check "$id" "$cis" "$sev" "FAIL" "$title" "$path mode=$mode (max allowed $max_octal)"
  fi
}

check_firewall() {
  if command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q 'chain '; then
    record_check "FW-001" "CIS-3.5" "CRITICAL" "PASS" "Host Firewall Active" "nftables ruleset loaded"
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
    record_check "FW-001" "CIS-3.5" "CRITICAL" "PASS" "Host Firewall Active" "UFW active"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -qi 'running'; then
    record_check "FW-001" "CIS-3.5" "CRITICAL" "PASS" "Host Firewall Active" "firewalld running"
  else
    record_check "FW-001" "CIS-3.5" "CRITICAL" "FAIL" "Host Firewall Active" "No active nftables/ufw/firewalld policy detected"
  fi
}

check_auditd() {
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
    record_check "AUD-001" "CIS-4.1" "HIGH" "PASS" "Linux Audit Daemon (auditd)" "auditd service active"
  else
    record_check "AUD-001" "CIS-4.1" "HIGH" "FAIL" "Linux Audit Daemon (auditd)" "auditd inactive or not installed"
  fi
}

check_listening_sockets() {
  if ! command -v ss >/dev/null 2>&1; then
    record_check "NET-001" "CIS-3.4" "MEDIUM" "WARN" "Exposed TCP Listeners" "ss utility not available"
    return
  fi
  local exposed
  exposed="$(ss -tulnH 2>/dev/null | awk '$5 !~ /^(127\.0\.0\.1|\[::1\])/ {count++} END{print count+0}')"
  if [[ "$exposed" -le 5 ]]; then
    record_check "NET-001" "CIS-3.4" "MEDIUM" "PASS" "Exposed TCP/UDP Listeners" "$exposed non-loopback listener(s)"
  else
    record_check "NET-001" "CIS-3.4" "MEDIUM" "WARN" "Exposed TCP/UDP Listeners" "$exposed non-loopback listeners — verify attack surface"
  fi
}

echo "================================================================================"
echo " SECOPS-BASTION-AUDIT v${VERSION} // HOST: ${HOSTNAME_VAL} // ${TIMESTAMP_UTC}"
echo "================================================================================"

# SSH Hardening
check_sshd_option "SSH-001" "CIS-5.2.8"  "CRITICAL" "PermitRootLogin"        "no" "Disable Direct Root SSH"
check_sshd_option "SSH-002" "CIS-5.2.10" "HIGH"     "PasswordAuthentication" "no" "Enforce Key-Based SSH Auth"
check_sshd_option "SSH-003" "CIS-5.2.5"  "MEDIUM"   "MaxAuthTries"           "3"  "Limit SSH Auth Retries"
check_sshd_option "SSH-004" "CIS-5.2.15" "MEDIUM"   "AllowTcpForwarding"     "no" "Disable SSH TCP Forwarding"

# Kernel Sysctl Hardening
check_sysctl "SYS-001" "CIS-3.1.1" "HIGH"     "net.ipv4.ip_forward"                "0" "Disable IPv4 Forwarding"
check_sysctl "SYS-002" "CIS-3.2.8" "HIGH"     "net.ipv4.tcp_syncookies"            "1" "Enable TCP SYN Cookies"
check_sysctl "SYS-003" "CIS-3.2.7" "MEDIUM"   "net.ipv4.conf.all.rp_filter"        "1" "Enable Reverse Path Filtering"
check_sysctl "SYS-004" "CIS-1.5.2" "HIGH"     "kernel.randomize_va_space"          "2" "Enforce Full ASLR"
check_sysctl "SYS-005" "CIS-1.5.4" "MEDIUM"   "kernel.kptr_restrict"               "2" "Restrict Kernel Pointer Exposure"
check_sysctl "SYS-006" "CIS-1.5.5" "MEDIUM"   "kernel.dmesg_restrict"              "1" "Restrict dmesg Access"

# Filesystem & Services
check_file_perm "FS-001" "CIS-6.1.3" "CRITICAL" "/etc/shadow"          "640" "Protect /etc/shadow Permissions"
check_file_perm "FS-002" "CIS-5.2.1" "HIGH"     "/etc/ssh/sshd_config" "600" "Protect sshd_config Permissions"
check_firewall
check_auditd
check_listening_sockets

TOTAL=$((PASS_COUNT + WARN_COUNT + FAIL_COUNT))
SCORE=0
if [[ "$TOTAL" -gt 0 ]]; then
  SCORE=$(( (PASS_COUNT * 100) / TOTAL ))
fi

echo "--------------------------------------------------------------------------------"
printf " SUMMARY: PASS=%d | WARN=%d | FAIL=%d | HARDENING SCORE=%d/100\n" \
  "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$SCORE"
echo "================================================================================"

if [[ -n "$JSON_OUT" ]]; then
  mkdir -p "$(dirname "$JSON_OUT")"
  {
    printf '{\n'
    printf '  "tool": "secops-bastion-audit/%s",\n' "$VERSION"
    printf '  "host": "%s",\n' "$(json_escape "$HOSTNAME_VAL")"
    printf '  "timestamp_utc": "%s",\n' "$TIMESTAMP_UTC"
    printf '  "summary": {"pass": %d, "warn": %d, "fail": %d, "score": %d},\n' \
      "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$SCORE"
    printf '  "findings": [\n'
    for i in "${!FINDINGS_JSON[@]}"; do
      sep=","
      [[ "$i" -eq $((${#FINDINGS_JSON[@]} - 1)) ]] && sep=""
      printf '    %s%s\n' "${FINDINGS_JSON[$i]}" "$sep"
    done
    printf '  ]\n}\n'
  } > "$JSON_OUT"
  echo " JSON audit snapshot written to: $JSON_OUT"
fi

if [[ "$STRICT" -eq 1 && "$FAIL_COUNT" -gt 0 ]]; then
  exit 2
fi

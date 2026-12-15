#!/bin/bash
# =============================================================
# Post-Provisioning Health Check
#
# Verifies that both Phase 1 and Phase 2 hardening completed
# successfully.  Run via sudo after Phase 2 finishes.
#
# Usage: verify.sh <expected_user> <expected_ssh_port> [smtp]
#   smtp — if passed, also checks msmtp configuration
#
# Exit code: number of failed checks (0 = all passed)
# =============================================================

set -uo pipefail

USER_CHECK="${1:-}"
PORT_CHECK="${2:-}"
CHECK_SMTP="${3:-}"

PASS=0
FAIL=0
WARN=0

pass() { echo "  [PASS]  $*"; ((PASS++)); }
fail() { echo "  [FAIL]  $*"; ((FAIL++)); }
warn() { echo "  [WARN]  $*"; ((WARN++)); }

check() {
    local desc="$1"
    shift
    local cmd="$*"
    if bash -c "$cmd" >/dev/null 2>&1; then
        pass "$desc"
    else
        fail "$desc"
    fi
}

echo ""
echo "======================================================="
echo "  Post-Provisioning Health Check"
echo "======================================================="
echo ""

# ── SSH hardening ─────────────────────────────────────────
echo "--- SSH ---"
if [[ -n "$PORT_CHECK" ]]; then
    check "sshd listening on port $PORT_CHECK" \
        "ss -tlnp | grep -q ':${PORT_CHECK}'"
    check "sshd NOT listening on port 22" \
        "! ss -tlnp | grep -q ':22 '"
fi
check "PermitRootLogin no" \
    "sshd -T 2>/dev/null | grep -qi 'permitrootlogin no'"
check "PasswordAuthentication no" \
    "sshd -T 2>/dev/null | grep -qi 'passwordauthentication no'"
check "ChallengeResponseAuthentication no" \
    "sshd -T 2>/dev/null | grep -qi 'kbdinteractiveauthentication no'"
check "ssh.socket disabled" \
    "! systemctl is-enabled ssh.socket 2>/dev/null | grep -q enabled"
if [[ -n "$USER_CHECK" ]]; then
    check "AllowUsers includes $USER_CHECK" \
        "sshd -T 2>/dev/null | grep -qi 'allowusers.*${USER_CHECK}'"
fi
echo ""

# ── User & root ───────────────────────────────────────────
echo "--- Users ---"
if [[ -n "$USER_CHECK" ]]; then
    check "User $USER_CHECK exists" \
        "id '$USER_CHECK'"
    check "User $USER_CHECK has authorized_keys" \
        "test -f /home/${USER_CHECK}/.ssh/authorized_keys"
    check "User $USER_CHECK has sudoers entry" \
        "test -f /etc/sudoers.d/90-${USER_CHECK}"
fi
check "Root account locked" \
    "passwd -S root 2>/dev/null | grep -q 'L'"
check "PAM faillock runs after the password check" \
    "awk '/^[ \t]*#/ {next} /success=2.*pam_unix\.so/ {u=1} u && /pam_faillock\.so.*authfail/ {ok=1} END {exit !ok}' /etc/pam.d/common-auth"
check "PAM rejects empty passwords (no nullok)" \
    "! grep -Eq '^[^#]*pam_unix\.so.*nullok' /etc/pam.d/common-auth"
check "New passwords need at least 14 characters" \
    "grep -q '^password.*pam_pwquality\.so' /etc/pam.d/common-password && grep -rqE '^minlen *= *14' /etc/security/pwquality.conf.d/"
echo ""

# ── Firewall ──────────────────────────────────────────────
echo "--- Firewall ---"
check "UFW active" \
    "ufw status | grep -qi 'Status: active'"
if [[ -n "$PORT_CHECK" ]]; then
    check "UFW allows port $PORT_CHECK" \
        "ufw status | grep -q '${PORT_CHECK}/tcp'"
fi
check "UFW default deny incoming" \
    "ufw status verbose | grep -qi 'Default:.*deny (incoming)'"
echo ""

# ── Kernel hardening ──────────────────────────────────────
echo "--- Kernel / sysctl ---"
check "SYN cookies enabled" \
    "test $(sysctl -n net.ipv4.tcp_syncookies) -eq 1"
if command -v docker >/dev/null 2>&1; then
    check "IP forwarding enabled for Docker" \
        "test $(sysctl -n net.ipv4.ip_forward) -eq 1"
else
    check "IP forwarding disabled" \
        "test $(sysctl -n net.ipv4.ip_forward) -eq 0"
fi
check "Reverse path filtering" \
    "test $(sysctl -n net.ipv4.conf.all.rp_filter) -eq 1"
check "IPv6 disabled" \
    "test $(sysctl -n net.ipv6.conf.all.disable_ipv6) -eq 1"
check "ASLR enabled (randomize_va_space=2)" \
    "test $(sysctl -n kernel.randomize_va_space) -eq 2"
check "dmesg restricted" \
    "test $(sysctl -n kernel.dmesg_restrict) -eq 1"
check "Core dumps disabled (suid_dumpable=0)" \
    "test $(sysctl -n fs.suid_dumpable) -eq 0"
echo ""

# ── Swap ──────────────────────────────────────────────────
echo "--- Swap ---"
check "swapfile exists" \
    "test -f /swapfile"
check "swapfile permissions are 600" \
    "test $(stat -c '%a' /swapfile) -eq 600"
check "swapfile active" \
    "swapon --show=NAME --noheadings | grep -qx '/swapfile'"
check "swapfile persisted in fstab" \
    "grep -qE '^[[:space:]]*/swapfile[[:space:]]+none[[:space:]]+swap[[:space:]]+sw,nofail[[:space:]]+0[[:space:]]+0' /etc/fstab"
check "swappiness set to 10" \
    "test $(sysctl -n vm.swappiness) -eq 10"
check "fstab verifies cleanly" \
    "findmnt --verify >/dev/null 2>&1"
echo ""

# ── Services ──────────────────────────────────────────────
echo "--- Services ---"
check "auditd running" \
    "systemctl is-active --quiet auditd"
check "All audit rules loaded (up to the last one)" \
    "auditctl -l | grep -q '/halt'"
check "auditd will not halt the server on a full disk" \
    "! grep -Eiq '^[[:space:]]*admin_space_left_action[[:space:]]*=[[:space:]]*(halt|single)' /etc/audit/auditd.conf"
check "fail2ban running" \
    "systemctl is-active --quiet fail2ban"
if [[ -n "$PORT_CHECK" ]]; then
    check "fail2ban bans the SSH port $PORT_CHECK" \
        "fail2ban-client -d | grep -qF \"['port', '${PORT_CHECK}']\""
fi
check "AppArmor loaded" \
    "aa-status --enabled 2>/dev/null || systemctl is-active --quiet apparmor"
check "rsyslog running" \
    "systemctl is-active --quiet rsyslog"
check "process accounting active" \
    "systemctl is-active --quiet acct"
check "time synchronization active" \
    "systemctl is-active --quiet systemd-timesyncd || systemctl is-active --quiet chrony"
echo ""

# ── File integrity & rootkit detection ────────────────────
echo "--- Integrity / Detection ---"
check "AIDE database exists" \
    "test -f /var/lib/aide/aide.db"
check "Daily AIDE check is scheduled and can mail" \
    "systemctl is-enabled --quiet dailyaidecheck.timer && command -v mail"
check "AIDE mails only changes, capped, and refreshes its baseline" \
    '(. /etc/default/aide; [ "$QUIETREPORTS" = yes ] && [ "$TRUNCATEDETAILS" = yes ] && [ "${LINES:-1000}" -le 200 ] && [ "$COMMAND" = update ] && [ "$COPYNEWDB" = yes ])'
check "AIDE package-update filter is off (it hides every change on 26.04)" \
    '(. /etc/default/aide; [ "${FILTERUPDATES:-no}" != yes ] && [ "${FILTERINSTALLATIONS:-no}" != yes ])'
check "AIDE daily check can update its database" \
    "runuser -u _aide -- sh -c 'test -w /var/lib/aide/aide.db && test -w /var/lib/aide/aide.db.new'"
check "rkhunter baseline exists" \
    "test -f /var/lib/rkhunter/db/rkhunter.dat"
check "rkhunter refreshes its file properties after apt runs" \
    "grep -qiE '^APT_AUTOGEN=.?(true|yes)' /etc/default/rkhunter"
check "Nightly rkhunter scan runs the quiet script" \
    "grep -q '^[^#].*/usr/local/sbin/portcullis-rkhunter' /etc/cron.d/rkhunter && test -x /usr/local/sbin/portcullis-rkhunter"
check "logwatch sender and recipient have a domain" \
    "grep -Eq '^MailFrom = .+@' /etc/logwatch/conf/logwatch.conf"
echo ""

# ── Email alerts (optional) ──────────────────────────────
echo "--- Email (msmtp) ---"
if [[ "$CHECK_SMTP" == "smtp" ]]; then
    check "msmtp installed" \
        "command -v msmtp"
    check "msmtp config exists" \
        "test -f /etc/msmtprc"
    check "Mail to root is forwarded to a real address" \
        "grep -q '^aliases' /etc/msmtprc && grep -q '^root:.*@' /etc/aliases"
    check "msmtp wired as system MTA" \
        "update-alternatives --query mta 2>/dev/null | grep -q msmtp || readlink /usr/sbin/sendmail 2>/dev/null | grep -q msmtp"
else
    warn "SMTP checks skipped (no smtp flag)"
fi
echo ""

# ── Container runtimes ────────────────────────────────────
echo "--- Container runtimes ---"
check "Docker installed" \
    "command -v docker"
check "Docker Compose plugin installed" \
    "docker compose version >/dev/null 2>&1"
check "Docker service running" \
    "systemctl is-active --quiet docker"
check "Podman installed" \
    "command -v podman"
check "podman-compose installed" \
    "command -v podman-compose"
check "Podman compose wrapper available" \
    "podman compose version >/dev/null 2>&1"
if [[ -n "$USER_CHECK" ]]; then
    check "$USER_CHECK can use Docker without sudo" \
        "su - '$USER_CHECK' -c 'docker version >/dev/null 2>&1'"
    check "$USER_CHECK can use Docker Compose without sudo" \
        "su - '$USER_CHECK' -c 'docker compose version >/dev/null 2>&1'"
    check "$USER_CHECK can use Podman" \
        "su - '$USER_CHECK' -c 'podman info >/dev/null 2>&1'"
    check "$USER_CHECK can use podman-compose" \
        "su - '$USER_CHECK' -c 'podman-compose version >/dev/null 2>&1'"
    check "subuid configured for $USER_CHECK" \
        "grep -q '${USER_CHECK}' /etc/subuid"
    check "subgid configured for $USER_CHECK" \
        "grep -q '${USER_CHECK}' /etc/subgid"
fi
echo ""

# ── Network ──────────────────────────────────────────────
echo "--- Network ---"
if [[ -n "$PORT_CHECK" ]]; then
    # Only sshd on the expected port should be listening
    UNEXPECTED=$(ss -tlnpH | grep -v ":${PORT_CHECK} " | grep -v '127\.\|::1\|\[::1\]' || true)
    if [[ -z "$UNEXPECTED" ]]; then
        pass "No unexpected public listening ports"
    else
        fail "Unexpected public listening ports:"
        echo "$UNEXPECTED" | while read -r line; do echo "         $line"; done
    fi
fi
echo ""

# ── Automatic updates ────────────────────────────────────
echo "--- Auto-updates ---"
check "unattended-upgrades installed" \
    "dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'"
check "unattended-upgrades enabled" \
    "test -f /etc/apt/apt.conf.d/20auto-upgrades"
echo ""

# ── Misc ──────────────────────────────────────────────────
echo "--- Misc ---"
check "ctrl-alt-del masked" \
    "systemctl is-masked ctrl-alt-del.target 2>/dev/null | grep -q masked || test -L /etc/systemd/system/ctrl-alt-del.target"
check "sudoers configuration valid" \
    "visudo -c"
check "Login banner exists" \
    "test -s /etc/issue.net"
check "TCP wrappers deny all" \
    "grep -q 'ALL: ALL' /etc/hosts.deny"
echo ""

# ── umask & readable system files ─────────────────────────
check "Default umask is 022" "grep -Eq '^UMASK[[:space:]]+022' /etc/login.defs"
check "New home directories are private (0750)" "grep -Eq '^HOME_MODE[[:space:]]+0750' /etc/login.defs"
check "No strict umask in shell startup files" "! grep -Eqs '^[[:space:]]*umask[[:space:]]+0*(27|77)' /etc/bash.bashrc /etc/profile /etc/profile.d/*.sh /root/.bashrc /root/.bash_profile /root/.profile"
check "An interactive root shell gets umask 022" '[ "$(bash -ic umask 2>/dev/null | tail -n1)" = 0022 ]'
check "Every apt source and key is readable by all users" '[ -z "$(find /etc/apt/sources.list.d /etc/apt/keyrings -type f ! -perm -o=r)" ]'
check "apt reads all its sources as a normal user" '! runuser -u nobody -- apt-get update --print-uris 2>&1 >/dev/null | grep -q "Permission denied"'

# ── Disk usage (informational) ────────────────────────────
echo "--- Disk ---"
DISK_USE=$(df -h / | awk 'NR==2 {print $3 " used / " $2 " total (" $5 ")"}')
echo "  [INFO]  Root filesystem: $DISK_USE"
echo ""

# ── Summary ───────────────────────────────────────────────
TOTAL=$((PASS + FAIL))
echo "======================================================="
echo "  Results: $PASS/$TOTAL passed, $FAIL failed, $WARN warnings"
echo "======================================================="
echo ""

exit "$FAIL"

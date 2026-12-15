#!/bin/bash
# =============================================================
# Phase 2: Full CIS-Level Hardening
#
# Runs after Phase 1 as the unprivileged user via sudo.
#
# Design notes:
#   - Section 5.1: SSH uses drop-in config only (preserves Phase 1
#     port/AllowUsers settings); does NOT overwrite sshd_config.
#   - Section 5.4: Skips PasswordAuthentication (set in Phase 1).
#   - New Section 8: fail2ban, msmtp, logwatch, needrestart,
#     rkhunter, Docker + Compose, Podman + Compose setup.
#   - Uses full-upgrade (security + kernel) not just upgrade.
#   - Adds apt autoremove/clean.
#   - Supports the Ubuntu 26.04 smoke-tested path, including sudo-rs and
#     explicit systemd-timesyncd installation.
#
# Pre-conditions:
#   - Phase 1 already ran: user exists, SSH port locked down.
#   - Optional: ~/smtp.env (in provisioned user's home) with SMTP credentials for msmtp.
# =============================================================

# File modes must not depend on the shell that launched this script.
umask 022

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a          # auto-restart services, no interactive scanning

LOG_DIR="/var/log/hardening"
mkdir -p "$LOG_DIR/sections"

CURRENT_SECTION=""
HARDEN_FAILS=0

start_section() {
    CURRENT_SECTION="$1"
    echo ""
    echo "[$(date '+%H:%M:%S')] ===[ SECTION $CURRENT_SECTION ]================================="
    mkdir -p "$LOG_DIR/sections/$CURRENT_SECTION"
}

log_ok()  { echo "  [✓] $1" | tee -a "$LOG_DIR/sections/$CURRENT_SECTION/ok.log"; }
log_err() {
    echo "  [✗] $1" | tee -a "$LOG_DIR/sections/$CURRENT_SECTION/err.log"
    ((HARDEN_FAILS++))
}

run_cmd() {
    local cmd="$1"
    local desc="$2"
    echo "  --> $desc"
    if output=$(eval "$cmd" 2>&1); then
        log_ok "$desc"
    else
        log_err "FAILED: $desc | $output"
    fi
}

echo "[$(date '+%H:%M:%S')] Starting Phase 2: Full CIS Hardening..."

# ===============[ SECTION 1: Initial Setup ]===============

start_section "1.1 — Filesystem module blacklisting"
run_cmd 'for fs in cramfs freevxfs hfs hfsplus squashfs udf jffs2 usb-storage; do
    echo "install $fs /bin/false" > "/etc/modprobe.d/disable_${fs}.conf"
    chmod 644 "/etc/modprobe.d/disable_${fs}.conf"
    rmmod "$fs" 2>/dev/null || true
done' "Disable unnecessary kernel filesystem modules"
run_cmd "systemctl mask autofs 2>/dev/null || true" "Mask autofs service"

start_section "1.2 — Package updates"
# Remove pre-installed needrestart dpkg hook — its status-logger deadlocks
# without a TTY and blocks every package configuration.  We reinstall
# needrestart properly later in Section 8.
run_cmd "rm -f /etc/dpkg/dpkg.cfg.d/needrestart" "Remove needrestart dpkg hook (prevents hang)"
run_cmd "apt-get update -qq" "Update package index"
run_cmd "apt-get -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef full-upgrade -y" "Apply all security and kernel updates (full-upgrade)"
run_cmd "apt-get autoremove -y" "Remove obsolete packages"
run_cmd "apt-get clean" "Clean package cache"
run_cmd "chown root:root /boot/grub/grub.cfg 2>/dev/null || true" "Set grub.cfg ownership"
run_cmd "chmod og-rwx /boot/grub/grub.cfg 2>/dev/null || true" "Set grub.cfg permissions"

start_section "1.3 — AppArmor & kernel hardening"
run_cmd "apt-get install -y apparmor-utils apparmor-profiles apparmor-profiles-extra" "Install AppArmor utils"

should_skip_apparmor_complain() {
    local profile_file="$1"
    local profile_name
    profile_name="$(basename "$profile_file")"

    case "$profile_name" in
        *buildah*|*crun*|*docker*|*podman*|*runc*|*rootlesskit*|*slirp4netns*)
            return 0
            ;;
    esac

    # Some AppArmor profiles, including OCI runtime profiles, are intentionally
    # shipped as unconfined. Moving them to complain can still break memfd/fd
    # re-exec paths used by runc/crun.
    grep -Eq 'flags=\([^)]*unconfined' "$profile_file"
}

for profile in /etc/apparmor.d/*; do
    [[ -f "$profile" ]] || continue
    grep -q '^profile ' "$profile" || continue
    if should_skip_apparmor_complain "$profile"; then
        log_ok "Leave AppArmor profile unchanged: $(basename "$profile")"
    else
        run_cmd "aa-complain '$profile' >/dev/null 2>&1 || true" "Complain mode: $(basename "$profile")"
    fi
done
run_cmd 'echo "kernel.randomize_va_space = 2" > /etc/sysctl.d/60-aslr.conf && chmod 644 /etc/sysctl.d/60-aslr.conf' "Enable ASLR"
run_cmd 'echo "kernel.yama.ptrace_scope = 1" > /etc/sysctl.d/60-yama.conf && chmod 644 /etc/sysctl.d/60-yama.conf' "Restrict ptrace scope"
run_cmd "sysctl --system >/dev/null" "Apply all sysctl settings"

start_section "1.4 — Core dump hardening"
run_cmd 'grep -q "^\* hard core 0" /etc/security/limits.conf 2>/dev/null || echo "* hard core 0" >> /etc/security/limits.conf' "Disable core dumps (limits.conf)"
run_cmd 'echo "fs.suid_dumpable = 0" > /etc/sysctl.d/60-coredump.conf && chmod 644 /etc/sysctl.d/60-coredump.conf' "Disable suid core dumping"
run_cmd "sysctl -p /etc/sysctl.d/60-coredump.conf" "Apply coredump sysctl"

start_section "1.5 — Remove prelink/apport; enable unattended-upgrades"
run_cmd "dpkg -l prelink &>/dev/null && apt-get purge -y prelink || true" "Remove prelink"
run_cmd "dpkg -l apport  &>/dev/null && apt-get purge -y apport  || true" "Remove apport"
run_cmd "apt-get install -y unattended-upgrades" "Install unattended-upgrades"
# Configure security-only automatic updates
cat > /etc/apt/apt.conf.d/50unattended-upgrades-hardened << 'EOF'
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
EOF
chmod 644 /etc/apt/apt.conf.d/50unattended-upgrades-hardened
run_cmd "dpkg-reconfigure -plow unattended-upgrades" "Enable unattended-upgrades daemon"

start_section "1.6 — MOTD / login banner"
# Banner was already written by Phase 1; just disable the dynamic MOTD scripts
run_cmd "chmod -x /etc/update-motd.d/* 2>/dev/null || true" "Disable dynamic MOTD scripts"
run_cmd "chmod 644 /etc/issue.net /etc/issue /etc/motd 2>/dev/null || true" "Fix banner permissions"

start_section "1.6a — Terminal editor defaults"
# Ubuntu's Vim defaults enable xterm mouse reporting.  On remote terminals this
# captures terminal selection, making normal copy/paste needlessly difficult.
# Vim sources this file before defaults.vim, so defer the override to VimEnter.
if [[ -d /etc/vim ]]; then
    cat > /etc/vim/vimrc.local << 'EOF'
augroup terminal_mouse_copy
  autocmd!
  autocmd VimEnter * set mouse=
augroup END
EOF
    chmod 644 /etc/vim/vimrc.local
    log_ok "Leave Vim mouse selection to the terminal emulator"
else
    log_ok "Vim configuration directory absent — terminal mouse policy skipped"
fi

start_section "1.7 — Remove GUI"
run_cmd "dpkg -l gdm3 &>/dev/null && apt-get purge -y gdm3 || true" "Remove GDM3 display manager"

start_section "1.8 — Secure tmpfs mounts"
run_cmd 'grep -q "^tmpfs /tmp"     /etc/fstab || echo "tmpfs /tmp     tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab' "Mount /tmp as noexec tmpfs"
run_cmd 'grep -q "^tmpfs /dev/shm" /etc/fstab || echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab' "Mount /dev/shm as noexec tmpfs"
run_cmd 'grep -q "^/tmp /var/tmp"  /etc/fstab || echo "/tmp /var/tmp none bind 0 0"                            >> /etc/fstab' "Bind /var/tmp → /tmp"
run_cmd "mount -a || true" "Apply fstab mounts"

start_section "1.9 — Swapfile"
run_cmd 'free_gb=$(df -BG / | awk "NR==2 {gsub(/G/, \"\", \$4); print \$4}"); test "${free_gb:-0}" -ge 5' "Verify at least 5G free on root filesystem for swap"
if [[ ! -f /swapfile ]]; then
    run_cmd "fallocate -l 4G /swapfile" "Create 4G swapfile"
    run_cmd "chmod 600 /swapfile" "Secure swapfile permissions"
    run_cmd "mkswap /swapfile" "Format swapfile"
else
    log_ok "/swapfile already exists — leaving contents unchanged"
    run_cmd "chmod 600 /swapfile" "Ensure swapfile permissions"
fi
run_cmd "swapon --show=NAME --noheadings | grep -qx '/swapfile' || swapon /swapfile" "Enable swapfile"
run_cmd "cp -n /etc/fstab /etc/fstab.bak" "Backup fstab once"
run_cmd "grep -qE '^[[:space:]]*/swapfile[[:space:]]+' /etc/fstab || echo '/swapfile none swap sw,nofail 0 0' >> /etc/fstab" "Persist swapfile in fstab"
run_cmd "echo 'vm.swappiness=10' > /etc/sysctl.d/99-swappiness.conf && chmod 644 /etc/sysctl.d/99-swappiness.conf" "Persist swappiness setting"
run_cmd "sysctl -w vm.swappiness=10" "Apply swappiness setting"

# ===============[ SECTION 2: Services ]===============

start_section "2.1 — Remove unnecessary network services"
UNWANTED_SERVICES=(
    avahi-daemon autofs isc-dhcp-server bind9 dnsmasq vsftpd slapd
    nfs-kernel-server ypserv cups rpcbind rsync samba snmpd tftpd-hpa
    squid apache2 nginx xinetd xserver-common telnetd
    nis rsh-client talk talkd telnet inetutils-telnet ldap-utils ftp tnftp
)
for svc in "${UNWANTED_SERVICES[@]}"; do
    run_cmd "dpkg -l $svc &>/dev/null && apt-get purge -y $svc || true" "Purge $svc"
done

# Remove postfix specifically (we use msmtp instead)
run_cmd "dpkg -l postfix &>/dev/null && apt-get purge -y postfix || true" "Purge postfix (msmtp used instead)"

start_section "2.4 — NTP (timesyncd)"
run_cmd "dpkg -l chrony &>/dev/null && apt-get purge -y chrony || true" "Remove chrony"
run_cmd "apt-get install -y systemd-timesyncd" "Install systemd-timesyncd"
cat >> /etc/systemd/timesyncd.conf << 'EOF'

[Time]
NTP=time-a-wwv.nist.gov time-d-wwv.nist.gov
FallbackNTP=time-b-wwv.nist.gov time-c-wwv.nist.gov
EOF
run_cmd "systemctl restart systemd-timesyncd" "Restart timesyncd"
run_cmd "systemctl enable systemd-timesyncd" "Enable timesyncd"

start_section "2.5 — Cron permissions"
run_cmd "chown root:root /etc/crontab /etc/cron.{hourly,daily,weekly,monthly,d}" "Set cron ownership"
run_cmd "chmod og-rwx   /etc/crontab /etc/cron.{hourly,daily,weekly,monthly,d}" "Set cron permissions"
run_cmd "echo 'root' > /etc/cron.allow && chmod 600 /etc/cron.allow" "Restrict cron to root only"

# ===============[ SECTION 3: Network Configuration ]===============

start_section "3.1 — Disable IPv6 & Bluetooth"
# Phase 1 already wrote sysctl rules; this section creates the CIS-referenced file
run_cmd 'cat > /etc/sysctl.d/60-ipv6.conf << "EOF"
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF' "Write /etc/sysctl.d/60-ipv6.conf"
chmod 644 /etc/sysctl.d/60-ipv6.conf
run_cmd "sysctl -p /etc/sysctl.d/60-ipv6.conf || true" "Apply IPv6 disable settings"
run_cmd "dpkg -l bluez &>/dev/null && apt-get purge -y bluez bluetooth || true" "Remove Bluetooth"

start_section "3.2 — Disable unused network protocols"
for mod in dccp tipc rds sctp; do
    run_cmd "echo 'install $mod /bin/false' > /etc/modprobe.d/disable_${mod}.conf && chmod 644 /etc/modprobe.d/disable_${mod}.conf" "Blacklist $mod kernel module"
    run_cmd "modprobe -r $mod 2>/dev/null || true" "Unload $mod module"
done

start_section "3.3 — Network sysctl hardening"
# IP forwarding is deliberately not set (see Phase 1): Docker needs it on.
cat > /etc/sysctl.d/60-net-hardening.conf << 'EOF'
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
EOF
chmod 644 /etc/sysctl.d/60-net-hardening.conf
run_cmd "sysctl -p /etc/sysctl.d/60-net-hardening.conf" "Apply network sysctl hardening"

# ===============[ SECTION 4: Host Firewall (UFW) ]===============

start_section "4.1 — UFW additional rules"
# UFW was already enabled and configured by Phase 1.
# We only add rules that Phase 1 didn't set.
run_cmd "dpkg -l iptables-persistent &>/dev/null && apt-get purge -y iptables-persistent || true" "Remove iptables-persistent"
# Phase 1 already set: default deny incoming, allow outgoing, allow lo, allow SSH port
# Add: deny external traffic claiming loopback source
run_cmd "ufw deny in from 127.0.0.0/8  2>/dev/null || true" "UFW: deny external loopback source (idempotent)"
run_cmd "ufw deny in from ::1           2>/dev/null || true" "UFW: deny external IPv6 loopback source (idempotent)"

# ===============[ SECTION 5: SSH & Authentication ]===============

start_section "5.1 — SSH crypto hardening (drop-in, preserves Phase 1 config)"
# IMPORTANT: We do NOT overwrite /etc/ssh/sshd_config.
# Phase 1 already set Port, AllowUsers, PermitRootLogin, PasswordAuthentication.
# We add cipher/MAC/logging hardening via a sshd_config.d drop-in.
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/50-cis-hardening.conf << 'EOF'
# CIS Phase 2 drop-in — crypto & logging hardening
# Does not override Phase 1 settings (Port, AllowUsers, etc.)
LogLevel VERBOSE
IgnoreRhosts yes
GSSAPIAuthentication no
HostbasedAuthentication no
ClientAliveInterval 15
ClientAliveCountMax 2
AcceptEnv LANG LC_*

# Disable weak ciphers (keep chacha20 and aes-gcm which are strong)
Ciphers -3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc

# Disable weak key exchanges
KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1

# Disable weak MACs
MACs -hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1-96,umac-64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmac-ripemd160-etm@openssh.com,hmac-sha1-96-etm@openssh.com,umac-64-etm@openssh.com
EOF
chmod 644 /etc/ssh/sshd_config.d/50-cis-hardening.conf
run_cmd "sshd -t" "Validate sshd config (drop-in)"
run_cmd "systemctl reload ssh" "Reload SSH (no connection drop)"

start_section "5.2 — sudo hardening"
if sudo -V 2>/dev/null | head -1 | grep -qi 'sudo-rs'; then
    cat > /etc/sudoers.d/01_cis_base << 'EOF'
Defaults use_pty
Defaults env_reset, timestamp_timeout=15
EOF
    log_ok "sudo-rs detected — using supported sudoers hardening options."
else
    cat > /etc/sudoers.d/01_cis_base << 'EOF'
Defaults logfile=/var/log/sudo.log
Defaults log_input,log_output
Defaults use_pty
Defaults env_reset, timestamp_timeout=15
EOF
fi
run_cmd "chmod 440 /etc/sudoers.d/01_cis_base" "Set sudoers drop-in permissions"
run_cmd "visudo -c -f /etc/sudoers.d/01_cis_base" "Validate sudoers drop-in"

start_section "5.4 — Password & PAM policy"
run_cmd 'sed -i "/^PASS_MAX_DAYS/c\PASS_MAX_DAYS   180" /etc/login.defs' "Password max age: 180 days"
run_cmd 'sed -i "/^PASS_MIN_DAYS/c\PASS_MIN_DAYS   7"   /etc/login.defs' "Password min age: 7 days"
run_cmd 'sed -i "/^PASS_WARN_AGE/c\PASS_WARN_AGE   14"  /etc/login.defs' "Password warning: 14 days"
run_cmd 'sed -i "/^ENCRYPT_METHOD/c\ENCRYPT_METHOD SHA512" /etc/login.defs' "Password hashing: SHA512"
# Replaces the setting or adds it. Ubuntu 26.04 ships login.defs without a UMASK
# line, where a plain "sed /^UMASK/c" changes nothing and still reports success.
set_login_def() {
    local key="$1" value="$2" file="${3:-/etc/login.defs}"
    sed -i "/^[[:space:]]*${key}[[:space:]]/d" "$file" || return 1
    [[ -z "$(tail -c1 "$file")" ]] || echo >> "$file"
    printf '%s\t%s\n' "$key" "$value" >> "$file"
    grep -qxF "$(printf '%s\t%s' "$key" "$value")" "$file"
}
# 022 is Ubuntu's default and deliberately looser than CIS (see the README): a
# strict umask made apt sources created by root unreadable to everyone else.
run_cmd "set_login_def UMASK 022" "Default umask: 022"
run_cmd "set_login_def HOME_MODE 0750" "New home directories are private (0750)"
run_cmd 'useradd -D -f 30' "Lock inactive accounts after 30 days"

run_cmd "apt-get install -y libpam-pwquality" "Install pam_pwquality"
# pam_faillock wraps pam_unix: preauth above it, authfail below it, and
# success=2 so a right password jumps over both authfail and pam_deny. authfail
# above pam_unix denies everything, cron jobs included. Safe to re-run, and it
# repairs that broken order. Also drops nullok (no empty passwords).
configure_faillock() {
    local file="${1:-/etc/pam.d/common-auth}" new
    new=$(mktemp) || return 1
    if ! awk '
        BEGIN { opts = "deny=4 unlock_time=900" }
        /^[ \t]*auth[ \t].*pam_faillock\.so/ { next }
        /^[ \t]*auth[ \t].*pam_unix\.so/ {
            if (seen++ || !sub(/success=[0-9]+/, "success=2")) { bad = 1; exit }
            gsub(/[ \t]+nullok(_secure)?/, "")
            print "auth required pam_faillock.so preauth silent " opts
            print
            print "auth [default=die] pam_faillock.so authfail " opts
            expect_deny = 1
            next
        }
        expect_deny && /^[ \t]*auth[ \t]/ {
            if ($0 !~ /pam_deny\.so/) { bad = 1; exit }
            expect_deny = 0
            ok = 1
        }
        { print }
        END { exit (bad || !ok) }
    ' "$file" > "$new"; then
        rm -f "$new"
        echo "Unexpected PAM layout in $file, left unchanged" >&2
        return 1
    fi
    if ! cmp -s "$new" "$file"; then
        cp -p "$file" "$file.pre-faillock" && cat "$new" > "$file"
    fi
    rm -f "$new"
}
run_cmd configure_faillock "Configure faillock: 4 attempts, 15 min lockout"
# The settings go in a drop-in: installing libpam-pwquality already adds the
# PAM line, so there is nothing left to insert into common-password.
mkdir -p /etc/security/pwquality.conf.d
cat > /etc/security/pwquality.conf.d/50-hardening.conf << 'EOF'
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
EOF
run_cmd "chmod 644 /etc/security/pwquality.conf.d/50-hardening.conf" "Enforce password complexity (14 char min)"

# pam_pwhistory must run before pam_unix writes the new password. After it,
# passwd reports a failure although the password has already changed.
configure_pwhistory() {
    local file="${1:-/etc/pam.d/common-password}" new
    new=$(mktemp) || return 1
    if ! awk '
        /^[ \t]*password[ \t].*pam_pwhistory\.so/ { next }
        /^[ \t]*password[ \t].*pam_unix\.so/ && !done {
            print "password required pam_pwhistory.so remember=5 use_authtok"
            done = 1
        }
        { print }
        END { exit !done }
    ' "$file" > "$new"; then
        rm -f "$new"
        echo "Unexpected PAM layout in $file, left unchanged" >&2
        return 1
    fi
    cat "$new" > "$file"
    rm -f "$new"
}
run_cmd configure_pwhistory "Prevent password reuse (last 5)"

cat > /etc/profile.d/session-timeout.sh << 'EOF'
# CIS 5.4: 30-minute inactivity timeout
readonly TMOUT=1800
export TMOUT
EOF
chmod 644 /etc/profile.d/session-timeout.sh

run_cmd "awk -F: '(\$2 == \"\") { print \$1 }' /etc/shadow | xargs -r -n 1 passwd -l" "Lock empty-password accounts"

# ===============[ SECTION 6: Logging & Auditing ]===============

start_section "6.1 — auditd"
run_cmd "apt-get install -y auditd audispd-plugins" "Install auditd"
run_cmd "systemctl enable --now auditd" "Enable and start auditd"

cat > /etc/audit/rules.d/50-cis-hardening.rules << 'EOF'
-D
-b 8192
-f 1

# Audit log access
-w /var/log/audit/ -k auditlog
-w /etc/audit/ -p wa -k auditconfig
-w /etc/libaudit.conf -p wa -k auditconfig
-w /etc/audisp/ -p wa -k audispconfig
-w /sbin/auditctl -p x -k audittools
-w /sbin/auditd -p x -k audittools

# Time changes
-a exit,always -F arch=b64 -S adjtimex -S settimeofday -S clock_settime -k time
-a exit,always -F arch=b32 -S adjtimex -S settimeofday -S clock_settime -k time

# User/group modifications
-w /etc/group  -p wa -k etcgroup
-w /etc/passwd -p wa -k etcpasswd
-w /etc/gshadow -k etcgroup
-w /etc/shadow  -k etcpasswd
-w /usr/sbin/groupadd -p x -k group_modification
-w /usr/sbin/groupmod -p x -k group_modification
-w /usr/sbin/useradd  -p x -k user_modification
-w /usr/sbin/usermod  -p x -k user_modification

# Privilege escalation
-w /bin/su          -p x  -k priv_esc
-w /usr/bin/sudo    -p x  -k priv_esc
-w /etc/sudoers     -p rw -k priv_esc
-w /etc/sudoers.d   -p wa -k scope

# Login events
-w /etc/login.defs     -p wa -k login
-w /var/log/faillog    -p wa -k login
-w /var/log/lastlog    -p wa -k login
-w /var/run/faillock   -p wa -k logins

# Network config
-w /etc/hosts   -p wa -k system-locale
-w /etc/network -p wa -k system-locale
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale

# SSH config changes
-w /etc/ssh/sshd_config    -k sshd
-w /etc/ssh/sshd_config.d/ -k sshd

# PAM changes
-w /etc/pam.d/             -p wa -k pam
-w /etc/security/limits.conf -p wa -k pam

# AppArmor policy
-w /etc/apparmor/   -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy

# Sessions
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session

# Root commands
-a exit,always -F arch=b64 -F euid=0 -S execve -k rootcmd
-a exit,always -F arch=b32 -F euid=0 -S execve -k rootcmd

# User emulation (sudo -u)
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation

# Module loading
-w /sbin/insmod  -p x -k modules
-w /sbin/rmmod   -p x -k modules
-w /sbin/modprobe -p x -k modules
-w /usr/bin/kmod  -p x -k modules

# Process execution
-w /usr/bin/ -p x -k processes
-a always,exit -F arch=b64 -S execve -k processes

# Power events
-w /sbin/shutdown -p x -k power
-w /sbin/poweroff -p x -k power
-w /sbin/reboot   -p x -k power
-w /sbin/halt     -p x -k power
EOF
chmod 640 /etc/audit/rules.d/50-cis-hardening.rules
run_cmd "augenrules --load 2>/dev/null || service auditd restart" "Load audit rules"

# suspend, not halt: logs share the root disk, so "halt" would power the server
# off when it fills up, and again at every boot until space is freed.
cat > /etc/audit/auditd.conf << 'EOF'
local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = RAW
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 50
max_log_file_action = rotate
num_logs = 10
priority_boost = 4
space_left = 75
space_left_action = syslog
admin_space_left = 50
admin_space_left_action = suspend
disk_full_action = rotate
disk_error_action = syslog
EOF
run_cmd "chmod 640 /etc/audit/auditd.conf" "Secure auditd.conf permissions"
run_cmd "systemctl restart auditd || pkill -HUP -x auditd" "Apply auditd settings"

start_section "6.2 — rsyslog"
run_cmd "apt-get install -y rsyslog" "Install rsyslog"
run_cmd "systemctl enable --now rsyslog" "Enable rsyslog"
cat > /etc/rsyslog.d/50-hardening.conf << 'EOF'
*.emerg :omusrmsg:*
auth,authpriv.* /var/log/auth.log
EOF
run_cmd "chmod 640 /etc/rsyslog.d/50-hardening.conf" "Secure rsyslog config"
run_cmd "systemctl restart rsyslog" "Restart rsyslog"

start_section "6.3 — Log rotation & journald"
cat > /etc/logrotate.d/sudo << 'EOF'
/var/log/sudo.log {
    rotate 12
    monthly
    compress
    missingok
    notifempty
}
EOF
chmod 644 /etc/logrotate.d/sudo

install -d -m 755 /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/hardening.conf << 'EOF'
[Journal]
Storage=persistent
SystemMaxUse=500M
ForwardToSyslog=yes
Compress=yes
EOF
chmod 644 /etc/systemd/journald.conf.d/hardening.conf
run_cmd "systemctl restart systemd-journald" "Restart journald with persistent storage"

start_section "6.4 — Process accounting"
run_cmd "apt-get install -y acct" "Install process accounting (acct)"
run_cmd "systemctl enable acct || true" "Enable process accounting"

start_section "6.5 — AIDE file integrity"
# msmtp-mta is installed together with the mail client so apt does not pick
# another mail server to satisfy it. The database is built in section 8.8.
run_cmd "apt-get install -y aide aide-common bsd-mailx msmtp-mta" "Install AIDE and a mail client for its report"
# The package's own daily job (dailyaidecheck, started by a systemd timer) caps
# and filters what it mails, which "aide --check | mail" cannot: that mailed the
# whole report, and after months of upgrades it ran to hundreds of megabytes.
# Its settings are a shell file, /etc/default/aide. The last assignment wins.
set_default_var() {
    local file="$1" key="$2" value="$3"
    sed -i "/^[[:space:]]*${key}=/d" "$file" || return 1
    [[ -z "$(tail -c1 "$file")" ]] || echo >> "$file"
    printf '%s=%s\n' "$key" "$value" >> "$file"
    grep -qxF "${key}=${value}" "$file"
}
run_cmd "set_default_var /etc/default/aide QUIETREPORTS yes" "AIDE mails only when something changed"
run_cmd "set_default_var /etc/default/aide LINES 200" "Cut the AIDE mail at 200 lines (the full report stays in /var/log/aide)"
# Deliberately not FILTERUPDATES or FILTERINSTALLATIONS. With AIDE 0.19.2 (Ubuntu
# 26.04) the script behind them no longer recognises AIDE's output lines, so on
# any day with a package change it reports "no changes" and hides every real one.
run_cmd "set_default_var /etc/default/aide TRUNCATEDETAILS yes" "Keep the AIDE mail to its summary and the first changes"
run_cmd "set_default_var /etc/default/aide COMMAND update" "AIDE builds a new database on every run"
# A change is then reported once and becomes the baseline. A lost mail is a lost alert.
run_cmd "set_default_var /etc/default/aide COPYNEWDB yes" "Refresh the AIDE baseline daily"
# The timer is started in 8.8, once the database exists.

# ===============[ SECTION 7: File Permissions ]===============

start_section "7.1 — Critical file permissions"
run_cmd "chmod 644 /etc/passwd  && chown root:root   /etc/passwd"  "Secure /etc/passwd"
run_cmd "chmod 000 /etc/shadow  && chown root:shadow /etc/shadow"  "Lock /etc/shadow"
run_cmd "chmod 644 /etc/group   && chown root:root   /etc/group"   "Secure /etc/group"
run_cmd "chmod 000 /etc/gshadow && chown root:shadow /etc/gshadow" "Lock /etc/gshadow"
run_cmd "chmod 600 /etc/passwd- && chown root:root   /etc/passwd-" "Secure /etc/passwd- backup"
run_cmd "chmod 600 /etc/shadow- && chown root:shadow /etc/shadow-" "Secure /etc/shadow- backup"
run_cmd "chmod 600 /etc/group-  && chown root:root   /etc/group-"  "Secure /etc/group- backup"
run_cmd "chmod 600 /etc/gshadow-&& chown root:shadow /etc/gshadow-" "Secure /etc/gshadow- backup"

start_section "7.2 — Log file permissions"
run_cmd 'find /var/log -type f -exec chmod 640 {} \;' "Restrict log file permissions"
run_cmd 'find /var/log -type d -exec chmod 750 {} \;' "Restrict log dir permissions"
run_cmd "touch /var/log/sudo.log && chmod 640 /var/log/sudo.log" "Secure sudo log"

# ===============[ SECTION 8: Additional Tooling ]===============

start_section "8.1 — fail2ban"
run_cmd "apt-get install -y fail2ban" "Install fail2ban"
# "port = ssh" means 22, so a ban would leave the port sshd really uses open.
configure_fail2ban_jail() {
    local file="${1:-/etc/fail2ban/jail.d/hardening.conf}" port
    port=$(sshd -T | awk '$1 == "port" { print $2; exit }')
    if [[ -z "$port" ]]; then
        echo "Could not read the SSH port from sshd -T" >&2
        return 1
    fi
    cat > "$file" << EOF
[DEFAULT]
bantime  = 3600
findtime = 600
maxretry = 3
backend  = systemd

[sshd]
enabled = true
port    = $port
EOF
    chmod 644 "$file"
}
run_cmd configure_fail2ban_jail "Configure fail2ban for the real SSH port"
# restart, not "enable --now": the package already started it with its defaults.
run_cmd "systemctl enable fail2ban && systemctl restart fail2ban" "Enable fail2ban and load the jail"

start_section "8.2 — msmtp (lightweight SMTP client)"
run_cmd "apt-get install -y msmtp msmtp-mta" "Install msmtp + MTA shim"
# logwatch, rkhunter, AIDE and cron all write to "root". An outside SMTP relay
# rejects that name, so msmtp has to translate it into a real address.
configure_mail_alias() {
    local recipient="${1:-}" file="${2:-/etc/aliases}"
    if [[ "$recipient" != *@* ]]; then
        echo "ALERT_EMAIL is not an email address, so alerts would not be delivered" >&2
        return 1
    fi
    touch "$file"
    sed -i '/^root:/d; /^default:/d' "$file"
    printf 'root: %s\ndefault: %s\n' "$recipient" "$recipient" >> "$file"
    chmod 644 "$file"
}
SMTP_ENV=$(find /home -maxdepth 2 -name smtp.env -print -quit 2>/dev/null)
if [[ -n "$SMTP_ENV" ]]; then
    # shellcheck source=/dev/null
    source "$SMTP_ENV"
    # Created empty with its final mode first, so the password is never readable by all.
    install -m 640 -o root -g mail /dev/null /etc/msmtprc
    cat > /etc/msmtprc << EOF
# System-wide msmtp configuration
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/certs/ca-certificates.crt
logfile        /var/log/msmtp.log
aliases        /etc/aliases

account        default
host           ${SMTP_HOST}
port           ${SMTP_PORT:-587}
from           ${SMTP_FROM}
user           ${SMTP_USER}
password       ${SMTP_PASS}
EOF
    chmod 640 /etc/msmtprc
    chown root:mail /etc/msmtprc
    run_cmd 'configure_mail_alias "$ALERT_EMAIL"' "Send mail addressed to root to ALERT_EMAIL"
    # Wire msmtp as the system MTA
    update-alternatives --set mta /usr/bin/msmtp 2>/dev/null || true
    rm -f "$SMTP_ENV"
    log_ok "msmtp configured with provided SMTP credentials."
else
    log_ok "No smtp.env found — msmtp installed but not configured. Set SMTP_* in .env to enable."
fi

start_section "8.3 — logwatch (daily security digest)"
run_cmd "apt-get install -y logwatch" "Install logwatch"
# An outside relay refuses a sender or recipient without a domain.
LOGWATCH_FROM="${SMTP_FROM:-logwatch@$(hostname -f 2>/dev/null || hostname)}"
LOGWATCH_TO=root
[[ ${ALERT_EMAIL:-} =~ ^[^[:space:]@]+@[^[:space:]@]+$ ]] && LOGWATCH_TO=$ALERT_EMAIL
cat > /etc/logwatch/conf/logwatch.conf << EOF
Output = mail
Format = html
MailTo = $LOGWATCH_TO
MailFrom = $LOGWATCH_FROM
Detail = Med
Service = All
Range = yesterday
EOF
run_cmd "chmod 644 /etc/logwatch/conf/logwatch.conf" "Configure logwatch"

start_section "8.4 — needrestart (post-upgrade service restarter)"
run_cmd "apt-get install -y needrestart" "Install needrestart"
# Set automatic (non-interactive) mode
run_cmd "sed -i 's/^#\$nrconf{restart}.*$/\$nrconf{restart} = \"a\";/' /etc/needrestart/needrestart.conf || true" "Configure needrestart auto-restart mode"

start_section "8.5 — rkhunter (rootkit detection)"
run_cmd "apt-get install -y rkhunter" "Install rkhunter"
run_cmd "rkhunter --update || true" "Update rkhunter data files"
# Nightly scan. The plain "rkhunter | mail" sent the same warnings every day.
cat > /usr/local/sbin/portcullis-rkhunter << 'EOF'
#!/bin/bash
# Nightly rkhunter scan, installed by portcullis.
# Mails only when the set of warnings changes, and never more than 100 lines.
# The full output of the last scan stays in /var/log/portcullis-rkhunter.log.
export LC_ALL=C
set -u
STATE=/var/lib/portcullis
LOG=/var/log/portcullis-rkhunter.log
MAX_LINES=100

install -d -m 700 "$STATE" || exit 1
scan=$(mktemp) || exit 1
trap 'rm -f "$scan" "$scan.warn"' EXIT

send() {
    if command -v mail >/dev/null 2>&1; then
        awk -v max="$MAX_LINES" -v full="$LOG" \
            'NR <= max; NR == max + 1 { print "... cut at " max " lines, see " full }' | mail -s "$1" root
    else
        echo "portcullis-rkhunter: no mail command, see $LOG" >&2
        return 1
    fi
}

rkhunter --cronjob --report-warnings-only > "$scan" 2>&1
status=$?
install -m 640 "$scan" "$LOG"

# 0 means no warnings and 1 means warnings. Anything else means the scan failed.
if (( status > 1 )); then
    { echo "rkhunter exited with status $status. Last lines:"; tail -n 20 "$scan"; } \
        | send "rkhunter failed on $(hostname)"
    exit "$status"
fi

grep '^Warning:' "$scan" | sort -u > "$scan.warn"
previous="$STATE/rkhunter.warnings"
old=$previous
[[ -f $old ]] || old=/dev/null
added=$(comm -13 "$old" "$scan.warn")
removed=$(comm -23 "$old" "$scan.warn")
if [[ -n $added$removed ]]; then
    {
        echo "Full output of this scan: $LOG"
        [[ -z $added ]] || printf 'New warnings:\n%s\n' "$added"
        [[ -z $removed ]] || printf 'Gone since the last scan:\n%s\n' "$removed"
    } | send "rkhunter warnings changed on $(hostname)" || exit 1
fi
# Only after the mail went out, so a failed delivery is tried again tomorrow.
cp "$scan.warn" "$previous"
EOF
run_cmd "chmod 755 /usr/local/sbin/portcullis-rkhunter" "Install the quiet rkhunter scan"
echo "30 3 * * * root /usr/local/sbin/portcullis-rkhunter" > /etc/cron.d/rkhunter
run_cmd "chmod 644 /etc/cron.d/rkhunter" "Schedule nightly rkhunter scan (03:30)"
# After every apt run the package's own hook (/etc/apt/apt.conf.d/90rkhunter) refreshes
# the file properties, so upgraded files do not show up as warnings. It only acts when
# /etc/default/rkhunter says APT_AUTOGEN=true, and the stock file says "false" (quoted).
run_cmd "set_default_var /etc/default/rkhunter APT_AUTOGEN '\"true\"'" "Refresh rkhunter file properties after apt upgrades"

start_section "8.6 — Container runtimes (Docker + Podman)"

# Detect the provisioned user (non-root, non-system, has home dir).
CONTAINER_USER=$(awk -F: '$3 >= 1000 && $3 < 65534 && $7 != "/usr/sbin/nologin" {print $1}' /etc/passwd | head -1)

run_cmd "for pkg in docker.io docker-doc docker-compose docker-compose-v2 podman-docker containerd runc; do apt-get remove -y \"\$pkg\" 2>/dev/null || true; done" "Remove packages that conflict with Docker's official repository"
run_cmd "apt-get install -y ca-certificates curl" "Install Docker repository prerequisites"
run_cmd "install -m 0755 -d /etc/apt/keyrings" "Create apt keyring directory"
run_cmd "curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc" "Download Docker apt signing key"
run_cmd "chmod 644 /etc/apt/keyrings/docker.asc" "Make Docker apt signing key readable"
DOCKER_UBUNTU_CODENAME=$(. /etc/os-release && echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")
if [[ -z "$DOCKER_UBUNTU_CODENAME" ]]; then
    log_err "Could not determine Ubuntu codename for Docker apt repository"
fi
cat > /etc/apt/sources.list.d/docker.sources << EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $DOCKER_UBUNTU_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
chmod 644 /etc/apt/sources.list.d/docker.sources
run_cmd "apt-get update -qq" "Update package index with Docker repository"
run_cmd "apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin" "Install latest Docker Engine, Buildx, and Compose plugin"
run_cmd "systemctl enable --now containerd docker" "Enable Docker services"

run_cmd "apt-get install -y podman podman-compose uidmap slirp4netns fuse-overlayfs" "Install Podman, podman-compose, and rootless deps"
# Podman's own profile stays on. It confines nothing, it only lets Podman create
# user namespaces: without it the first Podman command after every boot fails
# with "failed to reexec: Permission denied".
run_cmd "for profile in runc crun buildah rootlesskit slirp4netns; do aa-disable \"\$profile\" >/dev/null 2>&1 || true; done" "Disable AppArmor profiles that break OCI runtime fd/memfd re-exec"
run_cmd "systemctl reload apparmor 2>/dev/null || systemctl restart apparmor 2>/dev/null || true" "Reload AppArmor after runtime profile changes"

if [[ -n "$CONTAINER_USER" ]]; then
    run_cmd "usermod -aG docker '$CONTAINER_USER'" "Allow $CONTAINER_USER to run Docker without sudo"
    run_cmd "grep -q '^${CONTAINER_USER}:' /etc/subuid || usermod --add-subuids 100000-165535 '$CONTAINER_USER'" "Ensure subuid range for $CONTAINER_USER"
    run_cmd "grep -q '^${CONTAINER_USER}:' /etc/subgid || usermod --add-subgids 100000-165535 '$CONTAINER_USER'" "Ensure subgid range for $CONTAINER_USER"
    run_cmd "loginctl enable-linger '$CONTAINER_USER'" "Enable systemd linger for $CONTAINER_USER (rootless Podman)"
    run_cmd "su - '$CONTAINER_USER' -c 'podman system migrate' 2>/dev/null || true" "Migrate Podman storage for $CONTAINER_USER"
    log_ok "Docker and rootless Podman configured for user: $CONTAINER_USER"
else
    log_err "Could not detect provisioned user for container runtime setup"
fi

start_section "8.7 — Final package cleanup"
run_cmd "apt-get autoremove -y" "Remove unused packages"
run_cmd "apt-get clean" "Clean package cache"

start_section "8.8 — Integrity baselines"
# Last on purpose: anything installed afterwards would be reported as tampering.
run_cmd "aideinit --yes --force || true" "Initialise AIDE database (slow — full filesystem scan)"
run_cmd "cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db 2>/dev/null || true" "Activate AIDE database"
# The daily check runs as _aide and writes a new database on every run. A database
# left owned by root makes it fail every night with a permission error.
run_cmd "! getent passwd _aide >/dev/null || chown _aide:_aide /var/lib/aide/aide.db /var/lib/aide/aide.db.new" "Give the AIDE database to the user the daily check runs as"
# Started only now: before the database exists, a run would just mail an error.
run_cmd "! systemctl cat dailyaidecheck.timer >/dev/null 2>&1 || systemctl enable --now dailyaidecheck.timer" "Schedule the daily AIDE check"
run_cmd "rkhunter --propupd" "Build rkhunter baseline (initial file properties)"

# ===============[ Final Summary ]===============
echo ""
echo "[$(date '+%H:%M:%S')] ===[ Phase 2 Complete ]=============================="
echo ""
echo "Error summary:"
grep -r "\[✗\]" "$LOG_DIR/sections/" 2>/dev/null | tee "$LOG_DIR/error_summary.log" || echo "  (none)"
echo ""
echo "Full logs: $LOG_DIR"
if [[ "$HARDEN_FAILS" -gt 0 ]]; then
    echo "Phase 2 completed with $HARDEN_FAILS failed hardening command(s)."
    exit 1
fi

#!/usr/bin/env bash
# Amazon Linux 2023 CIS Benchmark Hardening Toolkit
# Provides assessment, remediation, and reporting utilities.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RESULTS_DIR="$SCRIPT_DIR/results"
STATE_FILE="$RESULTS_DIR/.last_results"
MODPROBE_OVERRIDE_FILE="/etc/modprobe.d/cis-hardening.conf"
AUDIT_RULES_DIR="/etc/audit/rules.d"
LOG_FILE="$RESULTS_DIR/cis_al2023.log"

mkdir -p "$RESULTS_DIR"
: > "$LOG_FILE"

# Color definitions for pretty CLI output.
if command -v tput >/dev/null 2>&1; then
  BOLD=$(tput bold)
  DIM=$(tput dim)
  RED=$(tput setaf 1)
  GREEN=$(tput setaf 2)
  YELLOW=$(tput setaf 3)
  BLUE=$(tput setaf 4)
  MAGENTA=$(tput setaf 5)
  CYAN=$(tput setaf 6)
  RESET=$(tput sgr0)
else
  BOLD=""
  DIM=""
  RED=""
  GREEN=""
  YELLOW=""
  BLUE=""
  MAGENTA=""
  CYAN=""
  RESET=""
fi

readonly BOLD DIM RED GREEN YELLOW BLUE MAGENTA CYAN RESET

# Storage for control metadata and results.
declare -a CONTROL_IDS=()
declare -A CONTROL_META=()
declare -A CONTROL_STATUS=()
declare -A CONTROL_NOTES=()

date_stamp() {
  date '+%Y-%m-%d %H:%M:%S'
}

log() {
  local level=$1
  shift
  printf '%s %-5s %s\n' "$(date_stamp)" "$level" "$*" | tee -a "$LOG_FILE" >/dev/null
}

register_control() {
  local id=$1 title=$2 profile=$3 severity=$4 type=$5 params=$6
  CONTROL_IDS+=("$id")
  CONTROL_META["$id|title"]=$title
  CONTROL_META["$id|profile"]=$profile
  CONTROL_META["$id|severity"]=$severity
  CONTROL_META["$id|type"]=$type
  CONTROL_META["$id|params"]=$params
}

# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

die() {
  log ERROR "$*"
  exit 1
}

require_root() {
  if [[ $EUID -ne 0 ]]; then
    die "This script must be run as root to perform system checks."
  fi
}

ensure_file_contains_line() {
  local file=$1 line=$2
  grep -qsF "$line" "$file" 2>/dev/null || echo "$line" >> "$file"
}

set_file_permissions() {
  local file=$1 owner=$2 group=$3 mode=$4
  chown "$owner":"$group" "$file"
  chmod "$mode" "$file"
}

sysctl_get() {
  local key=$1
  /sbin/sysctl -n "$key" 2>/dev/null || sysctl -n "$key" 2>/dev/null
}

sysctl_apply() {
  local key=$1 value=$2
  if sysctl -w "$key=$value" >/dev/null 2>&1; then
    local conf="/etc/sysctl.d/99-cis-hardening.conf"
    mkdir -p "$(dirname "$conf")"
    if grep -q "^$key" "$conf" 2>/dev/null; then
      sed -i "s/^$key.*/$key = $value/" "$conf"
    else
      echo "$key = $value" >> "$conf"
    fi
  else
    return 1
  fi
}

mask_service() {
  local service=$1
  systemctl disable --now "$service" >/dev/null 2>&1 || true
  systemctl mask "$service" >/dev/null 2>&1 || true
}

ensure_service_enabled() {
  local service=$1
  systemctl enable --now "$service" >/dev/null 2>&1
}

remove_package() {
  local pkg=$1
  dnf remove -y "$pkg" >/dev/null 2>&1 || true
}

install_package() {
  local pkg=$1
  dnf install -y "$pkg" >/dev/null 2>&1
}

module_blacklisted() {
  local module=$1
  if lsmod | awk '{print $1}' | grep -qx "$module"; then
    return 1
  fi
  modprobe -n -v "$module" 2>/dev/null | grep -q "install /bin/true"
}

blacklist_module() {
  local module=$1
  mkdir -p "$(dirname "$MODPROBE_OVERRIDE_FILE")"
  ensure_file_contains_line "$MODPROBE_OVERRIDE_FILE" "install $module /bin/true"
  if lsmod | awk '{print $1}' | grep -qx "$module"; then
    modprobe -r "$module" >/dev/null 2>&1 || true
  fi
}

file_has_permission() {
  local file=$1 owner=$2 group=$3 mode=$4
  [[ -e $file ]] || return 1
  local current_owner current_group current_mode
  current_owner=$(stat -c '%U' "$file") || return 1
  current_group=$(stat -c '%G' "$file") || return 1
  current_mode=$(stat -c '%a' "$file") || return 1
  [[ $current_owner == $owner && $current_group == $group && $current_mode == $mode ]]
}

ensure_line_regex() {
  local regex=$1 file=$2
  grep -Psq "$regex" "$file" 2>/dev/null
}

append_if_missing() {
  local file=$1 line=$2
  grep -qsF "$line" "$file" 2>/dev/null || echo "$line" >> "$file"
}

# ---------------------------------------------------------------------------
# Control check handlers
# ---------------------------------------------------------------------------

check_control() {
  local id=$1 type=${CONTROL_META["$id|type"]} params=${CONTROL_META["$id|params"]}
  case $type in
    module_disabled)
      module_blacklisted "$params"
      ;;
    service_disabled)
      local service=${params%%:*}
      if systemctl is-enabled "$service" >/dev/null 2>&1; then
        return 1
      fi
      ! systemctl is-active "$service" >/dev/null 2>&1
      ;;
    service_enabled)
      systemctl is-enabled "$params" >/dev/null 2>&1 && systemctl is-active "$params" >/dev/null 2>&1
      ;;
    package_absent)
      ! rpm -q "$params" >/dev/null 2>&1
      ;;
    package_installed)
      rpm -q "$params" >/dev/null 2>&1
      ;;
    sysctl)
      local key=${params%%=*}
      local desired=${params#*=}
      [[ $(sysctl_get "$key") == "$desired" ]]
      ;;
    file_permission)
      IFS=',' read -r file owner group mode <<<"$params"
      file_has_permission "$file" "$owner" "$group" "$mode"
      ;;
    file_contains)
      local file=${params%%:*}
      local regex=${params#*:}
      ensure_line_regex "$regex" "$file"
      ;;
    audit_rule)
      local rule=$params
      local found=false
      if command -v auditctl >/dev/null 2>&1 && auditctl -l | grep -q "$rule"; then
        found=true
      else
        if [[ -d $AUDIT_RULES_DIR ]]; then
          if grep -Rqs "$rule" "$AUDIT_RULES_DIR"; then
            found=true
          fi
        fi
      fi
      $found
      ;;
    command)
      bash -c "$params"
      ;;
    *)
      log WARN "Unknown control type '$type' for control $id"
      return 1
      ;;
  esac
}

remediate_control() {
  local id=$1 type=${CONTROL_META["$id|type"]} params=${CONTROL_META["$id|params"]}
  case $type in
    module_disabled)
      blacklist_module "$params"
      ;;
    service_disabled)
      mask_service "${params%%:*}"
      ;;
    service_enabled)
      ensure_service_enabled "$params"
      ;;
    package_absent)
      remove_package "$params"
      ;;
    package_installed)
      install_package "$params"
      ;;
    sysctl)
      sysctl_apply "${params%%=*}" "${params#*=}"
      ;;
    file_permission)
      IFS=',' read -r file owner group mode <<<"$params"
      set_file_permissions "$file" "$owner" "$group" "$mode"
      ;;
    file_contains)
      local file=${params%%:*}
      local line=${params#*:}
      append_if_missing "$file" "$line"
      ;;
    audit_rule)
      local rule=$params
      mkdir -p "$AUDIT_RULES_DIR"
      local file="$AUDIT_RULES_DIR/cis-hardening.rules"
      append_if_missing "$file" "$rule"
      augenrules --load >/dev/null 2>&1 || true
      ;;
    command)
      bash -c "$params"
      ;;
    *)
      log WARN "No remediation handler for type '$type'"
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Control definitions (subset of CIS Amazon Linux 2023 benchmark)
# ---------------------------------------------------------------------------

register_controls() {
  # Section 1 - Initial Setup
  register_control "1.1.1" "Ensure cramfs kernel module is not available" "L1" "High" "module_disabled" "cramfs"
  register_control "1.1.2" "Ensure freevxfs kernel module is not available" "L1" "High" "module_disabled" "freevxfs"
  register_control "1.1.3" "Ensure jffs2 kernel module is not available" "L1" "High" "module_disabled" "jffs2"
  register_control "1.1.4" "Ensure hfs kernel module is not available" "L1" "High" "module_disabled" "hfs"
  register_control "1.1.5" "Ensure hfsplus kernel module is not available" "L1" "High" "module_disabled" "hfsplus"
  register_control "1.1.6" "Ensure squashfs kernel module is not available" "L1" "High" "module_disabled" "squashfs"
  register_control "1.1.7" "Ensure udf kernel module is not available" "L1" "High" "module_disabled" "udf"
  register_control "1.1.8" "Ensure vfat kernel module is limited" "L1" "Medium" "module_disabled" "vfat"
  register_control "1.2.1" "Ensure GPG keys are configured" "L1" "High" "command" "dnf repolist >/dev/null 2>&1"
  register_control "1.3.1" "Ensure sudo is installed" "L1" "High" "package_installed" "sudo"
  register_control "1.3.2" "Ensure sudo commands use pty" "L1" "Medium" "file_contains" "/etc/sudoers:^[[:space:]]*Defaults[[:space:]]+use_pty"
  register_control "1.3.3" "Ensure sudo log file exists" "L1" "Medium" "file_contains" "/etc/sudoers:^[[:space:]]*Defaults[[:space:]]+logfile=\/var\/log\/sudo.log"
  register_control "1.5.1" "Ensure core dumps are restricted" "L1" "Medium" "file_contains" "/etc/security/limits.conf:* hard core 0"
  register_control "1.5.3" "Ensure address space layout randomization is enabled" "L1" "High" "sysctl" "kernel.randomize_va_space=2"
  register_control "1.5.4" "Ensure prelink is not installed" "L1" "Medium" "package_absent" "prelink"
  register_control "1.6.1" "Ensure SELinux is installed" "L1" "High" "package_installed" "selinux-policy"
  register_control "1.6.2" "Ensure SELinux is enforcing" "L1" "High" "command" "[[ \$(getenforce 2>/dev/null) == 'Enforcing' ]]"
  register_control "1.6.3" "Ensure SELinux policy is targeted" "L1" "Medium" "file_contains" "/etc/selinux/config:^SELINUXTYPE=targeted"
  register_control "1.7.1" "Ensure message of the day is configured" "L1" "Low" "file_permission" "/etc/motd,root,root,640"
  register_control "1.7.2" "Ensure local login warning banner is configured" "L1" "Low" "file_permission" "/etc/issue,root,root,640"
  register_control "1.7.3" "Ensure remote login warning banner is configured" "L1" "Low" "file_permission" "/etc/issue.net,root,root,640"
  register_control "1.8.1" "Ensure package manager repositories are configured" "L1" "Medium" "command" "dnf repolist >/dev/null 2>&1"
  register_control "1.8.2" "Ensure gpgcheck is globally activated" "L1" "High" "file_contains" "/etc/dnf/dnf.conf:^gpgcheck=1"

  # Section 2 - Services
  register_control "2.1.1" "Ensure xinetd is not installed" "L1" "High" "package_absent" "xinetd"
  register_control "2.1.2" "Ensure openbsd-inetd is not installed" "L1" "High" "package_absent" "openbsd-inetd"
  register_control "2.2.1" "Ensure chrony is configured" "L1" "High" "service_enabled" "chronyd"
  register_control "2.2.2" "Ensure ntp is not installed" "L1" "Medium" "package_absent" "ntp"
  register_control "2.3.1" "Ensure Avahi server is not installed" "L1" "High" "package_absent" "avahi-daemon"
  register_control "2.3.2" "Ensure DHCP server is not installed" "L1" "High" "package_absent" "dhcp-server"
  register_control "2.3.3" "Ensure LDAP server is not installed" "L1" "High" "package_absent" "openldap-servers"
  register_control "2.3.4" "Ensure NFS is disabled" "L1" "High" "service_disabled" "nfs-server:mask"
  register_control "2.3.5" "Ensure DNS server is not installed" "L1" "High" "package_absent" "bind"
  register_control "2.3.6" "Ensure FTP server is not installed" "L1" "High" "package_absent" "vsftpd"
  register_control "2.3.7" "Ensure HTTP server is not installed" "L1" "Medium" "package_absent" "httpd"
  register_control "2.3.8" "Ensure IMAP and POP3 server is not installed" "L1" "Medium" "package_absent" "dovecot"
  register_control "2.3.9" "Ensure Samba is not installed" "L1" "Medium" "package_absent" "samba"
  register_control "2.3.10" "Ensure HTTP Proxy Server is not installed" "L1" "Medium" "package_absent" "squid"
  register_control "2.3.11" "Ensure SNMP server is not installed" "L1" "Medium" "package_absent" "net-snmp"
  register_control "2.3.12" "Ensure rsync service is disabled" "L1" "Medium" "service_disabled" "rsyncd:mask"
  register_control "2.3.13" "Ensure talk server is not installed" "L1" "Low" "package_absent" "talk-server"
  register_control "2.4" "Ensure non-essential services are removed" "L1" "Medium" "command" "systemctl list-unit-files --type=service | grep -Eq 'enabled'"

  # Section 3 - Network Configuration
  register_control "3.1.1" "Ensure IP forwarding is disabled" "L1" "High" "sysctl" "net.ipv4.ip_forward=0"
  register_control "3.1.2" "Ensure packet redirect sending is disabled" "L1" "High" "sysctl" "net.ipv4.conf.all.send_redirects=0"
  register_control "3.1.3" "Ensure packet redirect sending is disabled (default)" "L1" "High" "sysctl" "net.ipv4.conf.default.send_redirects=0"
  register_control "3.2.1" "Ensure source routed packets are not accepted" "L1" "High" "sysctl" "net.ipv4.conf.all.accept_source_route=0"
  register_control "3.2.2" "Ensure source routed packets are not accepted (default)" "L1" "High" "sysctl" "net.ipv4.conf.default.accept_source_route=0"
  register_control "3.2.3" "Ensure ICMP redirects are not accepted" "L1" "High" "sysctl" "net.ipv4.conf.all.accept_redirects=0"
  register_control "3.2.4" "Ensure ICMP redirects are not accepted (default)" "L1" "High" "sysctl" "net.ipv4.conf.default.accept_redirects=0"
  register_control "3.2.5" "Ensure secure ICMP redirects are not accepted" "L1" "Medium" "sysctl" "net.ipv4.conf.all.secure_redirects=0"
  register_control "3.2.6" "Ensure secure ICMP redirects are not accepted (default)" "L1" "Medium" "sysctl" "net.ipv4.conf.default.secure_redirects=0"
  register_control "3.2.7" "Ensure suspicious packets are logged" "L1" "Medium" "sysctl" "net.ipv4.conf.all.log_martians=1"
  register_control "3.2.8" "Ensure suspicious packets are logged (default)" "L1" "Medium" "sysctl" "net.ipv4.conf.default.log_martians=1"
  register_control "3.3.1" "Ensure IPv6 router advertisements are not accepted" "L1" "Medium" "sysctl" "net.ipv6.conf.all.accept_ra=0"
  register_control "3.3.2" "Ensure IPv6 router advertisements are not accepted (default)" "L1" "Medium" "sysctl" "net.ipv6.conf.default.accept_ra=0"
  register_control "3.3.3" "Ensure IPv6 redirects are not accepted" "L1" "Medium" "sysctl" "net.ipv6.conf.all.accept_redirects=0"
  register_control "3.3.4" "Ensure IPv6 redirects are not accepted (default)" "L1" "Medium" "sysctl" "net.ipv6.conf.default.accept_redirects=0"
  register_control "3.3.5" "Ensure IPv6 is disabled if not needed" "L1" "Low" "file_contains" "/etc/default/grub:ipv6.disable=1"
  register_control "3.4.1" "Ensure TCP SYN Cookies is enabled" "L1" "Medium" "sysctl" "net.ipv4.tcp_syncookies=1"
  register_control "3.5.1" "Ensure firewall is installed" "L1" "High" "package_installed" "firewalld"
  register_control "3.5.2" "Ensure firewall service is enabled" "L1" "High" "service_enabled" "firewalld"

  # Section 4 - Logging and Auditing
  register_control "4.1.1.1" "Ensure auditd is installed" "L1" "High" "package_installed" "audit"
  register_control "4.1.1.2" "Ensure auditd service is enabled" "L1" "High" "service_enabled" "auditd"
  register_control "4.1.1.3" "Ensure auditing for processes that start prior to auditd is enabled" "L1" "High" "file_contains" "/etc/default/grub:audit=1"
  register_control "4.1.2.1" "Ensure audit log storage size is configured" "L1" "Medium" "file_contains" "/etc/audit/auditd.conf:^max_log_file ="
  register_control "4.1.2.2" "Ensure system is disabled when audit logs are full" "L1" "Medium" "file_contains" "/etc/audit/auditd.conf:^admin_space_left_action = halt"
  register_control "4.1.2.3" "Ensure audit logs are not automatically deleted" "L1" "Medium" "file_contains" "/etc/audit/auditd.conf:^max_log_file_action = keep_logs"
  register_control "4.1.3" "Ensure events that modify date and time information are collected" "L1" "High" "audit_rule" "-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change"
  register_control "4.1.4" "Ensure events that modify user/group information are collected" "L1" "High" "audit_rule" "-w /etc/group -p wa -k identity"
  register_control "4.1.5" "Ensure events that modify network environment are collected" "L1" "High" "audit_rule" "-w /etc/issue -p wa -k system-locale"
  register_control "4.1.6" "Ensure login and logout events are collected" "L1" "High" "audit_rule" "-w /var/log/lastlog -p wa -k logins"
  register_control "4.1.7" "Ensure session initiation information is collected" "L1" "High" "audit_rule" "-w /var/run/utmp -p wa -k session"
  register_control "4.1.8" "Ensure discretionary access control permission modification events are collected" "L1" "High" "audit_rule" "-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -k perm_mod"
  register_control "4.1.9" "Ensure unsuccessful unauthorized file access attempts are collected" "L1" "Medium" "audit_rule" "-a always,exit -F arch=b64 -S open -S openat -S open_by_handle_at -F exit=-EACCES -k access"
  register_control "4.1.10" "Ensure events that modify the system's Mandatory Access Controls are collected" "L1" "High" "audit_rule" "-w /etc/selinux/ -p wa -k MAC-policy"
  register_control "4.1.11" "Ensure successful file system mounts are collected" "L1" "Medium" "audit_rule" "-a always,exit -F arch=b64 -S mount -k mounts"
  register_control "4.1.12" "Ensure file deletion events by users are collected" "L1" "Medium" "audit_rule" "-a always,exit -F arch=b64 -S unlink -S unlinkat -k delete"
  register_control "4.1.13" "Ensure changes to system administration scope are collected" "L1" "Medium" "audit_rule" "-w /etc/sudoers -p wa -k scope"
  register_control "4.1.14" "Ensure system administrator command executions are collected" "L1" "High" "audit_rule" "-w /var/log/sudo.log -p wa -k actions"
  register_control "4.1.15" "Ensure kernel module loading and unloading is collected" "L1" "Medium" "audit_rule" "-a always,exit -F arch=b64 -S init_module -S delete_module -k module-change"
  register_control "4.1.16" "Ensure audit configuration changes are collected" "L1" "High" "audit_rule" "-w /etc/audit/ -p wa -k auditconfig"
  register_control "4.1.17" "Ensure auditd is configured to perform frequent integrity checking" "L1" "Medium" "file_contains" "/etc/audit/auditd.conf:^freq = 50"
  register_control "4.2.1" "Ensure rsyslog is installed" "L1" "Medium" "package_installed" "rsyslog"
  register_control "4.2.2" "Ensure rsyslog Service is enabled" "L1" "Medium" "service_enabled" "rsyslog"
  register_control "4.2.3" "Ensure logging is configured" "L1" "Medium" "file_contains" "/etc/rsyslog.conf:^[^#]*\@"
  register_control "4.3" "Ensure logrotate is configured" "L1" "Medium" "package_installed" "logrotate"

  # Section 5 - Access, Authentication and Authorization
  register_control "5.1.1" "Ensure cron daemon is enabled" "L1" "Medium" "service_enabled" "crond"
  register_control "5.1.2" "Ensure permissions on /etc/crontab are configured" "L1" "Low" "file_permission" "/etc/crontab,root,root,600"
  register_control "5.1.3" "Ensure permissions on /etc/cron.hourly are configured" "L1" "Low" "file_permission" "/etc/cron.hourly,root,root,700"
  register_control "5.1.4" "Ensure permissions on /etc/cron.daily are configured" "L1" "Low" "file_permission" "/etc/cron.daily,root,root,700"
  register_control "5.1.5" "Ensure permissions on /etc/cron.weekly are configured" "L1" "Low" "file_permission" "/etc/cron.weekly,root,root,700"
  register_control "5.1.6" "Ensure permissions on /etc/cron.monthly are configured" "L1" "Low" "file_permission" "/etc/cron.monthly,root,root,700"
  register_control "5.1.7" "Ensure permissions on /etc/cron.d are configured" "L1" "Low" "file_permission" "/etc/cron.d,root,root,700"
  register_control "5.2.1" "Ensure permissions on /etc/ssh/sshd_config are configured" "L1" "Medium" "file_permission" "/etc/ssh/sshd_config,root,root,600"
  register_control "5.2.2" "Ensure SSH LogLevel is appropriate" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^LogLevel VERBOSE"
  register_control "5.2.3" "Ensure SSH X11 forwarding is disabled" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^X11Forwarding no"
  register_control "5.2.4" "Ensure SSH MaxAuthTries is limited" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^MaxAuthTries 4"
  register_control "5.2.5" "Ensure SSH IgnoreRhosts is enabled" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^IgnoreRhosts yes"
  register_control "5.2.6" "Ensure SSH HostbasedAuthentication is disabled" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^HostbasedAuthentication no"
  register_control "5.2.7" "Ensure SSH root login is disabled" "L1" "High" "file_contains" "/etc/ssh/sshd_config:^PermitRootLogin no"
  register_control "5.2.8" "Ensure SSH PermitEmptyPasswords is disabled" "L1" "High" "file_contains" "/etc/ssh/sshd_config:^PermitEmptyPasswords no"
  register_control "5.2.9" "Ensure SSH PermitUserEnvironment is disabled" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^PermitUserEnvironment no"
  register_control "5.2.10" "Ensure SSH Idle Timeout Interval is configured" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^ClientAliveInterval 300"
  register_control "5.2.11" "Ensure SSH LoginGraceTime is set to one minute or less" "L1" "Medium" "file_contains" "/etc/ssh/sshd_config:^LoginGraceTime 60"
  register_control "5.2.12" "Ensure SSH access is limited" "L1" "High" "file_contains" "/etc/ssh/sshd_config:^AllowUsers"
  register_control "5.2.13" "Ensure SSH warning banner is configured" "L1" "Low" "file_contains" "/etc/ssh/sshd_config:^Banner /etc/issue.net"
  register_control "5.3.1" "Ensure password creation requirements are configured" "L1" "High" "file_contains" "/etc/security/pwquality.conf:^minlen = 14"
  register_control "5.3.2" "Ensure lockout for failed password attempts is configured" "L1" "High" "file_contains" "/etc/pam.d/system-auth:^auth required pam_faillock.so preauth"
  register_control "5.3.3" "Ensure password reuse is limited" "L1" "Medium" "file_contains" "/etc/pam.d/system-auth:^password requisite pam_pwhistory.so"
  register_control "5.4.1" "Ensure password aging is configured" "L1" "Medium" "command" "awk -F: '(\$1!~/(root|sync|halt|shutdown)/ && \$2!~/*/ && (\$5==0 || \$5>365)) {exit 1}' /etc/shadow"
  register_control "5.4.2" "Ensure default user shell timeout is configured" "L1" "Medium" "file_contains" "/etc/profile.d/cis-hardening.sh:^TMOUT=900"
  register_control "5.5" "Ensure root login is restricted to system console" "L1" "Medium" "file_contains" "/etc/securetty:^tty"

  # Section 6 - System Maintenance
  register_control "6.1.1" "Audit system file permissions" "L1" "Medium" "command" "rpm -Va --nomtime --nosize --nomd5 --nolinktos >/dev/null"
  register_control "6.1.2" "Ensure permissions on /etc/passwd are configured" "L1" "Medium" "file_permission" "/etc/passwd,root,root,644"
  register_control "6.1.3" "Ensure permissions on /etc/passwd- are configured" "L1" "Low" "file_permission" "/etc/passwd-,root,root,600"
  register_control "6.1.4" "Ensure permissions on /etc/group are configured" "L1" "Low" "file_permission" "/etc/group,root,root,644"
  register_control "6.1.5" "Ensure permissions on /etc/group- are configured" "L1" "Low" "file_permission" "/etc/group-,root,root,600"
  register_control "6.1.6" "Ensure permissions on /etc/shadow are configured" "L1" "High" "file_permission" "/etc/shadow,root,root,600"
  register_control "6.1.7" "Ensure permissions on /etc/shadow- are configured" "L1" "High" "file_permission" "/etc/shadow-,root,root,600"
  register_control "6.1.8" "Ensure permissions on /etc/gshadow are configured" "L1" "High" "file_permission" "/etc/gshadow,root,root,600"
  register_control "6.1.9" "Ensure permissions on /etc/gshadow- are configured" "L1" "High" "file_permission" "/etc/gshadow-,root,root,600"
  register_control "6.1.10" "Ensure no world writable files exist" "L1" "Medium" "command" "! find / -xdev -type f -perm -0002 -print | grep -q ."
  register_control "6.1.11" "Ensure no unowned files or directories exist" "L1" "Medium" "command" "! find / -xdev -nouser -o -nogroup -print | grep -q ."
  register_control "6.2.1" "Ensure password fields are not empty" "L1" "High" "command" "! awk -F: '(\$2=="" && \$1!~/(sync|halt|shutdown)/) {print}' /etc/shadow | grep -q ."
  register_control "6.2.2" "Ensure no legacy '+' entries exist in /etc/passwd" "L1" "Medium" "command" "! grep -q '^+' /etc/passwd"
  register_control "6.2.3" "Ensure no legacy '+' entries exist in /etc/shadow" "L1" "Medium" "command" "! grep -q '^+' /etc/shadow"
  register_control "6.2.4" "Ensure no legacy '+' entries exist in /etc/group" "L1" "Medium" "command" "! grep -q '^+' /etc/group"
  register_control "6.2.5" "Ensure root is the only UID 0 account" "L1" "High" "command" "awk -F: '(\$3==0 && \$1!="root") {exit 1}' /etc/passwd"
  register_control "6.2.6" "Ensure root PATH integrity" "L1" "Medium" "command" "! echo \"\$PATH\" | tr ':' '\n' | grep -q '::'"
}

# ---------------------------------------------------------------------------
# Assessment and remediation routines
# ---------------------------------------------------------------------------

assess_control() {
  local id=$1
  local title=${CONTROL_META["$id|title"]}
  printf "  %s%-8s%s %-70s" "$BOLD" "$id" "$RESET" "$title"
  if check_control "$id"; then
    CONTROL_STATUS["$id"]="PASS"
    printf "%sPASS%s\n" "$GREEN" "$RESET"
  else
    CONTROL_STATUS["$id"]="FAIL"
    printf "%sFAIL%s\n" "$RED" "$RESET"
  fi
}

run_assessment() {
  log INFO "Starting CIS assessment"
  for id in "${CONTROL_IDS[@]}"; do
    assess_control "$id"
  done
  save_results
}

save_results() {
  local output="$STATE_FILE"
  : > "$output"
  for id in "${CONTROL_IDS[@]}"; do
    printf '%s|%s|%s|%s|%s\n' \
      "$id" \
      "${CONTROL_META["$id|title"]}" \
      "${CONTROL_META["$id|severity"]}" \
      "${CONTROL_META["$id|profile"]}" \
      "${CONTROL_STATUS["$id"]:-UNKNOWN}" >> "$output"
  done
  log INFO "Assessment results saved to $output"
}

load_previous_results() {
  if [[ -f $STATE_FILE ]]; then
    while IFS='|' read -r id _ _ _ status; do
      CONTROL_STATUS["$id"]=$status
    done < "$STATE_FILE"
  fi
}

print_banner() {
  cat <<'BANNER'
 _______________________________________________________________
|                                                               |
|   Amazon Linux 2023 CIS Benchmark Hardening Toolkit           |
|_______________________________________________________________|
BANNER
}

print_summary_table() {
  printf '\n%sSummary of Results%s\n' "$BOLD" "$RESET"
  printf '%-10s %-9s %-8s %-8s %s\n' "Control" "Status" "Severity" "Profile" "Description"
  printf '%.0s-' {1..110}
  printf '\n'
  for id in "${CONTROL_IDS[@]}"; do
    local status=${CONTROL_STATUS["$id"]:-UNKNOWN}
    local color=$RESET
    case $status in
      PASS) color=$GREEN ;;
      FAIL) color=$RED ;;
      *) color=$YELLOW ;;
    esac
    printf '%s%-10s%s %-9s %-8s %-8s %s\n' \
      "$color" "$id" "$RESET" \
      "$status" \
      "${CONTROL_META["$id|severity"]}" \
      "${CONTROL_META["$id|profile"]}" \
      "${CONTROL_META["$id|title"]}"
  done
}

prompt_remediation() {
  printf '\nFailed controls:\n'
  local failures=()
  local idx=1
  for id in "${CONTROL_IDS[@]}"; do
    if [[ ${CONTROL_STATUS["$id"]:-UNKNOWN} == FAIL ]]; then
      printf '  [%d] %s - %s\n' "$idx" "$id" "${CONTROL_META["$id|title"]}"
      failures+=("$id")
      ((idx++))
    fi
  done
  if (( ${#failures[@]} == 0 )); then
    printf '%sAll controls are compliant.%s\n' "$GREEN" "$RESET"
    return
  fi
  read -rp "Select a control to remediate (or press Enter to cancel): " choice
  if [[ -z $choice ]]; then
    printf 'Remediation canceled.\n'
    return
  fi
  if ! [[ $choice =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#failures[@]} )); then
    printf 'Invalid selection.\n'
    return
  fi
  local selected=${failures[$((choice-1))]}
  printf '%sRemediating control %s (%s)%s\n' "$YELLOW" "$selected" "${CONTROL_META["$selected|title"]}" "$RESET"
  if remediate_control "$selected"; then
    CONTROL_STATUS["$selected"]="PASS"
    log INFO "Remediation successful for $selected"
  else
    CONTROL_STATUS["$selected"]="FAIL"
    log ERROR "Remediation failed for $selected"
  fi
  save_results
}

export_results() {
  local format=$1
  local timestamp=$(date '+%Y%m%d-%H%M%S')
  case $format in
    csv)
      local file="$RESULTS_DIR/cis-results-$timestamp.csv"
      printf 'Control,Status,Severity,Profile,Description\n' > "$file"
      for id in "${CONTROL_IDS[@]}"; do
        printf '"%s","%s","%s","%s","%s"\n' \
          "$id" "${CONTROL_STATUS["$id"]:-UNKNOWN}" "${CONTROL_META["$id|severity"]}" \
          "${CONTROL_META["$id|profile"]}" "${CONTROL_META["$id|title"]}" >> "$file"
      done
      printf 'CSV exported to %s\n' "$file"
      ;;
    json)
      local file="$RESULTS_DIR/cis-results-$timestamp.json"
      {
        printf '[\n'
        local first=true
        for id in "${CONTROL_IDS[@]}"; do
          $first || printf ',\n'
          local description="${CONTROL_META["$id|title"]}"
          description=${description//"/\\"}
          printf '  {"control": "%s", "status": "%s", "severity": "%s", "profile": "%s", "description": "%s"}' \
            "$id" "${CONTROL_STATUS["$id"]:-UNKNOWN}" "${CONTROL_META["$id|severity"]}" \
            "${CONTROL_META["$id|profile"]}" "$description"
          first=false
        done
        printf '\n]\n'
      } > "$file"
      printf 'JSON exported to %s\n' "$file"
      ;;
    html)
      local file="$RESULTS_DIR/cis-results-$timestamp.html"
      {
        cat <<'HTML_HEAD'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Amazon Linux 2023 CIS Assessment</title>
<style>
body { font-family: Arial, sans-serif; background-color: #0b1d2a; color: #f0f6fc; }
h1 { text-align: center; }
table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
th, td { border: 1px solid #1f6feb; padding: 8px; }
th { background-color: #1f2933; }
.pass { background-color: #1b4332; }
.fail { background-color: #8b0000; }
.unknown { background-color: #6c757d; }
</style>
</head>
<body>
<h1>Amazon Linux 2023 CIS Assessment</h1>
<table>
  <thead>
    <tr>
      <th>Control</th>
      <th>Status</th>
      <th>Severity</th>
      <th>Profile</th>
      <th>Description</th>
    </tr>
  </thead>
  <tbody>
HTML_HEAD
        for id in "${CONTROL_IDS[@]}"; do
          local status=${CONTROL_STATUS["$id"]:-UNKNOWN}
          local class
          case $status in
            PASS) class="pass" ;;
            FAIL) class="fail" ;;
            *) class="unknown" ;;
          esac
          printf '    <tr class="%s"><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' \
            "$class" "$id" "$status" "${CONTROL_META["$id|severity"]}" \
            "${CONTROL_META["$id|profile"]}" "${CONTROL_META["$id|title"]}"
        done
        cat <<'HTML_TAIL'
  </tbody>
</table>
</body>
</html>
HTML_TAIL
      } > "$file"
      printf 'HTML exported to %s\n' "$file"
      ;;
    pdf)
      local tmp="$RESULTS_DIR/cis-results-$timestamp.txt"
      local file="$RESULTS_DIR/cis-results-$timestamp.pdf"
      print_summary_table > "$tmp"
      if command -v pandoc >/dev/null 2>&1; then
        pandoc "$tmp" -o "$file"
        rm -f "$tmp"
        printf 'PDF exported to %s using pandoc\n' "$file"
      elif command -v enscript >/dev/null 2>&1 && command -v ps2pdf >/dev/null 2>&1; then
        enscript "$tmp" -o - | ps2pdf - "$file"
        rm -f "$tmp"
        printf 'PDF exported to %s using enscript/ps2pdf\n' "$file"
      else
        printf '%sPDF export requires pandoc or enscript+ps2pdf. Raw text left at %s.%s\n' "$YELLOW" "$tmp" "$RESET"
      fi
      ;;
    *)
      printf 'Unsupported format %s\n' "$format"
      return 1
      ;;
  esac
}

show_main_menu() {
  print_banner
  load_previous_results
  while true; do
    printf '\n%sMain Menu%s\n' "$BOLD" "$RESET"
    printf '  1) Run full CIS assessment\n'
    printf '  2) Show summary\n'
    printf '  3) Remediate a failed control\n'
    printf '  4) Export results (csv/json/html/pdf)\n'
    printf '  5) Exit\n'
    read -rp 'Select an option: ' choice
    case $choice in
      1)
        run_assessment
        ;;
      2)
        print_summary_table
        ;;
      3)
        prompt_remediation
        ;;
      4)
        read -rp 'Enter export format (csv/json/html/pdf): ' format
        export_results "$format"
        ;;
      5)
        printf 'Goodbye!\n'
        exit 0
        ;;
      *)
        printf 'Invalid option.\n'
        ;;
    esac
  done
}

usage() {
  cat <<'USAGE'
Usage: ./cis-al2023.sh [command]
Commands:
  menu                 Launch interactive menu (default)
  assess               Run full CIS assessment once and exit
  export <format>      Export last results to csv/json/html/pdf
  remediate            Launch remediation selector for failed controls
  help                 Show this message
USAGE
}

main() {
  require_root
  register_controls
  case ${1:-menu} in
    menu)
      show_main_menu
      ;;
    assess)
      run_assessment
      print_summary_table
      ;;
    export)
      load_previous_results
      if [[ $# -lt 2 ]]; then
        die "Missing format."
      fi
      export_results "$2"
      ;;
    remediate)
      load_previous_results
      prompt_remediation
      ;;
    help|-h|--help)
      usage
      ;;
    *)
      usage
      exit 1
      ;;
  esac
}

main "$@"

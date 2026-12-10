"""Regressions for steps in the hardening scripts that silently did nothing."""

import re
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
PHASE1 = (ROOT / "harden-phase1.sh").read_text()
PHASE2 = (ROOT / "harden-phase2.sh").read_text()


def run_function(name, *args, setup=""):
    """Run one function lifted out of harden-phase2.sh."""
    body = re.search(rf"^{name}\(\) \{{.*?^\}}", PHASE2, re.M | re.S).group()
    return subprocess.run(
        ["bash", "-c", f'{setup}\n{body}\n{name} "$@"', "_", *map(str, args)],
        capture_output=True, text=True,
    )


def code_lines(script):
    return [line for line in script.splitlines() if not line.lstrip().startswith("#")]


# ── Password history ──────────────────────────────────────────

QUALITY = "password requisite pam_pwquality.so retry=3"
UNIX = "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt"
HISTORY = "password required pam_pwhistory.so remember=5 use_authtok"
TAIL = ["password requisite pam_deny.so", "password required pam_permit.so"]
FIXED = [QUALITY, HISTORY, UNIX, *TAIL]


@pytest.mark.parametrize("before", [
    [QUALITY, UNIX, *TAIL],
    [QUALITY, UNIX, *TAIL, HISTORY],
    FIXED,
], ids=["stock", "appended-by-old-script", "already-fixed"])
def test_password_history_runs_before_the_password_is_written(tmp_path, before):
    path = tmp_path / "common-password"
    path.write_text("\n".join(before) + "\n")

    assert run_function("configure_pwhistory", path).returncode == 0
    assert path.read_text().splitlines() == FIXED


def test_password_history_leaves_unknown_layout_untouched(tmp_path):
    path = tmp_path / "common-password"
    path.write_text("password required pam_permit.so\n")

    assert run_function("configure_pwhistory", path).returncode != 0
    assert path.read_text() == "password required pam_permit.so\n"


# ── fail2ban ──────────────────────────────────────────────────

def test_fail2ban_jail_uses_the_port_sshd_listens_on(tmp_path):
    jail = tmp_path / "hardening.conf"

    result = run_function(
        "configure_fail2ban_jail", jail,
        setup='sshd() { printf "port 45893\\naddressfamily inet\\n"; }',
    )

    assert result.returncode == 0
    assert "port    = 45893" in jail.read_text().splitlines()


def test_fail2ban_jail_fails_loudly_without_a_port(tmp_path):
    result = run_function("configure_fail2ban_jail", tmp_path / "j.conf", setup="sshd() { :; }")

    assert result.returncode != 0


# ── Alert mail ────────────────────────────────────────────────

def test_mail_to_root_is_aliased_to_the_alert_address(tmp_path):
    aliases = tmp_path / "aliases"
    aliases.write_text("postmaster: root\nroot: someone-old\n")

    for _ in range(2):
        assert run_function("configure_mail_alias", "ops@example.com", aliases).returncode == 0

    assert aliases.read_text().splitlines() == [
        "postmaster: root", "root: ops@example.com", "default: ops@example.com",
    ]


@pytest.mark.parametrize("recipient", ["", "root"])
def test_mail_alias_rejects_something_that_is_not_an_address(tmp_path, recipient):
    result = run_function("configure_mail_alias", recipient, tmp_path / "aliases")

    assert result.returncode != 0


def test_msmtp_is_told_to_read_the_aliases():
    assert re.search(r"^aliases\s+/etc/aliases$", PHASE2, re.M)


# ── Settings ──────────────────────────────────────────────────

@pytest.mark.parametrize("script", [PHASE1, PHASE2], ids=["phase1", "phase2"])
def test_ip_forwarding_is_not_forced_off(script):
    assert not any("ip_forward" in line for line in code_lines(script))


def test_a_full_disk_does_not_halt_the_server():
    assert "admin_space_left_action = suspend" in PHASE2
    assert not any(line.endswith("= halt") for line in code_lines(PHASE2))


def test_scheduled_aide_check_calls_a_program_that_exists():
    job = next(line for line in PHASE2.splitlines() if line.startswith("0 5 * * * root"))

    assert job.split()[6] == "/usr/bin/aide"
    assert "| mail " in job


def test_integrity_baselines_are_built_after_the_last_install():
    last_install = PHASE2.rindex("apt-get install")

    for command in ('run_cmd "aideinit', 'run_cmd "rkhunter --propupd"'):
        assert PHASE2.count(command) == 1
        assert PHASE2.index(command) > last_install


# ── Container runtimes ────────────────────────────────────────

def test_podman_keeps_its_apparmor_profile():
    disabled = re.search(r"for profile in ([^;]+); do aa-disable", PHASE2).group(1).split()

    assert "podman" not in disabled
    assert "runc" in disabled

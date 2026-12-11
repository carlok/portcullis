"""Regressions for steps in the hardening scripts that silently did nothing."""

import re
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
PHASE1 = (ROOT / "harden-phase1.sh").read_text()
PHASE2 = (ROOT / "harden-phase2.sh").read_text()
VERIFY = (ROOT / "verify.sh").read_text()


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


# ── umask ─────────────────────────────────────────────────────

@pytest.mark.parametrize("script", [PHASE1, PHASE2], ids=["phase1", "phase2"])
def test_scripts_use_umask_022_and_never_a_stricter_one(script):
    assert "umask 022" in code_lines(script)
    assert not any(re.search(r"umask\s+0*(27|77)\b", line, re.I) for line in code_lines(script))


@pytest.mark.parametrize("before", [
    "USERGROUPS_ENAB yes\n",
    "UMASK\t\t027\nUSERGROUPS_ENAB yes\n",
    "# UMASK is the default\nUMASK 077\nUSERGROUPS_ENAB yes\n  UMASK 027",
], ids=["no-line", "strict-line", "duplicates-without-final-newline"])
def test_login_defs_ends_up_with_exactly_one_umask_line(tmp_path, before):
    path = tmp_path / "login.defs"
    path.write_text(before)

    for _ in range(2):
        assert run_function("set_login_def", "UMASK", "022", path).returncode == 0

    lines = path.read_text().splitlines()
    assert [line for line in lines if line.lstrip().startswith("UMASK")] == ["UMASK\t022"]
    assert "USERGROUPS_ENAB yes" in lines


def test_docker_apt_source_is_readable_by_all_even_under_a_strict_umask(tmp_path):
    system_path = "/etc/apt/sources.list.d/docker.sources"
    block = re.search(rf"^cat > {system_path} << EOF\n.*?^EOF\n[^\n]*\n", PHASE2, re.M | re.S).group()
    target = tmp_path / "docker.sources"
    setup = "umask 077\nDOCKER_UBUNTU_CODENAME=resolute\ndpkg() { echo amd64; }\n"

    subprocess.run(["bash", "-c", setup + block.replace(system_path, str(target))], check=True)

    assert target.stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("script", [PHASE1, PHASE2], ids=["phase1", "phase2"])
def test_every_drop_in_file_gets_an_explicit_mode(script):
    directories = r"apt|sysctl\.d|profile\.d|modprobe\.d|logrotate\.d|systemd|ssh/sshd_config\.d"
    written = set(re.findall(rf"(?<!>)>\s*\"?(/etc/(?:{directories})/[^\s\"';]+)", script))

    assert written
    missing = [p for p in sorted(written) if not re.search(rf"chmod \d{{3}} \"?{re.escape(p)}", script)]
    assert not missing


def test_smtp_password_is_never_in_a_file_others_can_read():
    created = PHASE2.index("install -m 640 -o root -g mail /dev/null /etc/msmtprc")

    assert created < PHASE2.index("cat > /etc/msmtprc")


@pytest.mark.parametrize("line, strict", [
    ("umask 027", True), ("umask 077", True), ("umask 0027", True), ("  umask 0077", True),
    ("umask 022", False), ("# umask 027", False),
])
def test_health_check_spots_every_spelling_of_a_strict_umask(line, strict):
    pattern = re.search(r"No strict umask.*?grep -Eqs '([^']+)'", VERIFY).group(1)

    found = subprocess.run(["grep", "-Eq", pattern], input=line, text=True).returncode == 0

    assert found is strict


# ── Container runtimes ────────────────────────────────────────

def test_podman_keeps_its_apparmor_profile():
    disabled = re.search(r"for profile in ([^;]+); do aa-disable", PHASE2).group(1).split()

    assert "podman" not in disabled
    assert "runc" in disabled

"""Regressions for steps in the hardening scripts that silently did nothing."""

import os
import re
import shutil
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


# ── AIDE, rkhunter and logwatch mail ──────────────────────────

def aide_settings():
    return dict(re.findall(r"set_default_var /etc/default/aide (\w+) (\w+)", PHASE2))


def test_aide_is_left_to_the_packaged_daily_job():
    assert "/etc/cron.d/aide" not in "\n".join(code_lines(PHASE2))
    assert not any("dailyaidecheck" in line and "disable" in line for line in code_lines(PHASE2))
    enable = PHASE2.index("systemctl enable --now dailyaidecheck.timer")
    assert enable > PHASE2.index("aideinit --yes --force"), "a run before the database exists only mails an error"


def test_aide_mail_is_quiet_capped_and_refreshes_the_baseline():
    settings = aide_settings()

    assert settings["QUIETREPORTS"] == "yes"
    assert int(settings["LINES"]) <= 200
    assert settings["TRUNCATEDETAILS"] == "yes"
    assert (settings["COMMAND"], settings["COPYNEWDB"]) == ("update", "yes")


def test_aide_package_update_filter_stays_off():
    """On AIDE 0.19.2 (Ubuntu 26.04) it fails to parse AIDE's output and hides every change."""
    assert not {"FILTERUPDATES", "FILTERINSTALLATIONS"} & set(aide_settings())


def test_aide_database_belongs_to_the_user_the_daily_check_runs_as():
    """Left owned by root, the nightly run cannot write its new database and mails an error."""
    chown = PHASE2.index("chown _aide:_aide /var/lib/aide/aide.db /var/lib/aide/aide.db.new")

    assert chown > PHASE2.index('run_cmd "cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db')


@pytest.mark.parametrize("before", [
    "CONFIG=\"/etc/aide/aide.conf\"\n",
    "#QUIETREPORTS=no\nQUIETREPORTS=no\nCONFIG=\"/etc/aide/aide.conf\"\n",
    "# note\nQUIETREPORTS=\"no\"\n  QUIETREPORTS=no\nCONFIG=x",
], ids=["not-set", "default-commented-and-active", "twice-and-no-final-newline"])
def test_a_setting_in_etc_default_ends_up_once_and_works_when_sourced(tmp_path, before):
    path = tmp_path / "aide"
    path.write_text(before)

    for _ in range(2):
        assert run_function("set_default_var", path, "QUIETREPORTS", "yes").returncode == 0

    lines = path.read_text().splitlines()
    assert [line for line in lines if line.lstrip().startswith("QUIETREPORTS=")] == ["QUIETREPORTS=yes"]
    assert any(line.startswith("CONFIG=") for line in lines)
    sourced = subprocess.run(["bash", "-c", f'. {path}; echo "$QUIETREPORTS"'], capture_output=True, text=True)
    assert sourced.stdout.strip() == "yes"


def test_rkhunter_apt_setting_is_one_the_package_hook_accepts(tmp_path):
    """/etc/apt/apt.conf.d/90rkhunter acts only if /etc/default/rkhunter matches ^APT_AUTOGEN=.?(true|yes).

    Runs the very command phase 2 passes to run_cmd against a copy of the stock file, which says "false" in quotes.
    """
    command = re.search(r'run_cmd ("set_default_var /etc/default/rkhunter APT_AUTOGEN .*?") "', PHASE2).group(1)
    target = tmp_path / "rkhunter"
    target.write_text('CRON_DAILY_RUN=""\nAPT_AUTOGEN="false"\nREPORT_EMAIL="root"\n')
    function = re.search(r"^set_default_var\(\) \{.*?^\}", PHASE2, re.M | re.S).group()

    run = subprocess.run(
        ["bash", "-c", f'{function}\ncmd={command.replace("/etc/default/rkhunter", str(target))}\neval "$cmd"'],
        capture_output=True, text=True,
    )

    assert run.returncode == 0, run.stderr
    assert target.read_text().count("APT_AUTOGEN=") == 1
    hook = subprocess.run(["grep", "-qsiE", "^APT_AUTOGEN=.?(true|yes)", str(target)])
    assert hook.returncode == 0


def test_both_cron_files_run_nothing_that_mails_a_whole_report():
    script = "\n".join(code_lines(PHASE2))

    assert "root /usr/local/sbin/portcullis-rkhunter" in script
    assert "rkhunter --check" not in script
    assert not re.search(r"^\d.*\| *mail", script, re.M)


# The nightly rkhunter script, run for real with a fake rkhunter and mail.

RKHUNTER_SCRIPT = re.search(
    r"cat > /usr/local/sbin/portcullis-rkhunter << 'EOF'\n(.*?)\nEOF\n", PHASE2, re.S).group(1)


class Rkhunter:
    TOOLS = ("bash", "install", "mktemp", "grep", "sort", "comm", "awk", "tail", "cp", "rm", "cat")

    def __init__(self, tmp_path, with_mail=True):
        self.dir = tmp_path
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        for tool in self.TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool))
        self.mailbox = tmp_path / "mailbox"
        self.state = tmp_path / "state"
        self.log = tmp_path / "scan.log"
        self.output = tmp_path / "rkhunter-output"
        self._tool("rkhunter", 'cat "$FAKE_OUTPUT"; exit "${FAKE_STATUS:-0}"')
        self._tool("hostname", "echo testhost")
        if with_mail:
            self._tool("mail", '{ echo "SUBJECT: $2"; cat; echo "-----"; } >> "$MAILBOX"; exit "${MAIL_STATUS:-0}"')
        script = RKHUNTER_SCRIPT.replace("/var/lib/portcullis", str(self.state)).replace(
            "/var/log/portcullis-rkhunter.log", str(self.log))
        self.script = tmp_path / "portcullis-rkhunter"
        self.script.write_text(script)

    def _tool(self, name, body):
        tool = self.bin / name
        tool.write_text(f"#!{shutil.which('bash')}\n{body}\n")
        tool.chmod(0o755)

    def run(self, warnings=(), status=None, mail_status=0):
        self.output.write_text("".join(f"{w}\n    detail line\n" for w in warnings))
        env = {"PATH": str(self.bin), "FAKE_OUTPUT": str(self.output), "MAILBOX": str(self.mailbox),
               "FAKE_STATUS": str(status if status is not None else (1 if warnings else 0)),
               "MAIL_STATUS": str(mail_status)}
        return subprocess.run([str(self.bin / "bash"), str(self.script)], env=env,
                              capture_output=True, text=True)

    def mails(self):
        return self.mailbox.read_text().split("-----\n")[:-1] if self.mailbox.exists() else []


WARN_A = "Warning: Hidden directory found: /etc/.java"
WARN_B = "Warning: The SSH and rkhunter configuration options should be the same"
WARN_C = "Warning: Hidden file found: /usr/bin/.fipscheck.hmac"


def test_rkhunter_mails_the_warnings_once_and_then_only_changes(tmp_path):
    rk = Rkhunter(tmp_path)

    assert rk.run([WARN_A, WARN_B]).returncode == 0
    assert len(rk.mails()) == 1
    assert WARN_A in rk.mails()[0] and WARN_B in rk.mails()[0]
    assert "rkhunter warnings changed on testhost" in rk.mails()[0]

    for _ in range(3):
        rk.run([WARN_B, WARN_A])
    assert len(rk.mails()) == 1, "the same warnings must not be mailed again"

    rk.run([WARN_A, WARN_C])
    assert len(rk.mails()) == 2
    last = rk.mails()[1]
    assert WARN_C in last.split("Gone since")[0] and WARN_B in last.split("Gone since")[1]


def test_rkhunter_with_no_warnings_sends_nothing(tmp_path):
    rk = Rkhunter(tmp_path)

    assert rk.run([]).returncode == 0
    assert rk.mails() == []
    assert rk.log.exists()


def test_rkhunter_failure_is_mailed_and_does_not_reset_the_warnings(tmp_path):
    rk = Rkhunter(tmp_path)
    rk.run([WARN_A])

    result = rk.run([], status=2)

    assert result.returncode == 2
    assert "rkhunter failed on testhost" in rk.mails()[-1]
    assert (rk.state / "rkhunter.warnings").read_text() == WARN_A + "\n"


def test_rkhunter_tries_again_the_next_night_when_the_mail_did_not_go_out(tmp_path):
    rk = Rkhunter(tmp_path)

    assert rk.run([WARN_A], mail_status=1).returncode == 1
    assert not (rk.state / "rkhunter.warnings").exists()
    assert rk.run([WARN_A]).returncode == 0
    assert WARN_A in rk.mails()[-1]


def test_rkhunter_mail_is_cut_at_100_lines(tmp_path):
    rk = Rkhunter(tmp_path)

    rk.run([f"Warning: file number {n} changed" for n in range(300)])

    body = rk.mails()[0]
    assert len(body.splitlines()) <= 103
    assert "cut at 100 lines" in body


def test_rkhunter_without_a_mail_command_says_so_and_keeps_the_warnings_for_later(tmp_path):
    rk = Rkhunter(tmp_path, with_mail=False)

    result = rk.run([WARN_A])

    assert result.returncode == 1
    assert "no mail command" in result.stderr
    assert not (rk.state / "rkhunter.warnings").exists()


@pytest.mark.parametrize("env, sender, recipient", [
    ({"SMTP_FROM": "alerts@example.com", "ALERT_EMAIL": "ops@example.com"}, "alerts@example.com", "ops@example.com"),
    ({}, None, "root"),
    ({"ALERT_EMAIL": "not an address"}, None, "root"),
], ids=["configured", "nothing-set", "recipient-not-an-address"])
def test_logwatch_sender_always_has_a_domain(tmp_path, env, sender, recipient):
    path = "/etc/logwatch/conf/logwatch.conf"
    block = re.search(r"^LOGWATCH_FROM=.*?^EOF\n", PHASE2, re.M | re.S).group()
    target = tmp_path / "logwatch.conf"

    subprocess.run(["bash", "-c", block.replace(path, str(target))], check=True,
                   env={"PATH": os.environ["PATH"], **env})

    lines = target.read_text().splitlines()
    sent_from = next(line.split(" = ")[1] for line in lines if line.startswith("MailFrom"))
    assert re.fullmatch(r"[^@\s]+@[^@\s]+", sent_from)
    assert sent_from == sender or sender is None
    assert f"MailTo = {recipient}" in lines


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

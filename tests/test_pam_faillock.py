"""The faillock edit of /etc/pam.d/common-auth done by harden-phase2.sh."""

import re
import subprocess
from pathlib import Path

import pytest


PHASE2 = Path(__file__).resolve().parents[1] / "harden-phase2.sh"
FUNCTION = re.search(r"^configure_faillock\(\) \{.*?^\}", PHASE2.read_text(), re.M | re.S).group()

PREAUTH = "auth required pam_faillock.so preauth silent deny=4 unlock_time=900"
AUTHFAIL = "auth [default=die] pam_faillock.so authfail deny=4 unlock_time=900"
DENY = "auth requisite pam_deny.so"
PERMIT = "auth required pam_permit.so"
CAP = "auth optional pam_cap.so"


def unix(skip, options=""):
    return f"auth [success={skip} default=ignore] pam_unix.so{options}"


FIXED = ["# comment", PREAUTH, unix(2), AUTHFAIL, DENY, PERMIT, CAP]


def configure(tmp_path, lines):
    path = tmp_path / "common-auth"
    path.write_text("\n".join(lines) + "\n")
    result = subprocess.run(
        ["bash", "-c", f'{FUNCTION}\nconfigure_faillock "$1"', "_", str(path)],
        capture_output=True, text=True,
    )
    return result.returncode, path


@pytest.mark.parametrize("before", [
    ["# comment", unix(1, " nullok"), DENY, PERMIT, CAP],
    ["# comment", PREAUTH, AUTHFAIL, unix(1, " nullok"), DENY, PERMIT, CAP],
    ["# comment", PREAUTH, unix(2, " nullok"), AUTHFAIL, DENY, PERMIT, CAP],
    ["# comment", PREAUTH, unix(1), AUTHFAIL, DENY, PERMIT, CAP],
    FIXED,
], ids=["stock", "broken-by-old-script", "fixed-by-hand", "moved-but-not-renumbered", "already-fixed"])
def test_every_starting_point_ends_in_the_correct_order(tmp_path, before):
    code, path = configure(tmp_path, before)

    assert code == 0
    assert path.read_text().splitlines() == FIXED


def test_original_is_backed_up_and_a_rerun_changes_nothing(tmp_path):
    stock = ["# comment", unix(1, " nullok"), DENY, PERMIT, CAP]
    _, path = configure(tmp_path, stock)
    backup = tmp_path / "common-auth.pre-faillock"

    code, path = configure(tmp_path, path.read_text().splitlines())

    assert code == 0
    assert path.read_text().splitlines() == FIXED
    assert backup.read_text().splitlines() == stock


@pytest.mark.parametrize("before", [
    [unix(2), "auth [success=1 default=ignore] pam_sss.so use_first_pass", DENY, PERMIT],
    [DENY, PERMIT],
    ["auth required pam_unix.so", DENY, PERMIT],
    [unix(1)],
], ids=["extra-module", "no-pam-unix", "no-success-jump", "no-pam-deny"])
def test_unknown_layout_is_left_untouched(tmp_path, before):
    code, path = configure(tmp_path, before)

    assert code != 0
    assert path.read_text().splitlines() == before

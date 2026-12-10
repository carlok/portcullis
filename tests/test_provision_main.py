"""
End-to-end behaviour of provision.main() with Hetzner and SSH faked:
which key file is written, when resources are rolled back, and what
the exit code says.
"""
import signal
from unittest.mock import MagicMock

import pytest

import provision


@pytest.fixture
def world(monkeypatch, tmp_path):
    """Fake everything outside main(). world.verify is verify.sh's exit status."""
    monkeypatch.setattr(provision, "load_dotenv", lambda *a, **k: False)
    monkeypatch.setattr(provision, "validate_config", lambda _env: [])
    monkeypatch.setenv("HCLOUD_TOKEN", "x" * 64)
    monkeypatch.setenv("SERVER_NAME", "node")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.setattr(provision, "KEY_DIR", str(tmp_path))
    monkeypatch.setattr(provision, "generate_ssh_keypair", lambda: ("PRIVATE", "ssh-rsa AAA"))

    fake = MagicMock()
    fake.keys = tmp_path
    fake.verify = 0
    fake.interrupt_at = None

    monkeypatch.setattr(provision, "Client", lambda token: fake.client)
    ssh = MagicMock()
    stdout = MagicMock()
    stdout.read.return_value = b""
    stdout.channel.recv_exit_status.return_value = 0
    ssh.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    monkeypatch.setattr(provision, "wait_for_ssh", lambda *a, **k: ssh)
    monkeypatch.setattr(provision, "upload_string", MagicMock())
    monkeypatch.setattr(provision, "lockdown_firewall", MagicMock())

    def run_script(_ssh, script, **_kwargs):
        if script == fake.interrupt_at:
            raise KeyboardInterrupt
        return fake.verify if script == "verify.sh" else 0

    monkeypatch.setattr(provision, "execute_remote_script", run_script)
    # Do not touch the real handlers of the test process.
    monkeypatch.setattr(provision.signal, "signal", fake.signal)
    return fake


def test_each_run_writes_its_own_key_and_keeps_the_previous_one(world):
    old = world.keys / "id_rsa"
    old.write_text("KEY OF AN OLDER VM")

    provision.main()
    provision.main()

    assert old.read_text() == "KEY OF AN OLDER VM"
    assert len(list(world.keys.glob("node-*.key"))) == 2


def test_hetzner_resources_are_named_after_the_server(world):
    provision.main()

    server_name = world.client.servers.create.call_args.kwargs["name"]
    assert world.client.ssh_keys.create.call_args.kwargs["name"] == f"prov-key-{server_name}"
    assert world.client.firewalls.create.call_args.kwargs["name"] == f"fw-{server_name}"


@pytest.mark.parametrize("script", ["harden-phase1.sh", "harden-phase2.sh", "verify.sh"])
def test_ctrl_c_rolls_back(world, script):
    world.interrupt_at = script

    with pytest.raises(SystemExit) as exit_info:
        provision.main()

    assert exit_info.value.code == 1
    world.client.servers.delete.assert_called_once()
    world.client.firewalls.delete.assert_called_once()


def test_terminal_close_and_stop_signals_become_interrupts(world):
    provision.main()

    handlers = {c.args[0]: c.args[1] for c in world.signal.call_args_list}
    for signum in (signal.SIGTERM, signal.SIGHUP):
        with pytest.raises(KeyboardInterrupt):
            handlers[signum](signum, None)


@pytest.mark.parametrize("status, message", [
    (3, "3 failed check(s)"),
    (-1, "did not finish"),
])
def test_unhealthy_server_is_kept_but_not_reported_as_success(world, caplog, status, message):
    world.verify = status

    with caplog.at_level("INFO"), pytest.raises(SystemExit) as exit_info:
        provision.main()

    assert exit_info.value.code == 2
    assert message in caplog.text
    assert "All health checks passed" not in caplog.text
    assert "PROVISIONING COMPLETE" not in caplog.text
    world.client.servers.delete.assert_not_called()


def test_failing_to_remove_the_temporary_key_does_not_destroy_the_server(world):
    world.client.ssh_keys.delete.side_effect = RuntimeError("not found")

    provision.main()

    world.client.servers.delete.assert_not_called()

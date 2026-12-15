import sys

import pytest

from agent_firewall.checks.verdict import Decision, Verdict
from agent_firewall.config import ConfigError, client_tokens, load, settings


def write(tmp_path, text, policy=True):
    path = tmp_path / "firewall.toml"
    if policy:
        (tmp_path / "policy.toml").write_text('[tools."files__*"]\n')
        text = 'policy = "policy.toml"\n' + text
    path.write_text(text)
    return path


def test_loads_servers_with_the_firewalls_python(tmp_path):
    path = write(
        tmp_path,
        """
[servers.files]
command = "python"
args = ["-m", "agent_firewall.tools", "files", "--root", "shared"]

[servers.other]
command = "/usr/bin/other-server"
env = { LANG = "C.UTF-8" }
""",
    )
    files, other = load(path).upstreams
    assert files.name == "files" and files.target.command == sys.executable
    assert files.target.args[-1] == "shared"
    assert files.target.cwd == tmp_path.resolve()
    assert files.target.env is None
    assert other.target.command == "/usr/bin/other-server"
    assert other.target.env == {"LANG": "C.UTF-8"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("servers = {}", "at least 1"),
        ('[servers.Files]\ncommand = "x"', "lower-case"),
        ('[servers.a__b]\ncommand = "x"', "lower-case"),
        ("[servers.files]\nargs = []", "either a command or a url"),
        ('[servers.files]\ncommand = "x"\nshell = true', "not permitted"),
        ('[servers.files]\ncommand = ""', "at least 1"),
        ("[servers.files\ncommand = 1", "isn't valid TOML"),
        ('typo = 1\n[servers.files]\ncommand = "x"', "not permitted"),
    ],
)
def test_bad_configs_say_what_is_wrong(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load(write(tmp_path, text))


def test_a_missing_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="can't read"):
        load(tmp_path / "nope.toml")


def test_a_policy_file_is_required(tmp_path):
    with pytest.raises(ConfigError, match="policy"):
        load(write(tmp_path, '[servers.files]\ncommand = "x"', policy=False))


def test_a_bad_policy_file_is_a_config_error(tmp_path):
    path = write(tmp_path, '[servers.files]\ncommand = "x"')
    (tmp_path / "policy.toml").write_text('[tools."nope"]\n')
    with pytest.raises(ConfigError, match="neither"):
        load(path)


def test_at_most_twenty_servers(tmp_path):
    text = "\n".join(f'[servers.s{i}]\ncommand = "x"' for i in range(21))
    with pytest.raises(ConfigError):
        load(write(tmp_path, text))


def test_pins_live_next_to_the_config(tmp_path):
    setup = load(write(tmp_path, 'pins = "state/pins.json"\n[servers.files]\ncommand = "x"'))
    assert setup.gate.pins.path == tmp_path.resolve() / "state" / "pins.json"
    assert load(write(tmp_path, '[servers.files]\ncommand = "x"')).gate.pins.path is None


def test_an_injection_model_loads_only_with_the_right_pin(tmp_path):
    from test_checks_injection_model import export, fit

    pin = export(fit(), tmp_path / "model")
    section = f'[injection_model]\npath = "model"\nmanifest_sha256 = "{pin}"\n'
    setup = load(write(tmp_path, section + '[servers.files]\ncommand = "x"'))
    assert setup.model is not None and 0 < setup.model.threshold <= 1
    wrong = section.replace(pin, "0" * 64)
    with pytest.raises(ConfigError, match="injection model"):
        load(write(tmp_path, wrong + '[servers.files]\ncommand = "x"'))
    with pytest.raises(ConfigError):
        load(write(tmp_path, section.replace(pin, "short") + '[servers.files]\ncommand = "x"'))


def test_no_model_configured_means_rules_only(tmp_path):
    assert load(write(tmp_path, '[servers.files]\ncommand = "x"')).model is None


SERVER = '[servers.files]\ncommand = "python"\nargs = ["-m", "agent_firewall.tools", "files"]\n'


def test_an_audit_log_is_opened_next_to_the_config(tmp_path):
    setup = load(write(tmp_path, 'audit_log = "logs/audit.jsonl"\n' + SERVER))
    assert setup.audit is not None and setup.audit.path == tmp_path / "logs" / "audit.jsonl"
    assert load(write(tmp_path, SERVER)).audit is None


def test_a_broken_audit_log_stops_the_firewall_from_starting(tmp_path):
    (tmp_path / "audit.jsonl").write_text('{"not": "a chain line"}\n')
    with pytest.raises(ConfigError, match="audit log"):
        load(write(tmp_path, 'audit_log = "audit.jsonl"\n' + SERVER))


def test_approvals_are_set_up_from_the_config(tmp_path):
    setup = load(
        write(tmp_path, '[approvals]\nfolder = "approvals"\ntimeout_seconds = 30\n' + SERVER)
    )
    assert setup.approvals is not None and setup.approvals.timeout == 30
    assert setup.approvals.pending == tmp_path / "approvals" / "pending"


@pytest.mark.parametrize("timeout", ["0", "-5", "100000"])
def test_approval_timeouts_must_be_sensible(tmp_path, timeout):
    with pytest.raises(ConfigError):
        load(write(tmp_path, f'[approvals]\nfolder = "a"\ntimeout_seconds = {timeout}\n' + SERVER))


def test_the_audit_head_is_kept_in_its_own_file(tmp_path):
    setup = load(write(tmp_path, 'audit_log = "audit.jsonl"\naudit_head = "safe/head"\n' + SERVER))
    assert setup.audit.head_file == tmp_path / "safe" / "head"
    assert (tmp_path / "safe" / "head").read_text().strip() == setup.audit.head


@pytest.mark.parametrize(
    ("lines", "why"),
    [
        ('audit_head = "head"\n', "needs audit_log"),
        ('audit_log = "a.jsonl"\naudit_head = "a.jsonl"\n', "different file"),
    ],
)
def test_an_audit_head_needs_its_own_log(tmp_path, lines, why):
    with pytest.raises(ConfigError, match=why):
        load(write(tmp_path, lines + SERVER))


def test_a_log_that_lost_its_saved_head_stops_the_firewall(tmp_path):
    text = 'audit_log = "audit.jsonl"\naudit_head = "audit.head"\n' + SERVER
    setup = load(write(tmp_path, text))
    setup.audit.record("call", "files__read_file", Decision(Verdict.ALLOW, "OK", "ok"))
    (tmp_path / "audit.jsonl").write_text("")
    with pytest.raises(ConfigError, match="doesn't hold the head"):
        load(write(tmp_path, text))


CLIENTS = """
[servers.files]
command = "x"

[clients.ide]
token_env = "FW_TEST_IDE"

[clients.cli]
token_env = "FW_TEST_CLI"
"""


def test_each_client_gets_its_token_from_its_own_variable(tmp_path, monkeypatch):
    monkeypatch.setenv("FW_TEST_IDE", "i" * 32)
    monkeypatch.setenv("FW_TEST_CLI", "c" * 40)
    tokens = client_tokens(settings(write(tmp_path, CLIENTS))[0].clients)
    assert tokens == {"ide": "i" * 32, "cli": "c" * 40}


def test_client_tokens_arent_needed_to_run_over_stdio(tmp_path, monkeypatch):
    monkeypatch.delenv("FW_TEST_IDE", raising=False)
    monkeypatch.delenv("FW_TEST_CLI", raising=False)
    assert load(write(tmp_path, CLIENTS)).upstreams


def test_no_clients_means_none(tmp_path):
    config = settings(write(tmp_path, '[servers.files]\ncommand = "x"'))[0]
    assert client_tokens(config.clients) == {}


@pytest.mark.parametrize(
    ("ide", "cli", "message"),
    [
        (None, "c" * 32, "FW_TEST_IDE isn't set"),
        ("", "c" * 32, "FW_TEST_IDE isn't set"),
        ("password", "c" * 32, "at least 32"),
        ("s" * 32, "s" * 32, "same token"),
    ],
)
def test_client_tokens_must_be_set_long_and_different(tmp_path, monkeypatch, ide, cli, message):
    monkeypatch.delenv("FW_TEST_IDE", raising=False)
    if ide is not None:
        monkeypatch.setenv("FW_TEST_IDE", ide)
    monkeypatch.setenv("FW_TEST_CLI", cli)
    with pytest.raises(ConfigError, match=message):
        client_tokens(settings(write(tmp_path, CLIENTS))[0].clients)


@pytest.mark.parametrize(
    ("clients", "message"),
    [
        ('[clients.IDE]\ntoken_env = "A"', "lower-case"),
        ('[clients."my ide"]\ntoken_env = "A"', "lower-case"),
        (f'[clients.{"a" * 33}]\ntoken_env = "A"', "lower-case"),
        ('[clients.a]\ntoken_env = "A"\n[clients.b]\ntoken_env = "A"', "share a token_env"),
        ('[clients.a]\ntoken_env = "not a name"', "pattern"),
        ("[clients.a]", "Field required"),
        ('[clients.a]\ntoken_env = "A"\ntoken = "x"', "not permitted"),
        ("".join(f'[clients.c{i}]\ntoken_env = "T{i}"\n' for i in range(17)), "at most 16"),
    ],
)
def test_bad_client_entries_say_what_is_wrong(tmp_path, clients, message):
    with pytest.raises(ConfigError, match=message):
        load(write(tmp_path, '[servers.files]\ncommand = "x"\n' + clients))

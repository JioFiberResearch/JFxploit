from typer.testing import CliRunner

from jfxploit.cli import app
from jfxploit.exploits import registry
from jfxploit.exploits import f01_wget_askpass


def test_f01_is_registered_and_auto_selected():
    assert registry.get("f01") is f01_wget_askpass
    assert registry._AUTO_ORDER == ["f01"]


def test_exploits_command_lists_f01():
    result = CliRunner().invoke(app, ["exploits"])
    assert result.exit_code == 0
    assert "f01" in result.stdout


def test_only_f01_remains_enabled():
    assert set(registry.all_exploits()) == {"f01"}


def test_cli_failure_exits_nonzero_and_keeps_the_cause():
    result = CliRunner().invoke(
        app,
        ["run", "192.0.2.1", "--helper-path", "relative-helper",
         "--action", "custom", "--cmd", "echo inert"],
    )
    assert result.exit_code == 1
    assert "helper_path must be" in result.output

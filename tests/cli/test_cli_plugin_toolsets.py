"""CLI validation must discover plugin toolsets before classifying them."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


_PLUGIN_INIT = '''
def register(ctx):
    ctx.register_tool(
        name="fixture_plugin_read",
        toolset="fixture_plugin",
        schema={
            "type": "function",
            "function": {
                "name": "fixture_plugin_read",
                "description": "Read-only fixture tool.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        handler=lambda args: {"ok": True},
    )
'''

_PLUGIN_MANIFEST = '''
name: fixture-plugin
version: "0.1.0"
description: CLI plugin-toolset validation fixture
kind: standalone
provides_tools:
  - fixture_plugin_read
'''

_CONSTRUCTOR_PROBE = '''
from cli import HermesCLI
from tools.registry import registry

HermesCLI(
    model="fixture-model",
    toolsets=["fixture_plugin"],
    provider="openrouter",
    api_key="dummy",
    base_url="https://example.invalid/v1",
    compact=True,
)
entry = registry.get_entry("fixture_plugin_read")
print("REGISTERED=" + str(entry is not None))
'''


def _seed_plugin(home: Path, *, enabled: bool) -> None:
    plugin = home / "plugins" / "fixture-plugin"
    plugin.mkdir(parents=True)
    (plugin / "plugin.yaml").write_text(_PLUGIN_MANIFEST, encoding="utf-8")
    (plugin / "__init__.py").write_text(_PLUGIN_INIT, encoding="utf-8")
    enabled_yaml = "\n    - fixture-plugin" if enabled else " []"
    (home / "config.yaml").write_text(
        "plugins:\n  enabled:" + enabled_yaml + "\n",
        encoding="utf-8",
    )


def _run_probe(repo: Path, home: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HERMES_HOME"] = str(home)
    return subprocess.run(
        [sys.executable, "-c", _CONSTRUCTOR_PROBE],
        cwd=repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )


def test_enabled_plugin_toolset_is_known_before_cli_validation(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    home = tmp_path / "enabled-home"
    _seed_plugin(home, enabled=True)

    result = _run_probe(repo, home)

    assert result.returncode == 0, result.stderr
    assert "Unknown toolsets: fixture_plugin" not in result.stdout
    assert "REGISTERED=True" in result.stdout


def test_disabled_plugin_toolset_remains_unknown_and_unregistered(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    home = tmp_path / "disabled-home"
    _seed_plugin(home, enabled=False)

    result = _run_probe(repo, home)

    assert result.returncode == 0, result.stderr
    assert "Unknown toolsets: fixture_plugin" in result.stdout
    assert "REGISTERED=False" in result.stdout
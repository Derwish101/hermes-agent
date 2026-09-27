from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest


@pytest.fixture
def gate_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    hermes_home = tmp_path / "hermes-home"
    (hermes_home / "scripts").mkdir(parents=True)
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "mode": "enforce",
                "permit_ttl_seconds": 300,
                "no_agent_script_allowlist_sha256": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    monkeypatch.setenv("HERMES_ACTION_GATE_POLICY", str(policy_path))
    monkeypatch.setenv("HERMES_ACTION_GATE_DB", str(tmp_path / "permits.sqlite3"))
    monkeypatch.setenv("HERMES_ACTION_GATE_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("HERMES_ACTION_GATE_MODE", "enforce")
    import tools.recipient_action_gate as gate

    return importlib.reload(gate)


def test_scheduler_threads_no_agent_gate_env_into_script_runner(gate_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from cron import scheduler

    script = tmp_path / "watch.py"
    script.write_text("print('watch')\n", encoding="utf-8")
    policy = {
        "mode": "enforce",
        "permit_ttl_seconds": 300,
        "no_agent_script_allowlist_sha256": [
            {
                "sha256": gate_env.script_sha256(script),
                "gws_writes": [
                    {
                        "wrapper_name": "gws-private",
                        "argv_prefix": ["drive", "upload"],
                        "required_flags": {
                            "--parent": "folder-1",
                            "--folder": "Archive",
                            "--upload-root": str(tmp_path),
                            "--mime-type": "text/plain",
                        },
                        "upload_root": str(tmp_path),
                        "mime_types": ["text/plain"],
                        "max_writes_per_run": 1,
                    }
                ],
            }
        ],
    }
    Path(gate_env._policy_path()).write_text(json.dumps(policy), encoding="utf-8")

    captured = {}

    def fake_runner(job, script_path, workdir=None, cancel_event=None, extra_env=None):
        captured["job"] = job
        captured["script_path"] = script_path
        captured["workdir"] = workdir
        captured["extra_env"] = dict(extra_env or {})
        return True, "wakeAgent: true\n"

    monkeypatch.setattr(scheduler, "_run_job_script_with_claim_heartbeat", fake_runner)
    result = scheduler._run_no_agent_job({"script": str(script)}, "job-1", "watcher", cancel_event=None)

    assert captured["script_path"] == str(script)
    assert gate_env._NO_AGENT_RUN_ENV in captured["extra_env"]
    assert captured["extra_env"][gate_env._NO_AGENT_RUN_ENV]
    assert result[0] is True
    assert "silent" not in result[1].lower()

from __future__ import annotations

import json
from pathlib import Path

from cron import scheduler


def test_no_agent_recipient_write_script_is_blocked_before_execution(
    tmp_path: Path, monkeypatch,
) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"mode": "enforce"}))
    monkeypatch.setenv("HERMES_ACTION_GATE_POLICY", str(policy))
    monkeypatch.setenv("HERMES_ACTION_GATE_MODE", "enforce")
    monkeypatch.setenv("HERMES_ACTION_GATE_DB", str(tmp_path / "permits.sqlite3"))
    monkeypatch.setenv("HERMES_ACTION_GATE_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))

    marker = tmp_path / "executed.txt"
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    script = scripts_dir / "dangerous.py"
    script.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('executed')\n"
        "sendUpdates = 'all'\n"
        "print('should never run')\n"
    )
    job = {
        "id": "gate-test",
        "name": "gate test",
        "no_agent": True,
        "script": str(script),
    }

    success, _doc, final_response, error = scheduler.run_job(job)

    assert success is False
    assert error and "blocked" in error
    assert "script failed" in final_response.lower() or "blocked" in final_response.lower()
    assert marker.exists() is False

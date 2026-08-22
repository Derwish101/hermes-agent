from __future__ import annotations

import json
from pathlib import Path

from cron import scheduler
from tools import recipient_action_gate as gate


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


def test_no_agent_allowlisted_script_can_write_then_blocks_on_dependency_drift(
    tmp_path: Path, monkeypatch,
) -> None:
    policy = tmp_path / "policy.json"
    monkeypatch.setenv("HERMES_ACTION_GATE_POLICY", str(policy))
    monkeypatch.setenv("HERMES_ACTION_GATE_MODE", "enforce")
    monkeypatch.setenv("HERMES_ACTION_GATE_DB", str(tmp_path / "permits.sqlite3"))
    monkeypatch.setenv("HERMES_ACTION_GATE_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))

    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source = archive_root / "2026-08-22_01234567-89ab-cdef-0123-456789abcdef.md"
    source.write_text("hello")
    child = scripts_dir / "child_archiver.py"
    child.write_text("print('child v1')\n")
    marker = tmp_path / "wrote.txt"
    script = scripts_dir / "vapi_archive.py"
    script.write_text(
        "import json\n"
        "import sys\n"
        f"sys.path.insert(0, {str(Path(__file__).parents[2])!r})\n"
        "from pathlib import Path\n"
        "from tools import recipient_action_gate as gate\n"
        f"source = Path({str(source)!r})\n"
        f"marker = Path({str(marker)!r})\n"
        "metadata = {'name': source.name, 'parents': ['folder-1'], 'mimeType': 'text/markdown'}\n"
        "reason = gate.enforce_gws_wrapper(\n"
        "    'gws-private',\n"
        "    [\n"
        "        'drive', 'files', 'create',\n"
        "        '--json', json.dumps(metadata, separators=(',', ':')),\n"
        "        '--upload', str(source),\n"
        "        '--upload-content-type', 'text/markdown',\n"
        "        '--format', 'json',\n"
        "    ],\n"
        ")\n"
        "if reason:\n"
        "    raise SystemExit(reason)\n"
        "marker.write_text('ok')\n"
    )
    script_hash = gate.script_sha256(script)
    child_hash = gate.script_sha256(child)
    policy.write_text(
        json.dumps(
            {
                "mode": "enforce",
                "permit_ttl_seconds": 300,
                "require_user_task": True,
                "no_agent_script_allowlist_sha256": [
                    {
                        "sha256": script_hash,
                        "required_files_sha256": [{"path": str(child), "sha256": child_hash}],
                        "gws_writes": [
                            {
                                "wrapper_name": "gws-private",
                                "argv_prefix": ["drive", "files", "create"],
                                "required_flags": {"--format": "json"},
                                "drive_parent_id": "folder-1",
                                "upload_root": str(archive_root),
                                "mime_types": ["text/markdown"],
                                "filename_regex": r"\d{4}-\d{2}-\d{2}_[0-9a-f-]{36}\.md",
                                "max_upload_bytes": 64,
                                "max_writes_per_run": 1,
                            }
                        ],
                    }
                ],
            }
        )
    )

    job = {
        "id": "gate-allowlisted",
        "name": "gate allowlisted",
        "no_agent": True,
        "script": "vapi_archive.py",
    }

    success, doc, final_response, error = scheduler.run_job(job)
    assert success is True, (doc, final_response, error)
    assert marker.exists()
    assert error is None

    child.write_text("print('child v2')\n")
    marker.unlink()
    success, doc, final_response, error = scheduler.run_job(job)
    assert success is False
    assert error and "dependency hash mismatch" in error
    assert marker.exists() is False

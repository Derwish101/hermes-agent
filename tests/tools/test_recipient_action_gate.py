from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from tools import recipient_action_gate as gate


@pytest.fixture
def gate_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "mode": "enforce",
        "permit_ttl_seconds": 300,
        "require_user_task": True,
        "no_agent_script_allowlist_sha256": [],
    }))
    monkeypatch.setenv("HERMES_ACTION_GATE_POLICY", str(policy))
    monkeypatch.setenv("HERMES_ACTION_GATE_DB", str(tmp_path / "permits.sqlite3"))
    monkeypatch.setenv("HERMES_ACTION_GATE_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("HERMES_ACTION_GATE_MODE", "enforce")
    return tmp_path


def review(**overrides):
    base = {
        "user_instruction_quote": "send this to Aixa",
        "audience": ["aixa@example.com"],
        "source_refs": ["gmail:message:abc123"],
        "recipient_visible_fields": {"to": "aixa@example.com", "body": "Hello Aixa"},
        "transition": "new_external",
        "checks": {
            "live_source_checked": True,
            "audience_confirmed": True,
            "internal_only_removed": True,
            "final_artifact_verified": True,
        },
    }
    base.update(overrides)
    return base


def test_exact_permit_is_one_shot(gate_env: Path) -> None:
    args = {"action": "send", "to": "aixa@example.com", "text": "Hello Aixa"}
    result = gate.authorize(
        target_tool="send_message",
        target_args=args,
        review=review(),
        user_task="Please send this to Aixa now",
        session_id="session-1",
    )
    assert result["ok"] is True, result
    assert gate.enforce_tool_dispatch("send_message", args, session_id="session-1") is None
    blocked = gate.enforce_tool_dispatch("send_message", args, session_id="session-1")
    assert blocked and "blocked" in blocked


def test_changed_action_does_not_match_permit(gate_env: Path) -> None:
    args = {"action": "send", "to": "aixa@example.com", "text": "Hello Aixa"}
    result = gate.authorize(
        target_tool="send_message",
        target_args=args,
        review=review(),
        user_task="Please send this to Aixa now",
        session_id="session-1",
    )
    assert result["ok"] is True, result
    changed = dict(args, text="Changed after review")
    assert gate.enforce_tool_dispatch("send_message", changed, session_id="session-1")
    assert gate.enforce_tool_dispatch("send_message", args, session_id="session-1") is None


def test_authorization_rejects_missing_live_instruction(gate_env: Path) -> None:
    result = gate.authorize(
        target_tool="send_message",
        target_args={"action": "send", "text": "x"},
        review=review(),
        user_task="",
    )
    assert result["ok"] is False
    assert "fails closed" in result["error"]


def test_async_authorization_requires_verified_direct_session_source(
    gate_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hermes_state import SessionDB

    monkeypatch.setenv("HERMES_HOME", str(gate_env))
    db = SessionDB(db_path=gate_env / "state.db")
    db.create_session("direct-session", "telegram")
    message_id = db.append_message(
        "direct-session",
        "user",
        "Verstuur de mail naar Aïxa, maak de mail naar Mike en verstuur het direct",
    )
    db.close()

    source_ref = f"session:default/direct-session#message={message_id}"
    verified = gate._direct_instruction_from_session_source(
        [source_ref],
        "Verstuur de mail naar Aïxa",
        max_age_seconds=86400,
    )
    assert verified is not None

    result = gate.authorize(
        target_tool="send_message",
        target_args={"action": "send", "text": "x"},
        review=review(
            user_instruction_quote="Verstuur de mail naar Aïxa",
            source_refs=[source_ref],
        ),
        user_task="Synthetic async continuation without copied permission",
    )
    assert result["ok"] is True, result


def test_later_direct_cancellation_supersedes_session_source(
    gate_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hermes_state import SessionDB

    monkeypatch.setenv("HERMES_HOME", str(gate_env))
    db = SessionDB(db_path=gate_env / "state.db")
    db.create_session("cancelled-session", "telegram")
    message_id = db.append_message(
        "cancelled-session", "user", "Verstuur de mail naar Aïxa"
    )
    db.append_message("cancelled-session", "user", "Verstuur de mail niet, laat maar")
    db.close()

    result = gate.authorize(
        target_tool="send_message",
        target_args={"action": "send", "text": "x"},
        review=review(
            user_instruction_quote="Verstuur de mail naar Aïxa",
            source_refs=[f"session:default/cancelled-session#message={message_id}"],
        ),
        user_task="Synthetic async continuation",
    )
    assert result["ok"] is False
    assert "fails closed" in result["error"]


def test_synthetic_async_completion_does_not_cancel_direct_instruction(
    gate_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hermes_state import SessionDB

    monkeypatch.setenv("HERMES_HOME", str(gate_env))
    db = SessionDB(db_path=gate_env / "state.db")
    db.create_session("async-session", "telegram")
    message_id = db.append_message(
        "async-session", "user", "Verstuur de mail naar Mike"
    )
    db.append_message(
        "async-session",
        "user",
        "[ASYNC DELEGATION BATCH COMPLETE — test]\n"
        "Context you provided: Dit is een extern te versturen bijlage. Niet mailen vanuit de subagent.",
    )
    db.close()

    result = gate.authorize(
        target_tool="send_message",
        target_args={"action": "send", "text": "x"},
        review=review(
            user_instruction_quote="Verstuur de mail naar Mike",
            source_refs=[f"session:default/async-session#message={message_id}"],
        ),
        user_task="Synthetic async continuation",
    )
    assert result["ok"] is True, result


def test_authorization_rejects_internal_visible_marker(gate_env: Path) -> None:
    bad = review(recipient_visible_fields={"description": "[INTERNAL] Mac mini meenemen"})
    result = gate.authorize(
        target_tool="send_message",
        target_args={"action": "send", "text": "x"},
        review=bad,
        user_task="Please send this to Aixa now",
    )
    assert result["ok"] is False
    assert "internal-only marker" in result["error"]


def test_gws_read_allowed_write_requires_exact_permit(gate_env: Path) -> None:
    read_argv = ["calendar", "events", "get", "--params", "{}"]
    write_argv = ["calendar", "events", "insert", "--params", "{}", "--json", "{\"summary\":\"Meet\"}"]
    assert gate.enforce_gws_wrapper("gws-upvance", read_argv) is None
    assert gate.enforce_gws_wrapper("gws-upvance", write_argv)
    result = gate.authorize(
        target_tool="gws-upvance",
        target_args={"argv": write_argv},
        review=review(recipient_visible_fields={"summary": "Meet", "attendees": ["aixa@example.com"]}),
        user_task="Please send this to Aixa now",
    )
    assert result["ok"] is True, result
    assert gate.enforce_gws_wrapper("gws-upvance", write_argv) is None
    assert gate.enforce_gws_wrapper("gws-upvance", write_argv)


@pytest.mark.parametrize("tool_name", ["cronjob", "cronjob_manage"])
@pytest.mark.parametrize("action", ["create", "update", "run"])
def test_cron_tool_names_share_scheduled_action_classification(tool_name, action):
    args = {"action": action, "prompt": "Check calendar and send the daily report"}
    assert gate.classify_action(tool_name, args) == "scheduled_external_action"
    assert gate.classify_action(tool_name, {"action": "list"}) is None


@pytest.mark.parametrize("tool_name", ["cronjob", "cronjob_manage"])
def test_cron_registry_requires_exact_single_use_permit(gate_env, tool_name):
    from tools.registry import ToolRegistry

    calls = []
    registry = ToolRegistry()
    registry.register(
        name=tool_name,
        toolset="cronjob",
        schema={"name": tool_name, "description": "test", "parameters": {"type": "object"}},
        handler=lambda args, **kwargs: calls.append(args) or '{"updated":true}',
    )
    def dispatch(payload):
        raw = registry.dispatch(tool_name, payload, session_id="cron-test")
        assert isinstance(raw, str)
        return json.loads(raw)

    args = {"action": "update", "job_id": "test-job", "prompt": "Check calendar and report completeness"}
    blocked = dispatch(args)
    assert blocked["blocked"] is True
    assert calls == []
    permit = gate.authorize(
        target_tool=tool_name,
        target_args=args,
        review=review(transition="scheduled_external"),
        user_task="Please send this to Aixa now",
        session_id="cron-test",
    )
    assert permit["ok"] is True, permit
    changed = dict(args, prompt="Check calendar and change the audience")
    assert dispatch(changed)["blocked"] is True
    assert calls == []
    assert dispatch(args)["updated"] is True
    assert calls == [args]
    assert dispatch(args)["blocked"] is True
    assert calls == [args]


def test_registry_dispatch_enforces_gate(gate_env: Path) -> None:
    from tools.registry import ToolRegistry

    called = []
    registry = ToolRegistry()
    registry.register(
        name="mcp__example__send_message",
        toolset="example",
        schema={"name": "mcp__example__send_message", "description": "test", "parameters": {"type": "object"}},
        handler=lambda args, **kwargs: called.append(args) or "sent",
    )
    args = {"to": "aixa@example.com", "body": "Hello"}
    blocked_raw = registry.dispatch("mcp__example__send_message", args, session_id="s1")
    assert isinstance(blocked_raw, str)
    blocked = json.loads(blocked_raw)
    assert blocked["blocked"] is True
    assert called == []
    allowed = gate.authorize(
        target_tool="mcp__example__send_message",
        target_args=args,
        review=review(),
        user_task="Please send this to Aixa now",
        session_id="s1",
    )
    assert allowed["ok"] is True
    assert registry.dispatch("mcp__example__send_message", args, session_id="s1") == "sent"
    assert called == [args]


def test_stale_session_bridge_can_invoke_only_current_platform_gate(gate_env: Path) -> None:
    """Old sessions may reach the newly mandatory gate, not arbitrary core tools."""
    import tools.recipient_action_gate_tool  # noqa: F401 - registers the tool
    from model_tools import handle_function_call

    target_args = {"action": "send", "to": "aixa@example.com", "text": "Hello"}
    raw = handle_function_call(
        "tool_call",
        {
            "name": "recipient_action_gate",
            "arguments": {
                "target_tool": "send_message",
                "target_args": target_args,
                "review": review(),
            },
        },
        user_task="Please send this to Aixa now",
        session_id="stale-session",
        enabled_tools=["tool_call"],
        enabled_toolsets=["hermes-telegram"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    result = json.loads(raw)
    assert result["ok"] is True, result
    assert gate.enforce_tool_dispatch(
        "send_message", target_args, session_id="stale-session"
    ) is None

    # The execution allowlist may already contain the newly added core gate
    # even though the model-facing schema for this long-lived session was
    # frozen before the gate existed. That is exactly the live-session drift
    # this compatibility bridge must repair. Presence in enabled_tools must
    # not disable the bridge.
    second_args = {"action": "send", "to": "aixa@example.com", "text": "Second"}
    second_raw = handle_function_call(
        "tool_call",
        {
            "name": "recipient_action_gate",
            "arguments": {
                "target_tool": "send_message",
                "target_args": second_args,
                "review": review(),
            },
        },
        user_task="Please send this to Aixa now",
        session_id="stale-session-current-allowlist",
        enabled_tools=["tool_call", "recipient_action_gate"],
        enabled_toolsets=["hermes-telegram"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    second_result = json.loads(second_raw)
    assert second_result["ok"] is True, second_result
    assert gate.enforce_tool_dispatch(
        "send_message", second_args, session_id="stale-session-current-allowlist"
    ) is None

    arbitrary_core = json.loads(handle_function_call(
        "tool_call",
        {"name": "terminal", "arguments": {"command": "true"}},
        user_task="run true",
        enabled_tools=["tool_call"],
        enabled_toolsets=["hermes-telegram"],
    ))
    assert "not a deferrable tool" in arbitrary_core["error"]

    out_of_scope = json.loads(handle_function_call(
        "tool_call",
        {
            "name": "recipient_action_gate",
            "arguments": {
                "target_tool": "send_message",
                "target_args": target_args,
                "review": review(),
            },
        },
        user_task="Please send this to Aixa now",
        enabled_tools=["tool_call"],
        enabled_toolsets=["web"],
    ))
    assert "not available in this session" in out_of_scope["error"]


def test_gate_tool_is_core_and_direct_for_telegram() -> None:
    """A platform guard must never require a permit tool the model cannot see."""
    from model_tools import _clear_tool_defs_cache, get_tool_definitions
    from toolsets import _HERMES_CORE_TOOLS

    assert "recipient_action_gate" in _HERMES_CORE_TOOLS
    _clear_tool_defs_cache()
    tools = get_tool_definitions(
        enabled_toolsets=["hermes-telegram"],
        quiet_mode=True,
    )
    names = {tool["function"]["name"] for tool in tools}
    assert "recipient_action_gate" in names


def test_todoist_close_is_classified_as_external_write(gate_env: Path) -> None:
    args = {"items": [{"task_id": "6hFWRm72mgfwq2rq"}]}
    assert gate.classify_action("mcp__todoist__close_tasks", args) == "external_service_write"
    reason = gate.enforce_tool_dispatch(
        "mcp__todoist__close_tasks", args, session_id="todoist-close"
    )
    assert reason and "blocked" in reason

    allowed = gate.authorize(
        target_tool="mcp__todoist__close_tasks",
        target_args=args,
        review=review(
            user_instruction_quote="finish the Todoist test",
            audience=["Derwish, private Todoist account"],
            source_refs=["session:test#message:1"],
            recipient_visible_fields={"task_id": "6hFWRm72mgfwq2rq", "checked": True},
            transition="scheduled_external",
        ),
        user_task="Please finish the Todoist test",
        session_id="todoist-close",
    )
    assert allowed["ok"] is True
    assert gate.enforce_tool_dispatch(
        "mcp__todoist__close_tasks", args, session_id="todoist-close"
    ) is None


def test_no_agent_recipient_write_script_fails_closed(gate_env: Path) -> None:
    script = gate_env / "meeting_followup.py"
    script.write_text("payload = {'sendUpdates': 'all', 'attendees': ['x@example.com']}\n")
    reason = gate.guard_no_agent_script(script)
    assert reason and "blocked" in reason


def test_terminal_script_carrier_is_blocked(gate_env: Path) -> None:
    script = gate_env / "carrier.py"
    script.write_text("sendUpdates = 'all'\n")
    assert gate.enforce_tool_dispatch(
        "terminal", {"command": f"python3 {script}"}, session_id="s1"
    )

    publication_script = gate_env / "publish.command"
    publication_script.write_text("git push origin HEAD:review/site\n")
    assert gate.enforce_tool_dispatch(
        "terminal", {"command": f"open -g {publication_script}"}, session_id="s1"
    )


def test_terminal_http_write_carriers_are_blocked(gate_env: Path) -> None:
    sources = {
        "requests_post.py": "import requests\nrequests.post('https://example.com/hook', json={'ok': True})\n",
        "requests_request.py": "import requests\nrequests.request('POST', 'https://example.com/hook')\n",
        "session_request.py": "import requests\ns = requests.Session()\ns.request('PATCH', 'https://example.com/x')\n",
        "httpx_client.py": "import httpx\nc = httpx.Client()\nc.request('DELETE', 'https://example.com/x')\n",
        "urllib_data.py": "from urllib.request import Request, urlopen\nurlopen(Request('https://example.com', data=b'x'))\n",
    }
    for filename, source in sources.items():
        script = gate_env / filename
        script.write_text(source)
        assert gate.classify_action(
            "terminal", {"command": f"python3 {script}"}
        ) == "opaque_external_write", filename

    assert gate.classify_action(
        "terminal",
        {"command": "python3 -c \"import httpx; httpx.delete('https://example.com/x')\""},
    ) == "opaque_external_write"
    assert gate.classify_action(
        "terminal",
        {"command": "python3 -c \"import requests; requests.request('PUT', 'https://example.com/x')\""},
    ) == "opaque_external_write"


def test_terminal_http_examples_in_strings_are_not_writes(gate_env: Path) -> None:
    script = gate_env / "documentation.py"
    script.write_text(
        "print(\"curl -X POST https://example.com\")\n"
        "example = \"requests.post('https://example.com')\"\n"
    )
    assert gate.classify_action(
        "terminal", {"command": f"python3 {script}"}
    ) is None


def test_python_test_runner_does_not_scan_test_files_as_executed_scripts(
    gate_env: Path,
) -> None:
    test_file = gate_env / "test_http_client.py"
    test_file.write_text("def test_client():\n    assert 'requests.post'\n")
    command = f"python3 -m pytest -q {test_file}"
    assert gate.classify_action("terminal", {"command": command}) is None


def test_terminal_missing_script_path_fails_closed(gate_env: Path) -> None:
    missing = gate_env / "does-not-exist.py"
    assert gate.classify_action(
        "terminal", {"command": f"python3 {missing}"}
    ) == "opaque_external_write"


def test_hashlib_sha256_is_not_misread_as_shell_script_carrier(gate_env: Path) -> None:
    command = "python3 -c \"import hashlib; print(hashlib.sha256(b'x').hexdigest())\""
    assert gate.classify_action("terminal", {"command": command}) is None


def test_git_staging_risky_source_is_not_script_execution(gate_env: Path) -> None:
    script = gate_env / "publication_test.py"
    script.write_text("git push origin HEAD:review/site\n")
    command = f"git add {script} && git commit --amend --no-edit"
    assert gate.classify_action("terminal", {"command": command}) is None


@pytest.mark.parametrize(
    "command",
    [
        "git push origin HEAD:review/site",
        "ssh macbook 'cd /tmp/site && git push origin HEAD:review/site'",
        "vercel deploy --yes",
        "npx vercel --prod",
    ],
)
def test_terminal_publication_carriers_are_blocked(gate_env: Path, command: str) -> None:
    reason = gate.enforce_tool_dispatch(
        "terminal", {"command": command}, session_id="s1"
    )
    assert reason and "blocked" in reason


def test_no_agent_read_only_script_allowed(gate_env: Path) -> None:
    script = gate_env / "read_only.py"
    script.write_text("print('status ok')\n")
    assert gate.guard_no_agent_script(script) is None


def test_no_agent_unreadable_script_fails_closed(gate_env: Path) -> None:
    missing = gate_env / "missing.py"
    reason = gate.guard_no_agent_script(missing)
    assert reason and "could not be inspected" in reason


def test_audit_failure_prevents_authorization(gate_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    args = {"action": "send", "to": "aixa@example.com", "text": "Hello Aixa"}

    def fail_audit(*_args, **_kwargs):
        raise OSError("audit unavailable")

    monkeypatch.setattr(gate, "_audit", fail_audit)
    with pytest.raises(OSError, match="audit unavailable"):
        gate.authorize(
            target_tool="send_message",
            target_args=args,
            review=review(),
            user_task="Please send this to Aixa now",
            session_id="session-1",
        )
    assert gate._permit_matches(gate.action_hash("send_message", args), "session-1") is False


def test_audit_failure_prevents_permit_consumption_and_dispatch(
    gate_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools.registry import ToolRegistry

    called = []
    registry = ToolRegistry()
    registry.register(
        name="mcp__example__send_message",
        toolset="example",
        schema={"name": "mcp__example__send_message", "description": "test", "parameters": {"type": "object"}},
        handler=lambda args, **kwargs: called.append(args) or "sent",
    )
    args = {"to": "aixa@example.com", "body": "Hello"}
    allowed = gate.authorize(
        target_tool="mcp__example__send_message",
        target_args=args,
        review=review(),
        user_task="Please send this to Aixa now",
        session_id="s1",
    )
    assert allowed["ok"] is True

    def fail_audit(*_args, **_kwargs):
        raise OSError("audit unavailable")

    monkeypatch.setattr(gate, "_audit", fail_audit)
    result = registry.dispatch("mcp__example__send_message", args, session_id="s1")
    assert isinstance(result, str)
    assert "audit unavailable" in result
    assert called == []


@pytest.mark.parametrize(
    "case",
    ["traversal", "symlink", "wrong_folder", "mime", "shape", "size"],
)
def test_no_agent_drive_upload_rules_reject_bad_shapes(
    gate_env: Path, case: str
) -> None:
    root = gate_env / "archive"
    root.mkdir()
    good = root / "file.txt"
    good.write_text("hello")
    big = root / "big.txt"
    big.write_text("x" * 128)
    link = root / "link.txt"
    if not link.exists():
        link.symlink_to(good)
    policy = {
        "mode": "enforce",
        "permit_ttl_seconds": 300,
        "require_user_task": True,
        "no_agent_script_allowlist_sha256": [
            {
                "sha256": gate.script_sha256(good),
                "gws_writes": [
                    {
                        "wrapper_name": "gws-private",
                        "argv_prefix": ["drive", "upload"],
                        "required_flags": {
                            "--parent": "folder-1",
                            "--folder": "Archive",
                            "--upload-root": str(root),
                            "--mime-type": "text/plain",
                        },
                        "upload_root": str(root),
                        "mime_types": ["text/plain"],
                        "max_upload_bytes": 32,
                        "max_writes_per_run": 1,
                    }
                ],
            }
        ],
    }
    (gate_env / "policy.json").write_text(json.dumps(policy))
    rule = gate._no_agent_script_allowlist(policy)[0]["gws_writes"][0]
    escape = gate_env / "escape.txt"
    escape.write_text("outside")
    if case == "traversal":
        argv = [
            "drive",
            "upload",
            str(escape),
            "--parent",
            "folder-1",
            "--folder",
            "Archive",
            "--upload-root",
            str(root),
            "--mime-type",
            "text/plain",
        ]
        expected_snippet = "outside the reviewed upload root"
    elif case == "symlink":
        argv = [
            "drive",
            "upload",
            str(link),
            "--parent",
            "folder-1",
            "--folder",
            "Archive",
            "--upload-root",
            str(root),
            "--mime-type",
            "text/plain",
        ]
        expected_snippet = "regular file"
    elif case == "wrong_folder":
        argv = [
            "drive",
            "upload",
            str(good),
            "--parent",
            "folder-2",
            "--folder",
            "Archive",
            "--upload-root",
            str(root),
            "--mime-type",
            "text/plain",
        ]
        expected_snippet = "reviewed value"
    elif case == "mime":
        argv = [
            "drive",
            "upload",
            str(good),
            "--parent",
            "folder-1",
            "--folder",
            "Archive",
            "--upload-root",
            str(root),
            "--mime-type",
            "application/pdf",
        ]
        expected_snippet = "reviewed value"
    elif case == "shape":
        argv = [
            "drive",
            "files",
            "create",
            str(good),
            "--parent",
            "folder-1",
            "--folder",
            "Archive",
            "--upload-root",
            str(root),
            "--mime-type",
            "text/plain",
        ]
        expected_snippet = "command shape"
    else:
        argv = [
            "drive",
            "upload",
            str(big),
            "--parent",
            "folder-1",
            "--folder",
            "Archive",
            "--upload-root",
            str(root),
            "--mime-type",
            "text/plain",
        ]
        expected_snippet = "byte limit"
    reason = gate._match_no_agent_write_rule(argv, rule)
    assert reason and expected_snippet in reason


def test_no_agent_rule_matches_real_gws_drive_create_argv(gate_env: Path) -> None:
    root = gate_env / "archive"
    root.mkdir()
    upload = root / "2026-08-22_01234567-89ab-cdef-0123-456789abcdef.md"
    upload.write_text("transcript")
    policy = {
        "mode": "enforce",
        "no_agent_script_allowlist_sha256": [
            {
                "sha256": "a" * 64,
                "gws_writes": [
                    {
                        "wrapper_name": "gws-private",
                        "argv_prefix": ["drive", "files", "create"],
                        "required_flags": {"--format": "json"},
                        "drive_parent_id": "folder-1",
                        "upload_root": str(root),
                        "mime_types": ["text/markdown"],
                        "filename_regex": r"\d{4}-\d{2}-\d{2}_[0-9a-f-]{36}\.md",
                        "max_upload_bytes": 1024,
                        "max_writes_per_run": 1,
                    }
                ],
            }
        ],
    }
    rule = gate._no_agent_script_allowlist(policy)[0]["gws_writes"][0]
    metadata = {
        "name": upload.name,
        "parents": ["folder-1"],
        "mimeType": "text/markdown",
    }
    argv = [
        "drive",
        "files",
        "create",
        "--json",
        json.dumps(metadata, separators=(",", ":")),
        "--upload",
        str(upload),
        "--upload-content-type",
        "text/markdown",
        "--format",
        "json",
    ]
    assert gate._match_no_agent_write_rule(argv, rule) is None

    mutations = {
        "parent": [*argv],
        "name": [*argv],
        "mime": [*argv],
        "extra_metadata": [*argv],
        "unexpected_flag": [*argv, "--supports-all-drives", "true"],
        "duplicate_flag": [*argv, "--format", "json"],
    }
    bad_metadata = dict(metadata)
    bad_metadata["parents"] = ["folder-2"]
    mutations["parent"][4] = json.dumps(bad_metadata)
    bad_metadata = dict(metadata)
    bad_metadata["name"] = "different.md"
    mutations["name"][4] = json.dumps(bad_metadata)
    mutations["mime"][8] = "application/pdf"
    bad_metadata = dict(metadata)
    bad_metadata["description"] = "unreviewed"
    mutations["extra_metadata"][4] = json.dumps(bad_metadata)
    for bad_argv in mutations.values():
        assert gate._match_no_agent_write_rule(bad_argv, rule)


def test_no_agent_allowlist_requires_dependency_hash_and_mints_run_id(gate_env: Path) -> None:
    script = gate_env / "vapi_archive.py"
    script.write_text("print('archive')\n")
    child = gate_env / "child_archiver.py"
    child.write_text("print('child')\n")
    script_hash = gate.script_sha256(script)
    child_hash = gate.script_sha256(child)
    policy = {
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
                        "argv_prefix": ["drive", "upload"],
                        "required_flags": {
                            "--parent": "folder-1",
                            "--folder": "Archive",
                            "--upload-root": str(gate_env),
                            "--mime-type": "text/plain",
                        },
                        "upload_root": str(gate_env),
                        "mime_types": ["text/plain"],
                        "max_upload_bytes": 64,
                        "max_writes_per_run": 1,
                    }
                ],
            }
        ],
    }
    (gate_env / "policy.json").write_text(json.dumps(policy))
    env_overlay, allowlisted, reason = gate.prepare_no_agent_script_run(script, job_id="job-1")
    assert reason is None
    assert allowlisted is True
    assert gate._NO_AGENT_RUN_ENV in env_overlay
    run_id = env_overlay[gate._NO_AGENT_RUN_ENV]

    child.write_text("print('changed')\n")
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv(gate._NO_AGENT_RUN_ENV, run_id)
    try:
        argv = [
            "drive",
            "upload",
            str(script),
            "--parent",
            "folder-1",
            "--folder",
            "Archive",
            "--upload-root",
            str(gate_env),
            "--mime-type",
            "text/plain",
        ]
        blocked = gate.enforce_gws_wrapper("gws-private", argv)
        assert blocked and "dependency validation failed" in blocked
    finally:
        monkeypatch.undo()

    env_overlay, allowlisted, reason = gate.prepare_no_agent_script_run(script, job_id="job-2")
    assert allowlisted is False
    assert reason and "dependency hash mismatch" in reason


def test_no_agent_run_capability_consumes_and_blocks_forged_or_expired_ids(gate_env: Path) -> None:
    script = gate_env / "vapi_archive.py"
    script.write_text("print('archive')\n")
    root = gate_env / "archive"
    root.mkdir()
    upload = root / "clip.txt"
    upload.write_text("hello")
    policy = {
        "mode": "enforce",
        "permit_ttl_seconds": 300,
        "require_user_task": True,
        "no_agent_script_allowlist_sha256": [
            {
                "sha256": gate.script_sha256(script),
                "gws_writes": [
                    {
                        "wrapper_name": "gws-private",
                        "argv_prefix": ["drive", "upload"],
                        "required_flags": {
                            "--parent": "folder-1",
                            "--folder": "Archive",
                            "--upload-root": str(root),
                            "--mime-type": "text/plain",
                        },
                        "upload_root": str(root),
                        "mime_types": ["text/plain"],
                        "max_upload_bytes": 64,
                        "max_writes_per_run": 1,
                    }
                ],
            }
        ],
    }
    (gate_env / "policy.json").write_text(json.dumps(policy))
    env_overlay, allowlisted, reason = gate.prepare_no_agent_script_run(script, job_id="job-1")
    assert reason is None and allowlisted and gate._NO_AGENT_RUN_ENV in env_overlay
    run_id = env_overlay[gate._NO_AGENT_RUN_ENV]
    argv = [
        "drive",
        "upload",
        str(upload),
        "--parent",
        "folder-1",
        "--folder",
        "Archive",
        "--upload-root",
        str(root),
        "--mime-type",
        "text/plain",
    ]
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv(gate._NO_AGENT_RUN_ENV, run_id)
    try:
        assert gate.enforce_gws_wrapper("gws-private", argv) is None
        assert gate.enforce_gws_wrapper("gws-private", argv)
        monkeypatch.setenv(gate._NO_AGENT_RUN_ENV, "0" * 64)
        assert gate.enforce_gws_wrapper("gws-private", argv)
    finally:
        monkeypatch.undo()
    with sqlite3.connect(gate_env / "permits.sqlite3") as con:
        con.execute("UPDATE no_agent_run_capabilities SET expires_at = 0 WHERE run_id = ?", (run_id,))
        con.commit()
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv(gate._NO_AGENT_RUN_ENV, run_id)
    try:
        assert gate.enforce_gws_wrapper("gws-private", argv)
    finally:
        monkeypatch.undo()

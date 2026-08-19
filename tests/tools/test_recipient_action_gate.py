from __future__ import annotations

import json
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
    assert "not a deferrable tool" in out_of_scope["error"]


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

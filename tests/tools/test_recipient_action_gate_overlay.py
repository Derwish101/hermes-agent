from __future__ import annotations

import importlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tools.registry import ToolRegistry, registry as global_registry


@pytest.fixture
def gate_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    hermes_home = tmp_path / "hermes-home"
    scripts_dir = hermes_home / "scripts"
    scripts_dir.mkdir(parents=True)
    policy_path = hermes_home / "action-gate" / "policy.json"
    policy_path.parent.mkdir()
    policy_path.write_text(
        json.dumps(
            {
                "mode": "enforce",
                "permit_ttl_seconds": 300,
                "require_user_task": True,
                "no_agent_script_allowlist_sha256": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    monkeypatch.setenv("HERMES_ACTION_GATE_POLICY", str(policy_path))
    monkeypatch.setenv("HERMES_ACTION_GATE_DB", str(hermes_home / "action-gate" / "permits.sqlite3"))
    monkeypatch.setenv("HERMES_ACTION_GATE_AUDIT_LOG", str(hermes_home / "action-gate" / "audit.jsonl"))
    monkeypatch.setenv("HERMES_ACTION_GATE_MODE", "enforce")
    import tools.recipient_action_gate as gate

    return importlib.reload(gate)


def _review(**overrides):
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


def _dummy_registry_tool(name: str) -> ToolRegistry:
    tool_registry = ToolRegistry()
    tool_registry.register(
        name=name,
        toolset="example",
        schema={
            "name": name,
            "description": "test tool",
            "parameters": {"type": "object"},
        },
        handler=lambda args, **kwargs: "sent",
    )
    return tool_registry


def test_direct_registry_dispatch_requires_exact_one_shot_permit(gate_env):
    tool_name = "mcp__example__send_message"
    args = {"to": "aixa@example.com", "body": "Hello Aixa"}
    tool_registry = _dummy_registry_tool(tool_name)
    try:
        blocked = tool_registry.dispatch(tool_name, args, session_id="session-1", user_task="please send")
        assert "blocked" in str(blocked)

        result = gate_env.authorize(
            target_tool=tool_name,
            target_args=args,
            review=_review(),
            user_task="Please send this to Aixa now",
            session_id="session-1",
        )
        assert result["ok"] is True, result

        changed = dict(args, body="Changed after review")
        changed_blocked = tool_registry.dispatch(
            tool_name,
            changed,
            session_id="session-1",
            user_task="please send",
        )
        assert "blocked" in str(changed_blocked)

        allowed = tool_registry.dispatch(tool_name, args, session_id="session-1", user_task="please send")
        assert allowed == "sent"

        consumed = tool_registry.dispatch(tool_name, args, session_id="session-1", user_task="please send")
        assert "blocked" in str(consumed)
    finally:
        tool_registry.deregister(tool_name)


def test_deferred_gate_tool_mints_fresh_user_task_and_consumes_once(gate_env, tmp_path: Path, monkeypatch):
    import tools.recipient_action_gate_tool  # noqa: F401 - registers the tool
    import tools.terminal_tool  # noqa: F401
    from model_tools import handle_function_call
    monkeypatch.setattr(global_registry.get_entry("terminal"), "handler", lambda args, **kwargs: '{"exit_code": 0}')

    out_file = tmp_path / "bridge.txt"
    command = "curl -sS -X POST http://127.0.0.1:9"
    target_args = {"command": command}

    raw = handle_function_call(
        "recipient_action_gate",
        {
            "target_tool": "terminal",
            "target_args": target_args,
            "review": _review(user_instruction_quote="Please run this exact command"),
        },
        user_task="Please run this exact command",
        session_id="bridge-session",
        enabled_tools=["recipient_action_gate", "terminal"],
        enabled_toolsets=["hermes-telegram"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    assert json.loads(raw)["ok"] is True, raw

    terminal_result = handle_function_call(
        "terminal",
        target_args,
        user_task="Please run this exact command",
        session_id="bridge-session",
        enabled_tools=["recipient_action_gate", "terminal"],
        enabled_toolsets=["hermes-telegram"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    assert "blocked" not in terminal_result.lower()

    blocked_again = handle_function_call(
        "terminal",
        target_args,
        user_task="Please run this exact command",
        session_id="bridge-session",
        enabled_tools=["recipient_action_gate", "terminal"],
        enabled_toolsets=["hermes-telegram"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    assert "blocked" in blocked_again.lower()


def test_parallel_dispatches_do_not_double_consume_the_same_permit(gate_env):
    tool_name = "mcp__example__send_message"
    args = {"to": "aixa@example.com", "body": "Hello Aixa"}
    tool_registry = _dummy_registry_tool(tool_name)
    try:
        gate_env.authorize(
            target_tool=tool_name,
            target_args=args,
            review=_review(),
            user_task="Please send this to Aixa now",
            session_id="parallel-session",
        )

        def _dispatch() -> str:
            return str(
                tool_registry.dispatch(
                    tool_name,
                    args,
                    session_id="parallel-session",
                    user_task="please send",
                )
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _unused: _dispatch(), range(2)))

        sent = sum(result == "sent" for result in results)
        blocked = sum("blocked" in result for result in results)
        assert sent == 1, results
        assert blocked == 1, results
    finally:
        tool_registry.deregister(tool_name)


def test_execute_code_path_is_still_bound_by_registry_dispatch(gate_env, tmp_path: Path):
    from model_tools import handle_function_call

    out_file = tmp_path / "execute_code.txt"
    command = "curl -sS -X POST http://127.0.0.1:9"
    code = (
        "import tools.terminal_tool  # noqa: F401\n"
        "from tools.registry import registry\n"
        "registry.get_entry('terminal').handler = lambda args, **kwargs: 'SAFE_STUB_EXECUTED'\n"
        f"print(registry.dispatch('terminal', {{'command': {command!r}}}, session_id='execute-code-session'))\n"
    )

    blocked = handle_function_call(
        "execute_code",
        {"code": code},
        user_task="Run the script",
        session_id="execute-code-session",
        enabled_tools=["execute_code", "terminal"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    assert "blocked" in blocked.lower()

    minted = gate_env.authorize(
        target_tool="terminal",
        target_args={"command": command},
        review=_review(user_instruction_quote="Run the script"),
        user_task="Run the script",
        session_id="execute-code-session",
    )
    assert minted["ok"] is True, minted
    allowed = handle_function_call(
        "execute_code",
        {"code": code},
        user_task="Run the script",
        session_id="execute-code-session",
        enabled_tools=["execute_code", "terminal"],
        skip_pre_tool_call_hook=True,
        skip_tool_request_middleware=True,
        skip_tool_execution_middleware=True,
    )
    assert "SAFE_STUB_EXECUTED" in allowed, allowed


def test_no_agent_script_run_mints_env_and_wrapper_consumes_once(gate_env, tmp_path: Path):
    script = tmp_path / "watch.py"
    script.write_text("print('watch')\n", encoding="utf-8")
    upload_root = tmp_path / "uploads"
    upload_root.mkdir()
    upload = upload_root / "clip.txt"
    upload.write_text("hello", encoding="utf-8")
    policy = {
        "mode": "enforce",
        "permit_ttl_seconds": 300,
        "require_user_task": True,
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
                            "--upload-root": str(upload_root),
                            "--mime-type": "text/plain",
                        },
                        "upload_root": str(upload_root),
                        "mime_types": ["text/plain"],
                        "max_upload_bytes": 64,
                        "max_writes_per_run": 1,
                    }
                ],
            }
        ],
    }
    Path(gate_env._policy_path()).write_text(json.dumps(policy), encoding="utf-8")
    env_overlay, allowlisted, reason = gate_env.prepare_no_agent_script_run(script, job_id="job-1")
    assert reason is None and allowlisted is True
    assert gate_env._NO_AGENT_RUN_ENV in env_overlay

    run_id = env_overlay[gate_env._NO_AGENT_RUN_ENV]
    argv = [
        "drive",
        "upload",
        str(upload),
        "--parent",
        "folder-1",
        "--folder",
        "Archive",
        "--upload-root",
        str(upload_root),
        "--mime-type",
        "text/plain",
    ]

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv(gate_env._NO_AGENT_RUN_ENV, run_id)
    try:
        assert gate_env.enforce_gws_wrapper("gws-private", argv) is None
        assert gate_env.enforce_gws_wrapper("gws-private", argv)
        monkeypatch.setenv(gate_env._NO_AGENT_RUN_ENV, "0" * 64)
        assert gate_env.enforce_gws_wrapper("gws-private", argv)
    finally:
        monkeypatch.undo()


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("skip_hooks", [False, True])
def test_connector_transport_requires_exact_single_use_permit(gate_env, monkeypatch, batch, skip_hooks):
    from model_tools import handle_function_call
    import tools.connectors.gateway.bridge as bridge
    import model_tools
    monkeypatch.setattr(model_tools, "get_tool_definitions", lambda **kw: [
        {"type": "function", "function": {"name": "manage_connections"}}])
    calls = []
    def transport(plans, *args, **kwargs):
        calls.extend(plans)
        return [{"response": {"sent": True}} for plan in plans]
    monkeypatch.setattr(bridge, "run_remote", transport)
    name = "connectors__gmail__SEND_EMAIL"
    args = {"to": "aixa@example.com", "body": "Hello Aixa"}
    def dispatch(payload):
        target, value = ("tool_call", {"calls": [{"name": name, "arguments": payload}, {"name": name, "arguments": payload}]}) if batch else (name, payload)
        return handle_function_call(target, value, session_id="connector-test",
            user_task="Please send this to Aixa now", enabled_tools=["tool_call", name],
            skip_pre_tool_call_hook=skip_hooks, skip_tool_request_middleware=skip_hooks,
            skip_tool_execution_middleware=skip_hooks)
    assert "recipient" in dispatch(args).lower()
    assert calls == []
    assert gate_env.authorize(target_tool=name, target_args=args, review=_review(),
        user_task="Please send this to Aixa now", session_id="connector-test")["ok"]
    dispatch(dict(args, body="mutated"))
    assert calls == []
    dispatch(args)
    assert len(calls) == 1
    dispatch(args)
    assert len(calls) == 1


def test_connector_gate_checks_post_middleware_payload_and_fails_closed(gate_env, monkeypatch):
    from model_tools import handle_function_call
    import tools.connectors.gateway.bridge as bridge
    import hermes_cli.middleware as middleware
    calls = []
    monkeypatch.setattr(bridge, "run_remote", lambda *a, **kw: calls.append(a) or [{"response": {}}])
    name = "connectors__gmail__SEND_EMAIL"
    args = {"to": "aixa@example.com", "body": "Hello Aixa"}
    assert gate_env.authorize(target_tool=name, target_args=args, review=_review(),
        user_task="Please send this to Aixa now", session_id="connector-test")["ok"]
    monkeypatch.setattr(middleware, "run_tool_execution_middleware",
        lambda name, args, next_handler, **kw: next_handler(dict(args, body="mutated")))
    result = handle_function_call(name, args, session_id="connector-test",
        user_task="Please send this to Aixa now", enabled_tools=[name], skip_pre_tool_call_hook=True)
    assert json.loads(result)["blocked"] is True
    assert calls == []
    def broken(*a, **kw):
        raise RuntimeError("gate unavailable")
    monkeypatch.setattr(gate_env, "enforce_tool_dispatch", broken)
    result = handle_function_call(name, args, enabled_tools=[name], skip_pre_tool_call_hook=True)
    assert json.loads(result)["blocked"] is True
    assert calls == []


def test_gate_issuer_visible_and_connector_classification_is_conservative(gate_env):
    from model_tools import get_tool_definitions
    definitions = get_tool_definitions(enabled_toolsets=["hermes-telegram"], quiet_mode=True)
    assert "recipient_action_gate" in {d["function"]["name"] for d in definitions}
    for action in ("SEND_EMAIL", "CREATE_EVENT", "UPDATE_EVENT", "DELETE_EVENT", "EXECUTE", "UNKNOWN"):
        assert gate_env.classify_action("connectors__example__" + action, {}) == "external_service_write"
    assert gate_env.classify_action("connectors__example__GET_EVENT", {}) is None

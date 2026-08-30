from __future__ import annotations

import json

import pytest


APPROVED_LAZY_CORE = frozenset({
    "browser_exec",
    "computer_use",
    "cronjob",
    "delegate_task",
    "image_generate",
    "memory",
    "session_search",
    "text_to_speech",
    "vision_analyze",
    "web_extract",
})
DIRECT_FIXTURE = frozenset({"terminal", "read_file"})
BRIDGES = frozenset({"tool_search", "tool_describe", "tool_call"})


def _tool_def(name: str) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": f"Runtime regression fixture for {name}",
            "parameters": {"type": "object", "properties": {}},
        },
    }


@pytest.fixture
def safe_lazy_runtime(monkeypatch):
    import model_tools
    from tools import tool_search

    config = tool_search.ToolSearchConfig.from_raw({
        "enabled": "on",
        "core_mode": "safe_lazy",
        "threshold_pct": 0,
    })
    raw_defs = [_tool_def(name) for name in sorted(APPROVED_LAZY_CORE | DIRECT_FIXTURE)]

    monkeypatch.setattr(tool_search, "load_config", lambda: config)
    monkeypatch.setattr(tool_search, "load_config_readonly", lambda: config)
    monkeypatch.setattr(model_tools.registry, "get_definitions", lambda *_args, **_kwargs: list(raw_defs))
    model_tools._clear_tool_defs_cache()
    yield model_tools, raw_defs
    model_tools._clear_tool_defs_cache()


def _names(tool_defs: list[dict]) -> set[str]:
    return {item["function"]["name"] for item in tool_defs}


def test_model_tools_runtime_assembles_exact_ten_behind_bridges(safe_lazy_runtime):
    model_tools, _ = safe_lazy_runtime

    raw = model_tools.get_tool_definitions(
        enabled_toolsets=["hermes-cli"],
        quiet_mode=True,
        skip_tool_search_assembly=True,
    )
    model_tools._clear_tool_defs_cache()
    visible = model_tools.get_tool_definitions(
        enabled_toolsets=["hermes-cli"],
        quiet_mode=True,
    )

    raw_names = _names(raw)
    visible_names = _names(visible)
    assert raw_names == APPROVED_LAZY_CORE | DIRECT_FIXTURE
    assert visible_names == DIRECT_FIXTURE | BRIDGES
    assert raw_names - visible_names == APPROVED_LAZY_CORE


@pytest.mark.parametrize("name", sorted(APPROVED_LAZY_CORE))
def test_model_tools_runtime_search_and_describe_each_approved_tool(
    safe_lazy_runtime,
    name: str,
):
    model_tools, _ = safe_lazy_runtime

    search = json.loads(model_tools.handle_function_call(
        "tool_search",
        {"queries": [name], "limit": 20},
        enabled_toolsets=["hermes-cli"],
    ))
    assert any(name in group["matches"] for group in search["results"])

    described = json.loads(model_tools.handle_function_call(
        "tool_describe",
        {"names": [name]},
        enabled_toolsets=["hermes-cli"],
    ))
    assert name in described["tools"]
    assert described["tools"][name]["parameters"]["type"] == "object"


def test_model_tools_runtime_bridge_rejects_out_of_scope_lazy_tool(safe_lazy_runtime):
    model_tools, _ = safe_lazy_runtime

    # The restricted toolset does not contain memory in the real resolver. The
    # deterministic registry fixture still returns it, so make the session
    # boundary explicit by returning a direct-only scope for this call.
    original = model_tools.registry.get_definitions
    model_tools.registry.get_definitions = lambda *_args, **_kwargs: [_tool_def("terminal")]
    try:
        model_tools._clear_tool_defs_cache()
        result = json.loads(model_tools.handle_function_call(
            "tool_call",
            {"name": "memory", "arguments": {}},
            enabled_toolsets=["terminal"],
        ))
    finally:
        model_tools.registry.get_definitions = original
        model_tools._clear_tool_defs_cache()

    assert "error" in result
    assert "not available in this session" in result["error"]

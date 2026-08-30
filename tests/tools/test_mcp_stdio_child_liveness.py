from __future__ import annotations

import psutil

from tools.mcp_tool import MCPServerTask


def _server_with_pids(*pids: int) -> MCPServerTask:
    server = object.__new__(MCPServerTask)
    server._config = {}
    server._stdio_child_pids = set(pids)
    return server


def test_stdio_children_dead_is_false_when_any_tracked_child_is_alive(monkeypatch):
    monkeypatch.setattr(psutil, "pid_exists", lambda pid: pid == 22)
    server = _server_with_pids(11, 22)

    assert server._stdio_children_dead() is False


def test_stdio_children_dead_is_true_when_all_tracked_children_exited(monkeypatch):
    monkeypatch.setattr(psutil, "pid_exists", lambda _pid: False)
    server = _server_with_pids(11, 22)

    assert server._stdio_children_dead() is True


def test_stdio_children_dead_is_unknown_false_without_tracked_children():
    server = _server_with_pids()

    assert server._stdio_children_dead() is False

from toolsets import TOOLSETS, _HERMES_CORE_TOOLS


def test_recipient_action_gate_is_core_and_security_toolset_visible():
    assert "recipient_action_gate" in _HERMES_CORE_TOOLS
    assert "recipient_action_gate" in TOOLSETS["security"]["tools"]

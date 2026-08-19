from types import SimpleNamespace

from agent.conversation_loop import _set_current_user_task


def test_current_user_task_uses_exact_direct_text():
    agent = SimpleNamespace()
    value = _set_current_user_task(agent, "Verstuur dit direct")
    assert value == "Verstuur dit direct"
    assert agent._current_user_task == value


def test_current_user_task_flattens_multimodal_without_image_payload():
    agent = SimpleNamespace()
    payload = [
        {"type": "text", "text": "Verstuur deze mail"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,SECRET_BYTES"}},
    ]
    value = _set_current_user_task(agent, payload)
    assert "Verstuur deze mail" in value
    assert "SECRET_BYTES" not in value

from hermes_state import SessionDB


class TestFtsTrigramDisableBehavior:
    def test_env_opt_out_drops_trigram_without_losing_messages(self, tmp_path, monkeypatch):
        db_path = tmp_path / "state.db"

        monkeypatch.setenv("HERMES_DISABLE_FTS_TRIGRAM", "1")
        reopened = SessionDB(db_path=db_path)
        try:
            assert reopened._trigram_available is False
            reopened.create_session(session_id="s1", source="cli")
            reopened.append_message("s1", role="user", content="alpha plain text")
            reopened.append_message("s1", role="user", content="大别山项目计划书")

            assert [row["session_id"] for row in reopened.search_messages("alpha plain text")] == ["s1"]
            assert [row["session_id"] for row in reopened.search_messages("大别山")] == ["s1"]
            assert [row["session_id"] for row in reopened.search_messages("计划书")] == ["s1"]
        finally:
            reopened.close()

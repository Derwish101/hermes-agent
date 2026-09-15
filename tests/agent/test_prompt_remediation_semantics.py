"""Focused regression tests for prompt-remediation policy semantics.

These cover the local policy commits that tightened:
- recalled memory is advisory, not proof of live state;
- skill loading is driven by direct task dependency, not partial relevance;
- completion guidance stays minimal instead of re-adding old keep-going clauses.
"""

from pathlib import Path


class TestMemoryContextAdvisory:
    def test_memory_context_block_is_explicitly_advisory(self):
        from agent.memory_manager import build_memory_context_block

        block = build_memory_context_block("cached fact")

        assert "It is advisory and may be incomplete or outdated." in block
        assert "MUST NOT be treated as proof of external communication" in block
        assert "live direct sources" in block
        assert "authoritative reference data" not in block

    def test_prewrapped_advisory_note_is_stripped_once(self):
        from agent.memory_manager import build_memory_context_block

        prewrapped = (
            "<memory-context>\n"
            "[System note: The following is recalled memory context, NOT new user input. "
            "It is advisory and may be incomplete or outdated. It MUST NOT be treated as proof of external communication.]\n\n"
            "cached fact\n"
            "</memory-context>"
        )

        block = build_memory_context_block(prewrapped)

        assert block.count("<memory-context>") == 1
        assert block.count("</memory-context>") == 1


class TestSkillsPromptDirectDependency:
    def test_skills_prompt_requires_direct_dependencies_only(self, tmp_path):
        from agent.prompt_builder import build_skills_system_prompt

        prompt = build_skills_system_prompt(
            available_tools=None,
            available_toolsets=None,
            compact_categories=None,
            skills_dir_override=Path(__file__).resolve().parents[2] / "skills",
        )

        assert "Skills (mandatory)" in prompt
        assert "direct task dependencies" in prompt
        assert "partial relevance" in prompt
        assert "Proceed without loading a skill whenever the task has no direct skill dependency." in prompt
        assert "Only proceed without loading a skill if genuinely none are relevant" not in prompt


class TestCompletionGuidanceMinimal:
    def test_identity_keeps_short_report_instruction(self):
        from agent.prompt_builder import DEFAULT_AGENT_IDENTITY

        assert "finished work gets a short report of what changed, what's verified, and what's left" in DEFAULT_AGENT_IDENTITY

    def test_tool_use_guidance_drops_old_keep_going_clause(self):
        from agent.prompt_builder import TOOL_USE_ENFORCEMENT_GUIDANCE, OPENAI_MODEL_EXECUTION_GUIDANCE

        assert "Keep working until the task is actually complete" not in TOOL_USE_ENFORCEMENT_GUIDANCE
        assert "Keep calling tools until" not in OPENAI_MODEL_EXECUTION_GUIDANCE

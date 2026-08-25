"""Model-facing preflight tool for the recipient-visible action gate."""
from __future__ import annotations

import json
from typing import Any

from tools.recipient_action_gate import authorize
from tools.registry import registry


ACTION_GATE_SCHEMA = {
    "name": "recipient_action_gate",
    "description": (
        "Authorize one exact recipient-visible or external write action before executing it. "
        "The permit is one-shot, expires quickly, and only matches identical target_tool and "
        "target_args. Use the live direct source, review every recipient-visible field, and call "
        "this tool immediately before send/invite/publish/update. A private/internal artifact "
        "becoming shared is a new external action. This is a technical gate, not a note: a risky "
        "tool call without a matching permit is blocked. For gated Google Workspace wrappers use "
        "target_tool equal to the wrapper name (for example gws-upvance) and target_args "
        "{'argv': [...]} with the exact command arguments after the wrapper path."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "target_tool": {
                "type": "string",
                "description": "Exact tool or gated wrapper name that will execute the action."
            },
            "target_args": {
                "type": "object",
                "description": "Exact complete arguments for the future action. Any change requires a new permit."
            },
            "review": {
                "type": "object",
                "description": "Recipient-boundary review based on live direct sources.",
                "properties": {
                    "user_instruction_quote": {
                        "type": "string",
                        "description": "Exact excerpt from the latest live user instruction authorizing this work."
                    },
                    "audience": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Every person, address, shared thread, calendar audience, or publication destination."
                    },
                    "source_refs": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Live direct-source handles checked, such as message ID, thread ID, event ID, or document path."
                    },
                    "recipient_visible_fields": {
                        "type": "object",
                        "description": "Only the exact final fields the audience will see: recipients, title, body, description, location, timing, conferencing, etc."
                    },
                    "transition": {
                        "type": "string",
                        "enum": ["new_external", "internal_to_external", "update_external", "scheduled_external"]
                    },
                    "checks": {
                        "type": "object",
                        "properties": {
                            "live_source_checked": {"type": "boolean"},
                            "audience_confirmed": {"type": "boolean"},
                            "internal_only_removed": {"type": "boolean"},
                            "final_artifact_verified": {"type": "boolean"}
                        },
                        "required": ["live_source_checked", "audience_confirmed", "internal_only_removed", "final_artifact_verified"]
                    },
                    "ttl_seconds": {"type": "integer", "minimum": 30, "maximum": 900}
                },
                "required": ["user_instruction_quote", "audience", "source_refs", "recipient_visible_fields", "transition", "checks"]
            }
        },
        "required": ["target_tool", "target_args", "review"]
    }
}


def _handler(args: dict[str, Any], **kwargs: Any) -> str:
    raw_target_args = args.get("target_args")
    raw_review = args.get("review")
    target_args: dict[str, Any] = raw_target_args if isinstance(raw_target_args, dict) else {}
    review: dict[str, Any] = raw_review if isinstance(raw_review, dict) else {}
    result = authorize(
        target_tool=str(args.get("target_tool") or ""),
        target_args=target_args,
        review=review,
        user_task=str(kwargs.get("user_task") or ""),
        session_id=str(kwargs.get("session_id") or ""),
    )
    return json.dumps(result, ensure_ascii=False)


registry.register(
    name="recipient_action_gate",
    toolset="security",
    schema=ACTION_GATE_SCHEMA,
    handler=_handler,
    emoji="🛡️",
)

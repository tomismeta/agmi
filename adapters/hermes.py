"""Embedded by agmi; native Hermes OAuth only, never a MinePOA credential reader.

The launcher supplies bootstrap source as data. Only its literal source-directory
insertion is accepted; launcher code is not evaluated. Unsupported embedding APIs
fail before inference. The Rust owner controls deadline, pipes and process group.
"""
import asyncio
import ast
import contextlib
import inspect
import json
import logging
import os
import sys
import re
from pathlib import Path

STARTED = False
PRELAUNCH_CODE = 78
REQUESTED_RUN_ID = None
REPORTED = {}


def identifier(value):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", value) else None


def capture(agent):
    rc = getattr(agent, "reasoning_config", None) or {}
    effort = "off" if rc.get("enabled") is False else identifier(rc.get("effort"))
    return {"provider": identifier(agent.provider), "model": identifier(agent.model),
            "run_id": identifier(agent.session_id),
            "reasoning_effort": effort,
            "fallback_used": bool(agent._fallback_chain), "tool_count": len(agent.tools)}


class NativeFailure(Exception):
    def __init__(self, kind):
        self.kind = kind


def structured_output_schema(task_kind):
    if task_kind in ("answer", "sharpen"):
        return (
            "agmi_answer",
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["answer", "score", "reasoning"],
                "properties": {
                    "answer": {"type": "string"},
                    "score": {"type": "null"},
                    "reasoning": {"type": "null"},
                },
            },
        )
    if task_kind == "judge":
        return (
            "agmi_grade",
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["answer", "score", "reasoning"],
                "properties": {
                    "answer": {"type": "null"},
                    "score": {"type": "integer", "enum": [0, 1, 2, 3]},
                    "reasoning": {"type": "string"},
                },
            },
        )
    if task_kind == "select":
        return (
            "agmi_select",
            {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "choice",
                    "reason_code",
                    "grade_a",
                    "grade_b",
                    "preserves_rules_a",
                    "preserves_rules_b",
                    "rationale",
                ],
                "properties": {
                    "choice": {"type": "string", "enum": ["A", "B", "tie"]},
                    "reason_code": {
                        "type": "string",
                        "enum": [
                            "stronger_mechanism",
                            "better_constraint_fit",
                            "higher_originality",
                            "clearer_precision",
                            "tie_equivalent",
                            "challenger_regression",
                            "insufficient_evidence",
                        ],
                    },
                    "grade_a": {"type": "integer", "enum": [0, 1, 2, 3]},
                    "grade_b": {"type": "integer", "enum": [0, 1, 2, 3]},
                    "preserves_rules_a": {"type": "boolean"},
                    "preserves_rules_b": {"type": "boolean"},
                    "rationale": {"type": "string"},
                },
            },
        )
    return None


def structured_request_overrides(task_kind, api_mode, provider):
    spec = structured_output_schema(task_kind)
    if spec is None:
        return None
    name, schema = spec
    if api_mode == "codex_responses":
        return {"text": {"format": {"type": "json_schema", "name": name, "strict": True, "schema": schema}}}
    if api_mode == "chat_completions" and provider == "openai":
        return {"response_format": {"type": "json_schema", "json_schema": {"name": name, "strict": True, "schema": schema}}}
    return None



def validate_turn(agent, result, invocation_id, prompt, output):
    turn = result.get("turn_id")
    if (agent.session_id != invocation_id
            or getattr(agent, "_current_task_id", None) != invocation_id
            or getattr(agent, "_current_turn_id", None) != turn
            or not isinstance(turn, str)
            or not re.fullmatch(re.escape(f"{invocation_id}:{invocation_id}:") + r"[0-9a-f]{8}", turn)):
        raise NativeFailure("binding")
    messages = result.get("messages")
    index = result.get("current_turn_user_idx")
    if (not isinstance(messages, list) or type(index) is not int
            or index < 0 or len(messages) != index + 2
            or any(not isinstance(messages[i], dict) or messages[i].get("role") != "system"
                   for i in range(index))):
        raise NativeFailure("binding")
    user, assistant = messages[index], messages[-1]
    if (not isinstance(user, dict) or user.get("role") != "user" or user.get("content") != prompt
            or not isinstance(assistant, dict) or assistant.get("role") != "assistant"
            or assistant.get("content") != output
            or assistant.get("tool_calls") or assistant.get("function_call")):
        raise NativeFailure("binding")

def main():
    global STARTED, PRELAUNCH_CODE, REPORTED, REQUESTED_RUN_ID
    payload = json.load(sys.stdin)
    invocation_id = identifier(payload.get("invocation_id"))
    if invocation_id is None:
        raise RuntimeError("missing native invocation identity")
    REQUESTED_RUN_ID = invocation_id
    tree = ast.parse(sys.argv[1])
    roots = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Attribute)
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id == "sys"
                and node.func.value.attr == "path" and node.func.attr == "insert"
                and len(node.args) == 2 and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == 0 and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)):
            roots.append(node.args[1].value)
    if len(roots) != 1 or not os.path.isabs(roots[0]):
        raise RuntimeError("unsupported Hermes launcher bootstrap")
    sys.path.insert(0, roots[0])
    logging.disable(logging.CRITICAL)
    # Keep third-party diagnostics out of the sole machine-readable result.
    with contextlib.redirect_stdout(sys.stderr):
        import hermes_bootstrap  # noqa: F401
        from hermes_cli.runtime_provider import resolve_runtime_provider
        from run_agent import AIAgent
        from hermes_state import SessionDB
        required = {"skip_context_files", "skip_memory", "skip_background_review",
                    "fallback_model", "enabled_toolsets", "run_budget_seconds",
                    "session_db", "session_id", "side_agent", "cwd", "requested_provider"}
        agent_params = set(inspect.signature(AIAgent).parameters)
        if not required <= agent_params:
            raise RuntimeError("unsupported Hermes embedding isolation API")
        if not {"system_message", "task_id"} <= set(inspect.signature(AIAgent.run_conversation).parameters):
            raise RuntimeError("unsupported Hermes policy or turn identity API")
        requested_provider = identifier(payload.get("provider")) or "openai-codex"
        PRELAUNCH_CODE = 79
        runtime = resolve_runtime_provider(requested=requested_provider, target_model=payload["model"])
        if requested_provider == "openai-codex":
            if runtime.get("source") not in ("hermes-auth-store", "manual:device_code", "device_code"):
                raise RuntimeError("native OAuth credentials unavailable")
            PRELAUNCH_CODE = 80
            expected = ("openai-codex", "codex_responses", payload["hermes_api_url"])
            if tuple(runtime.get(k) for k in ("provider", "api_mode", "base_url")) != expected:
                raise RuntimeError("native OAuth route mismatch")
        else:
            if not runtime.get("api_key") or not runtime.get("source"):
                raise RuntimeError("native provider credentials unavailable")
            PRELAUNCH_CODE = 80
            api_mode = runtime.get("api_mode")
            base_url = runtime.get("base_url")
            if (runtime.get("provider") != requested_provider
                    or api_mode not in ("codex_responses", "chat_completions", "anthropic_messages")
                    or not isinstance(base_url, str) or not base_url.startswith("https://")):
                raise RuntimeError("native provider route mismatch")
            if payload.get("hermes_api_url_explicit") and base_url != payload["hermes_api_url"]:
                raise RuntimeError("native provider base_url mismatch")
            expected = (requested_provider, api_mode, base_url)
        PRELAUNCH_CODE = 78
        reasoning_effort = payload["reasoning"]
        reasoning_cfg = (
            {"enabled": False}
            if reasoning_effort in ("off", "none")
            else {"enabled": True, "effort": reasoning_effort}
        )
        ephemeral_policy = (
            "No tools or external actions. Return only the requested JSON artifact.\n\n"
            + payload["policy"]
        )
        extra_agent_kwargs = {}
        overrides = (
            structured_request_overrides(payload.get("task_kind"), expected[1], expected[0])
            if "request_overrides" in agent_params
            else None
        )
        if overrides is not None:
            extra_agent_kwargs["request_overrides"] = overrides
        db = SessionDB(Path.cwd() / "session.db")
        agent = None
        try:
            agent = AIAgent(
                model=payload["model"], provider=expected[0], requested_provider=expected[0],
                api_mode=expected[1], base_url=expected[2], api_key=runtime["api_key"],
                credential_pool=runtime.get("credential_pool"), enabled_toolsets=["bot_room"],
                fallback_model=[], max_iterations=1, run_budget_seconds=payload["timeout_seconds"],
                reasoning_config=reasoning_cfg,
                quiet_mode=True, save_trajectories=False, verbose_logging=False,
                skip_context_files=True, skip_memory=True, skip_background_review=True,
                session_db=db, session_id=invocation_id, side_agent=True, platform="subagent", cwd=os.getcwd(),
                ephemeral_system_prompt=ephemeral_policy, **extra_agent_kwargs)
            for attribute in ("compression_enabled", "codex_responses_native_compaction", "_skip_mcp_refresh"):
                if not hasattr(agent, attribute):
                    raise RuntimeError("unsupported Hermes isolation diagnostics")
            agent.compression_enabled = False
            agent.codex_responses_native_compaction = False
            agent._skip_mcp_refresh = True
            if agent.tools or agent.valid_tool_names or agent._fallback_chain:
                raise RuntimeError("tools or fallback enabled")
            if (agent.provider, agent.api_mode, agent.base_url) != expected or agent.model != payload["model"]:
                raise RuntimeError("model route mismatch")
            if agent.reasoning_config != reasoning_cfg:
                raise RuntimeError("reasoning setting changed")
            if agent.session_id != invocation_id:
                raise RuntimeError("native session identity changed")
            REPORTED = capture(agent)
            STARTED = True
            # Policy uses the inspected native privileged channel. The user
            # message contains only the envelope; this is not semantic validation
            # or a claim that model prompt injection is solved.
            result = agent.run_conversation(
                payload["prompt"], system_message=payload["policy"], task_id=invocation_id)
            REPORTED = capture(agent)
            REPORTED["native_turn_id"] = identifier(result.get("turn_id"))
            if (result.get("completed") is not True or result.get("partial")
                    or result.get("interrupted") or result.get("failed")):
                raise NativeFailure("incomplete")
            if agent.model != payload["model"] or agent.provider != expected[0]:
                raise NativeFailure("provenance")
            output = result.get("final_response")
            if not isinstance(output, str) or len(output.encode("utf-8")) > 65536:
                raise NativeFailure("output")
            validate_turn(agent, result, invocation_id, payload["prompt"], output)
            envelope = {**REPORTED, "output": output}
        finally:
            if agent is not None:
                agent.close()
            db.close()
    print(json.dumps(envelope, ensure_ascii=True))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (Exception, asyncio.CancelledError, KeyboardInterrupt) as error:
        # Only static categories cross the boundary, never exception text/tracebacks.
        if STARTED:
            kind = "exception"
            if isinstance(error, NativeFailure):
                kind = error.kind
            elif isinstance(error, TimeoutError):
                kind = "timeout"
            elif isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)):
                kind = "cancelled"
            print(json.dumps({"ok": False, **REPORTED, "error": {"kind": kind}}))
        elif REQUESTED_RUN_ID is not None:
            print(json.dumps({"ok": False, "status": "error", "runId": REQUESTED_RUN_ID,
                              "error": {"kind": "hermes_refused_before_call"}}))
        raise SystemExit(1 if STARTED else PRELAUNCH_CODE)

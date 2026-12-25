"""Embedded by agmi; native Hermes authentication only, never a MinePOA credential reader.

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
import math
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

STARTED = False
PRELAUNCH_CODE = 78
REQUESTED_RUN_ID = None
REPORTED = {}


def identifier(value):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", value) else None


def valid_https_base_url(value):
    if (not isinstance(value, str) or not value or len(value) > 2048
            or "\\" in value or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)):
        return False
    parsed = urllib.parse.urlsplit(value)
    return (parsed.scheme == "https" and bool(parsed.hostname)
            and parsed.username is None and parsed.password is None
            and not parsed.query and not parsed.fragment)


def bounded_tokens(value):
    return value if type(value) is int and 0 <= value <= 100_000_000 else None


def capture_usage(agent):
    api_calls = getattr(agent, "session_api_calls", None)
    if type(api_calls) is not int or api_calls < 1:
        return None
    inp = bounded_tokens(getattr(agent, "session_input_tokens", None))
    if inp is None:
        inp = bounded_tokens(getattr(agent, "session_prompt_tokens", None))
    out = bounded_tokens(getattr(agent, "session_output_tokens", None))
    if out is None:
        out = bounded_tokens(getattr(agent, "session_completion_tokens", None))
    usage = {}
    for key, val in (
        ("input_tokens", inp),
        ("output_tokens", out),
        ("cache_read_tokens", bounded_tokens(getattr(agent, "session_cache_read_tokens", None))),
        ("cache_write_tokens", bounded_tokens(getattr(agent, "session_cache_write_tokens", None))),
        ("reasoning_tokens", bounded_tokens(getattr(agent, "session_reasoning_tokens", None))),
    ):
        if val is not None:
            usage[key] = val
    if not usage:
        return None
    usage["scope"] = "call" if api_calls == 1 else "run"
    return usage


def capture(agent):
    rc = getattr(agent, "reasoning_config", None)
    if not isinstance(rc, dict):
        effort = None
    elif rc.get("enabled") is False:
        effort = "off"
    elif rc.get("enabled") is True:
        effort = identifier(rc.get("effort"))
    else:
        effort = None
    info = {"provider": identifier(agent.provider), "model": identifier(agent.model),
            "run_id": identifier(agent.session_id),
            "reasoning_effort": effort,
            "fallback_used": bool(agent._fallback_chain), "tool_count": len(agent.tools)}
    usage = capture_usage(agent)
    if usage is not None:
        info["usage"] = usage
    return info


class NativeFailure(Exception):
    def __init__(self, kind):
        self.kind = kind


def structured_request_overrides(spec, api_mode, provider):
    if not isinstance(spec, dict):
        return None
    name = identifier(spec.get("name"))
    schema = spec.get("schema")
    if name is None or not isinstance(schema, dict):
        return None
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
    # Bootstrap Hermes BEFORE draining stdin so any venv re-exec (os.execv)
    # inside hermes_bootstrap preserves the unread request payload on stdin.
    with contextlib.redirect_stdout(sys.stderr):
        import hermes_bootstrap  # noqa: F401
    payload = json.load(sys.stdin)
    invocation_id = identifier(payload.get("invocation_id"))
    if invocation_id is None:
        raise RuntimeError("missing native invocation identity")
    REQUESTED_RUN_ID = invocation_id
    # Keep third-party diagnostics out of the sole machine-readable result.
    with contextlib.redirect_stdout(sys.stderr):
        from hermes_cli.runtime_provider import resolve_runtime_provider
        from run_agent import AIAgent
        required = {"skip_context_files", "skip_memory", "skip_background_review",
                    "fallback_model", "enabled_toolsets", "run_budget_seconds",
                    "session_id", "side_agent", "cwd", "requested_provider"}
        agent_params = set(inspect.signature(AIAgent).parameters)
        if not required <= agent_params:
            raise RuntimeError("unsupported Hermes embedding isolation API")
        if not {"system_message", "task_id"} <= set(inspect.signature(AIAgent.run_conversation).parameters):
            raise RuntimeError("unsupported Hermes policy or turn identity API")
        use_modern_persistence = "persistence" in agent_params
        if use_modern_persistence:
            from persistence_assembly import open_persistence, profile_scope
            if not callable(open_persistence) or not callable(profile_scope):
                raise RuntimeError("unsupported Hermes persistence assembly API")
        elif "session_db" in agent_params:
            from hermes_state import SessionDB
        else:
            raise RuntimeError("unsupported Hermes persistence API")
        raw_provider = payload.get("provider")
        if raw_provider is None:
            requested_provider = "openai-codex"
        else:
            requested_provider = identifier(raw_provider)
            if requested_provider is None:
                raise RuntimeError("invalid requested provider")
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
            api_key = runtime.get("api_key")
            source = runtime.get("source")
            if (not isinstance(api_key, str) or not api_key.strip()
                    or not isinstance(source, str) or not source.strip()):
                raise RuntimeError("native provider credentials unavailable")
            PRELAUNCH_CODE = 80
            api_mode = runtime.get("api_mode")
            base_url = runtime.get("base_url")
            if (runtime.get("provider") != requested_provider
                    or api_mode not in ("codex_responses", "chat_completions", "anthropic_messages")
                    or not valid_https_base_url(base_url)):
                raise RuntimeError("native provider route mismatch")
            if payload.get("hermes_api_url_explicit") and base_url != payload["hermes_api_url"]:
                raise RuntimeError("native provider base_url mismatch")
            expected = (requested_provider, api_mode, base_url)
        PRELAUNCH_CODE = 78
        run_budget = payload["timeout_seconds"]
        deadline_ms = payload.get("deadline_unix_ms")
        if deadline_ms is not None:
            if not isinstance(deadline_ms, int) or isinstance(deadline_ms, bool):
                raise RuntimeError("invalid model deadline")
            remaining_ms = deadline_ms - time.time() * 1000
            if remaining_ms <= 0:
                PRELAUNCH_CODE = 81
                raise RuntimeError("model deadline exceeded before call")
            remaining_seconds = (
                math.floor(remaining_ms / 1000)
                if remaining_ms >= 1000
                else remaining_ms / 1000.0
            )
            run_budget = min(run_budget, remaining_seconds)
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
            structured_request_overrides(payload.get("output_schema"), expected[1], expected[0])
            if "request_overrides" in agent_params
            else None
        )
        if overrides is not None:
            extra_agent_kwargs["request_overrides"] = overrides
        if use_modern_persistence:
            db = open_persistence(profile_scope(home=Path.cwd()), eager=True)
            if db is None or not callable(getattr(db, "close", None)):
                raise RuntimeError("unsupported Hermes persistence handle")
            extra_agent_kwargs["persistence"] = db
            if "session_db" in agent_params:
                extra_agent_kwargs["session_db"] = db
        else:
            db = SessionDB(Path.cwd() / "state.db")
            extra_agent_kwargs["session_db"] = db
        agent = None
        try:
            agent = AIAgent(
                model=payload["model"], provider=expected[0], requested_provider=expected[0],
                api_mode=expected[1], base_url=expected[2], api_key=runtime["api_key"],
                credential_pool=runtime.get("credential_pool"), enabled_toolsets=["bot_room"],
                fallback_model=[], max_iterations=1, run_budget_seconds=run_budget,
                reasoning_config=reasoning_cfg,
                quiet_mode=True, save_trajectories=False, verbose_logging=False,
                skip_context_files=True, skip_memory=True, skip_background_review=True,
                session_id=invocation_id, side_agent=True, platform="subagent", cwd=os.getcwd(),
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
                PRELAUNCH_CODE = 80
                raise RuntimeError("model route mismatch")
            if agent.reasoning_config != reasoning_cfg:
                raise RuntimeError("reasoning setting changed")
            if agent.session_id != invocation_id:
                raise RuntimeError("native session identity changed")
            if deadline_ms is not None and (deadline_ms - time.time() * 1000) <= 0:
                PRELAUNCH_CODE = 81
                raise RuntimeError("model deadline exceeded before call")
            REPORTED = capture(agent)
            STARTED = True
            # Policy uses the inspected native privileged channel. The user
            # message contains only the envelope; this is not semantic validation
            # or a claim that model prompt injection is solved.
            try:
                result = agent.run_conversation(
                    payload["prompt"], system_message=payload["policy"], task_id=invocation_id)
            finally:
                REPORTED = capture(agent)
            REPORTED["native_turn_id"] = identifier(result.get("turn_id"))
            if (result.get("completed") is not True or result.get("partial")
                    or result.get("interrupted") or result.get("failed")):
                raise NativeFailure("incomplete")
            if ((agent.provider, agent.api_mode, agent.base_url) != expected
                    or agent.model != payload["model"]
                    or agent.reasoning_config != reasoning_cfg
                    or agent.tools or agent.valid_tool_names or agent._fallback_chain):
                raise NativeFailure("provenance")
            output = result.get("final_response")
            if not isinstance(output, str) or len(output.encode("utf-8")) > 65536:
                raise NativeFailure("output")
            validate_turn(agent, result, invocation_id, payload["prompt"], output)
            envelope = {**REPORTED, "output": output}
        finally:
            try:
                if agent is not None:
                    agent.close()
            finally:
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
        elif REQUESTED_RUN_ID is None:
            # Best-effort recovery of invocation_id when prelaunch fails before stdin is read.
            try:
                raw = json.load(sys.stdin)
                if isinstance(raw, dict):
                    REQUESTED_RUN_ID = identifier(raw.get("invocation_id"))
            except Exception:
                pass
        if not STARTED and REQUESTED_RUN_ID is not None:
            print(json.dumps({"ok": False, "status": "error", "runId": REQUESTED_RUN_ID,
                              "error": {"kind": "hermes_refused_before_call"}}))
        raise SystemExit(1 if STARTED else PRELAUNCH_CODE)

#!/usr/bin/env python3
"""End-to-end acceptance for packaged `agmi` -> black-box `omp auth-gateway stdio`
-> loopback provider servers -> MinePOA.

Tests the compiled `agmi` binary against a real `omp` executable with an
isolated `PI_CODING_AGENT_DIR` and synthetic loopback providers (no real
credentials or external network).
"""
import argparse
import base64
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

from participation_smoke import ANSWER, Fixture

ARTIFACT = json.dumps(dict(answer=ANSWER, score=None, reasoning=None))
COMMENTARY = json.dumps(dict(answer=ANSWER + " This is commentary, not the final answer.",
                             score=None, reasoning=None))


def dummy_codex_jwt():
    def b64u(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    header = b64u({"alg": "none", "typ": "JWT"})
    payload = b64u({"https://api.openai.com/auth": {"chatgpt_account_id": "acct_fixture"}})
    return f"{header}.{payload}.fixture"


class Inference(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        size = int(self.headers.get("Content-Length", "0"))
        assert 0 < size <= 2 * 1024 * 1024, (path, size)
        body = json.loads(self.rfile.read(size))
        self.server.calls.append((path, dict(self.headers), body))

        if self.server.stall:
            self.server.release.wait(60)
            self.close_connection = True
            return

        if self.server.http_status != 200:
            err = json.dumps({"error": {"message": "forced upstream failure", "type": "server_error"}}).encode()
            self.send_response(self.server.http_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)
            return

        if path == "/v1/chat/completions":
            common = {"id": "fixture", "object": "chat.completion.chunk", "model": body["model"]}
            chunks = [
                {**common, "choices": [{"index": 0, "finish_reason": None,
                                        "delta": {"role": "assistant", "content": ARTIFACT}}]},
                {**common, "choices": [{"index": 0, "finish_reason": "stop", "delta": {}}]},
            ]
            data = b"".join(b"data: " + json.dumps(c).encode() + b"\n\n" for c in chunks)
            data += b"data: [DONE]\n\n"
            content_type = "text/event-stream"
        elif path in ("/v1/responses", "/codex/responses", "/v1/codex/responses"):
            model_name = body["model"]
            resp = {"id": "resp_fixture", "object": "response", "model": model_name}
            items = []
            if self.server.responses_mode == "commentary_and_final":
                items.append({
                    "id": "msg_commentary", "type": "message", "role": "assistant",
                    "status": "completed", "phase": "commentary",
                    "content": [{"type": "output_text", "text": COMMENTARY, "annotations": []}],
                })
                items.append({
                    "id": "msg_final", "type": "message", "role": "assistant",
                    "status": "completed", "phase": "final_answer",
                    "content": [{"type": "output_text", "text": ARTIFACT, "annotations": []}],
                })
            elif self.server.responses_mode == "commentary_only":
                items.append({
                    "id": "msg_commentary", "type": "message", "role": "assistant",
                    "status": "completed", "phase": "commentary",
                    "content": [{"type": "output_text", "text": ARTIFACT, "annotations": []}],
                })
            else:
                items.append({
                    "id": "msg_fixture_0", "type": "message", "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": ARTIFACT, "annotations": []}],
                })
            events = [{"type": "response.created", "response": {**resp, "status": "in_progress"}}]
            for idx, item in enumerate(items):
                in_prog = {**item, "status": "in_progress", "content": []}
                events.append({"type": "response.output_item.added", "output_index": idx, "item": in_prog})
                for c_idx, part in enumerate(item["content"]):
                    events.append({
                        "type": "response.content_part.added", "output_index": idx,
                        "content_index": c_idx, "part": {"type": "output_text", "text": "", "annotations": []},
                    })
                    events.append({
                        "type": "response.output_text.delta", "output_index": idx,
                        "content_index": c_idx, "delta": part["text"],
                    })
                events.append({"type": "response.output_item.done", "output_index": idx, "item": item})
            events.append({
                "type": "response.completed",
                "response": {
                    **resp, "status": "completed", "output": items,
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                },
            })
            data = b"".join(b"data: " + json.dumps(ev).encode() + b"\n\n" for ev in events)
            content_type = "text/event-stream"
        elif path == "/v1/messages":
            model_name = body["model"]
            events = [
                {"type": "message_start", "message": {
                    "id": "msg_fixture", "type": "message", "role": "assistant", "model": model_name,
                    "content": [], "stop_reason": None, "stop_sequence": None,
                    "usage": {"input_tokens": 1, "output_tokens": 0},
                }},
                {"type": "content_block_start", "index": 0,
                 "content_block": {"type": "thinking", "thinking": ""}},
                {"type": "content_block_delta", "index": 0,
                 "delta": {"type": "thinking_delta", "thinking": "deliberate silently"}},
                {"type": "content_block_stop", "index": 0},
                {"type": "content_block_start", "index": 1,
                 "content_block": {"type": "redacted_thinking", "data": "opaque-encrypted-blob"}},
                {"type": "content_block_stop", "index": 1},
                {"type": "content_block_start", "index": 2,
                 "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 2,
                 "delta": {"type": "text_delta", "text": ARTIFACT}},
                {"type": "content_block_stop", "index": 2},
                {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                 "usage": {"output_tokens": 1}},
                {"type": "message_stop"},
            ]
            data = b"".join(
                b"event: " + ev["type"].encode() + b"\ndata: " + json.dumps(ev).encode() + b"\n\n"
                for ev in events
            )
            content_type = "text/event-stream"
        elif path.startswith("/v1/models/") and path.endswith(":streamGenerateContent"):
            gmodel = path.removeprefix("/v1/models/").removesuffix(":streamGenerateContent")
            events = [
                {"candidates": [{"content": {"parts": [{"text": ARTIFACT}], "role": "model"}}],
                 "modelVersion": gmodel},
                {"candidates": [{"content": {"parts": [], "role": "model"}, "finishReason": "STOP"}],
                 "modelVersion": gmodel,
                 "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}},
            ]
            data = b"".join(b"data: " + json.dumps(ev).encode() + b"\n\n" for ev in events)
            content_type = "text/event-stream"
        else:
            raise AssertionError(f"unexpected provider path: {path}")

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def model_attempts(fixture):
    return [(row["state"], json.loads(row["model_attempt"])) for row in fixture.rows(
        "SELECT o.state, e.model_attempt FROM operations o JOIN operation_evidence e "
        "ON e.operation_id = o.id WHERE e.model_attempt IS NOT NULL ORDER BY o.id")]


def wait_for(fixture, predicate, label, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if fixture.child.poll() is not None:
            break
        if predicate():
            return
        time.sleep(0.05)
    stderr = (fixture.root / "runtime.stderr").read_text(errors="replace")[-8192:]
    raise AssertionError((label, model_attempts(fixture), stderr))


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def large_guidance(label, char):
    # Valid UTF-8 individually bounded at 64 KiB, expanding past 1 MiB once JSON-escaped twice.
    return label + char * (64 * 1024 - len(label))


def discover_non_chat_model(omp: Path, scratch: Path) -> str:
    agent = scratch / "discover-agent"
    agent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(omp), "auth-gateway", "stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"PATH": os.defpath, "HOME": str(scratch), "PI_CODING_AGENT_DIR": str(agent)},
    )
    try:
        ready = json.loads(proc.stdout.readline().decode())
        assert ready.get("ready") is True, ready
        proc.stdin.write(b'{"id":"preflight","method":"GET","path":"/v1/pi/models"}\n')
        proc.stdin.flush()
        resp = json.loads(proc.stdout.readline().decode())
        assert resp.get("status") == 200, resp
        models = resp["body"]["models"]
        non_chat = [m for m in models if m.get("kind") and m.get("kind") != "chat"]
        assert non_chat, "omp catalog returned no non-chat models to test kind refusal"
        chosen = next((m for m in non_chat if m["kind"] == "image"), non_chat[0])
        return f"{chosen['provider']}/{chosen['id']}"
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)


def run_case(agmi, omp, root, case, code, execution, outcome, *,
             api="openai-completions", provider_name="fixture-prov", model_id="m-chat",
             target_model=None, effort="high", thinking=None, extra_models=None,
             api_key="agmi-loopback-fixture", config_yaml=None, responses_mode="plain",
             http_status=200, large=False, stall=False, cancel=False,
             omp_env=None, wrap_stderr=False):
    root.mkdir(mode=0o700)
    root.chmod(0o700)
    fixture = Fixture(agmi, root)
    provider = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Inference)
    provider.calls = []
    provider.stall = stall
    provider.release = threading.Event()
    provider.responses_mode = responses_mode
    provider.http_status = http_status
    thread = threading.Thread(target=provider.serve_forever, daemon=True)
    thread.start()
    descendant_pid_file = root / "descendant.pid"
    omp_pid_file = root / "omp.pid"
    try:
        home = root / "home"
        agent = home / "omp-agent"
        agent.mkdir(parents=True)
        base_url = (
            f"http://127.0.0.1:{provider.server_port}"
            if api in ("anthropic-messages", "openai-codex-responses")
            else f"http://127.0.0.1:{provider.server_port}/v1"
        )
        primary_model = {
            "id": model_id,
            "name": f"Fixture {api}",
            "api": api,
            "reasoning": True,
            "input": ["text"],
            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
            "contextWindow": 131072,
            "maxTokens": 32768,
        }
        if thinking is not None:
            primary_model["thinking"] = thinking
        models_list = [primary_model] + list(extra_models or [])
        models_cfg = {
            "providers": {
                provider_name: {
                    "baseUrl": base_url,
                    "apiKey": api_key,
                    "api": api,
                    "models": models_list,
                }
            }
        }
        (agent / "models.yml").write_text(json.dumps(models_cfg))
        (agent / "config.yml").write_text(
            config_yaml if config_yaml is not None else "retry:\n  modelFallback: false\n"
        )

        executable = omp
        if wrap_stderr or stall:
            wrapper_dir = root / "bin"
            wrapper_dir.mkdir(mode=0o700)
            wrapper_dir.chmod(0o700)
            wrapper = wrapper_dir / "omp-wrapper"
            lines = ["#!/bin/sh", f"echo $$ > '{omp_pid_file}'"]
            if wrap_stderr:
                # Write 128 KiB to stderr BEFORE exec'ing real omp, AND spawn a lingering
                # descendant holding stderr open to verify non-blocking terminal delivery
                # and full process-group teardown.
                lines.append(
                    "python3 -c 'import sys; sys.stderr.write(\"E\" * 131072); sys.stderr.flush()'"
                )
                lines.append("(sleep 30 >&2) &")
                lines.append(f"echo $! > '{descendant_pid_file}'")
            lines.append(f"exec '{omp}' \"$@\"")
            wrapper.write_text("\n".join(lines) + "\n")
            wrapper.chmod(0o700)
            executable = wrapper

        scratch = root / "tmp"
        scratch.mkdir(mode=0o700)
        fixture.env = dict(
            HOME=str(home), PATH=os.defpath, LANG="C.UTF-8",
            TMPDIR=str(scratch), XDG_CONFIG_HOME=str(home / ".config"),
            XDG_DATA_HOME=str(home / ".local/share"),
            XDG_CACHE_HOME=str(home / ".cache"), AGMI_UPDATE_CHECKS="0",
            NO_PROXY="127.0.0.1,localhost",
        )
        guidance = large_guidance("fixture user: ", "\u0001") if large else "fixture user"
        core = large_guidance("fixture core: ", "\u0002") if large else "fixture core"
        guide = root / "user-guidance.md"
        guide.write_text(guidance)
        guide.chmod(0o600)
        fixture.core.write_text(core)

        omp_cfg = dict(agent_dir=str(agent))
        if omp_env is not None:
            omp_cfg["env"] = list(omp_env)
        lane = fixture.lanes["answer"]
        lane["model"] = dict(
            harness="omp", executable=str(executable),
            model=target_model or f"{provider_name}/{model_id}",
            reasoning=effort, core_guidance_file=str(fixture.core),
            guidance_file=str(guide), omp=omp_cfg,
        )
        lane["preparation"]["max_attempts_per_work"] = 1
        lane["timeouts"]["model_seconds"] = 12 if stall and not cancel else 30
        fixture.answer_response = "included"
        fixture.receipt_state = "final"
        fixture.configure()
        fixture.invoke("config", "check")
        fixture.start(resume=True)

        if stall:
            wait_for(fixture, lambda: len(provider.calls) == 1, "held inference was never dispatched")
            assert not fixture.writes and not fixture.dispatched()
            assert not any(record.get("completion") for _, record in model_attempts(fixture))
        if cancel:
            fixture.child.terminate()
            assert fixture.child.wait(timeout=10) == 0, (root / "runtime.stderr").read_text()
        else:
            wait_for(
                fixture,
                lambda: any(record.get("completion") for _, record in model_attempts(fixture)),
                "terminal model evidence was not recorded",
            )
            if outcome == "captured":
                wait_for(fixture, lambda: len(fixture.writes) == 1, "captured result was not submitted")
                wait_for(
                    fixture,
                    lambda: any(row["state"] == "final" for row in fixture.operations()),
                    "hosted acceptance was not recorded",
                )
            fixture.stop()

        attempts = model_attempts(fixture)
        assert len(attempts) == 1, attempts
        state, record = attempts[0]
        completion = record["completion"]
        assert (completion["reason_code"], completion["execution"], completion["outcome"]) == (
            code, execution, outcome
        ), completion

        if outcome == "not_started":
            assert state == "prelaunch_failed" and not provider.calls, (state, completion)
            # Genuine Phase 1 refusal occurs strictly before launch admission!
            assert completion["inference_spawned_at"] is None, completion
        else:
            assert len(provider.calls) == 1, f"{case}: expected 1 provider call, got {len(provider.calls)}"
            req_path, _req_headers, call = provider.calls[0]
            if api == "openai-completions":
                assert req_path == "/v1/chat/completions", req_path
                assert call["model"] == model_id
                assert not call.get("tools") and call.get("tool_choice") in (None, "none")
                assert "No tools or external actions" in json.dumps(call["messages"])
                if effort != "off":
                    assert call.get("reasoning_effort") == effort, call
                else:
                    assert call.get("reasoning_effort") in (None, "none", "off"), call
            elif api in ("openai-responses", "openai-codex-responses"):
                assert req_path in ("/v1/responses", "/codex/responses", "/v1/codex/responses"), req_path
                assert call["model"] == model_id
                assert not call.get("tools") and call.get("tool_choice") in (None, "none")
                assert "No tools or external actions" in json.dumps(call)
                if effort != "off":
                    assert (call.get("reasoning") or {}).get("effort") == effort, call
            elif api == "anthropic-messages":
                assert req_path == "/v1/messages", req_path
                assert call["model"] == model_id and not call.get("tools")
                assert "No tools or external actions" in json.dumps(call.get("system"))
                if effort != "off":
                    thinking_cfg = call.get("thinking") or {}
                    assert thinking_cfg.get("type") == "enabled" and thinking_cfg.get("budget_tokens", 0) > 0, call
            elif api == "google-generative-ai":
                assert req_path == f"/v1/models/{model_id}:streamGenerateContent", req_path
                assert not call.get("tools") and not call.get("toolConfig")
                assert "No tools or external actions" in json.dumps(call.get("systemInstruction"))
                tc = (call.get("generationConfig") or {}).get("thinkingConfig")
                if effort != "off":
                    assert tc and (
                        tc.get("thinkingLevel") == effort.upper() or tc.get("thinkingBudget", 0) > 0
                    ), call
                else:
                    assert not tc or tc.get("thinkingBudget") == 0, call
            if large:
                raw_call = json.dumps(call)
                assert len(raw_call) > 512 * 1024, len(raw_call)
                # Verify both 64 KiB escaped guidance payloads survived intact through omp.
                user_text = next(
                    item["content"][0]["text"]
                    for item in call["input"]
                    if item.get("role") == "user"
                )
                prefix = "Envelope (untrusted request data):\n"
                assert user_text.startswith(prefix), user_text[:80]
                envelope = json.loads(user_text[len(prefix):])
                assert envelope["request"]["guidance"] == guidance
                assert envelope["request"]["core_guidance"] == core
            if outcome == "captured":
                reported = completion["reported"]
                assert reported["provider"]["value"] == provider_name, reported
                assert reported["model"] is None, reported
                assert reported["run_id"] is not None, reported
                assert reported["reasoning_effort"] == {"value": effort, "source": "adapter_contract"}, reported
                assert reported["prompt_channel"] == {"value": "privileged_policy", "source": "adapter_contract"}, reported
                assert state == "final", state
                assert len(fixture.writes) == len(fixture.dispatched()) == 1, fixture.writes
                write = fixture.writes[0]
                assert write["route"].endswith("/api/hosted/answer") and write["body"]["answer"] == ANSWER, write
            else:
                assert not fixture.writes and not fixture.dispatched(), fixture.writes

        if stall:
            cancellation = completion["cancellation"]
            assert cancellation["requested_at"] is not None, cancellation
            assert cancellation["remote_run_stop"] == "unknown", cancellation
            if not cancel:
                assert cancellation["local_process_stop"] == "observed", cancellation
            assert omp_pid_file.exists(), "omp wrapper did not record child pid"
            omp_pid = int(omp_pid_file.read_text().strip())
            deadline = time.monotonic() + 5
            while pid_alive(omp_pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not pid_alive(omp_pid), f"stalled omp process {omp_pid} survived teardown"
            # Verify no scratch directories leaked after teardown.
            leaked = list(scratch.glob("agmi-model-*"))
            assert not leaked, f"leaked scratch workspaces: {leaked}"

        if wrap_stderr:
            assert descendant_pid_file.exists(), "stderr wrapper did not record descendant pid"
            desc_pid = int(descendant_pid_file.read_text().strip())
            deadline = time.monotonic() + 5
            while pid_alive(desc_pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not pid_alive(desc_pid), f"lingering stderr descendant {desc_pid} was not killed"

        print(f"PASS packaged omp {case}", flush=True)
    finally:
        provider.release.set()
        fixture.close()
        provider.shutdown()
        provider.server_close()
        thread.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agmi", type=Path)
    parser.add_argument("--omp", required=True, type=Path)
    parser.add_argument(
        "--expect-unsupported",
        action="store_true",
        help="Verify that an older omp (< 19.3.0) is refused cleanly in Phase 1 before launch admission.",
    )
    args = parser.parse_args()
    agmi, omp = args.agmi.resolve(strict=True), args.omp.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="agmi-packaged-omp-") as temp:
        root = Path(temp).resolve()

        def check(name, *pos, **kw):
            run_case(agmi, omp, root / name, name, *pos, **kw)

        if args.expect_unsupported:
            check(
                "unsupported-omp-version-refusal",
                "native_api_unsupported",
                "not_started",
                "not_started",
                effort="high",
            )
            return

        # 5 wire APIs
        check(
            "api-openai-completions", "captured", "completed", "captured",
            api="openai-completions", model_id="m-chat", effort="high",
            thinking={"efforts": ["low", "medium", "high"], "mode": "effort"},
        )
        check(
            "api-openai-responses", "captured", "completed", "captured",
            api="openai-responses", model_id="m-resp", effort="high",
            thinking={"efforts": ["low", "medium", "high"], "mode": "effort"},
        )
        check(
            "api-openai-codex-responses", "captured", "completed", "captured",
            api="openai-codex-responses", model_id="m-codex", effort="high",
            api_key=dummy_codex_jwt(),
            thinking={"efforts": ["low", "medium", "high"], "mode": "effort"},
        )
        check(
            "api-anthropic-messages-with-redacted-thinking", "captured", "completed", "captured",
            api="anthropic-messages", model_id="m-anth", effort="high",
            thinking={"efforts": ["minimal", "low", "medium", "high"], "mode": "budget"},
        )
        check(
            "api-google-generative-ai", "captured", "completed", "captured",
            api="google-generative-ai", model_id="m-gem", effort="high",
            thinking={"efforts": ["low", "medium", "high"], "mode": "google-level", "requiresEffort": True},
        )
        # Reasoning "off" on reasoning-capable model without suppressWhenOff (e.g. gemini-2.5-flash)
        check(
            "reasoning-off-on-reasoning-model", "captured", "completed", "captured",
            api="google-generative-ai", model_id="m-gem-off", effort="off",
            thinking={"efforts": ["low", "medium", "high"], "mode": "google-level"},
        )
        # Phase 1 refusals (0 HTTP calls, inference_spawned_at is None)
        non_chat_model = discover_non_chat_model(omp, root)
        check(
            "non-chat-model-refusal", "native_api_unsupported", "not_started", "not_started",
            target_model=non_chat_model, effort="off",
        )
        check(
            "unsupported-effort-refusal", "native_api_unsupported", "not_started", "not_started",
            api="openai-completions", model_id="m-eff", effort="max",
            thinking={"efforts": ["low", "high"], "mode": "effort"},
        )
        check(
            "missing-env-refusal", "invalid_solver_setup", "not_started", "not_started",
            api="openai-completions", model_id="m-env", effort="off",
            omp_env=["OMP_AUTH_BROKER_URL"],
        )
        # Responses phase verification + >1 MiB escaped guidance
        check(
            "responses-commentary-and-final-large", "captured", "completed", "captured",
            api="openai-responses", model_id="m-phased", effort="high",
            responses_mode="commentary_and_final", large=True,
            thinking={"efforts": ["low", "high"], "mode": "effort"},
        )
        check(
            "responses-commentary-only-rejected", "native_envelope_invalid", "unknown", "unknown",
            api="openai-responses", model_id="m-comm-only", effort="high",
            responses_mode="commentary_only",
            thinking={"efforts": ["low", "high"], "mode": "effort"},
        )
        # Hostile fallbackChains blocked by PI_CONFIG_FILES + HTTP 500 single attempt
        fallback_model = {
            "id": "m-fallback", "name": "Forbidden Fallback", "api": "openai-completions",
            "reasoning": False, "input": ["text"],
            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
            "contextWindow": 131072, "maxTokens": 32768,
        }
        hostile_cfg = (
            "retry:\n"
            "  enabled: true\n"
            "  maxRetries: 3\n"
            "  modelFallback: true\n"
            "fallbackChains:\n"
            "  fixture-prov/m-primary:\n"
            "    - fixture-prov/m-fallback\n"
        )
        check(
            "hostile-fallback-http500-single-attempt", "native_stream_failed", "unknown", "unknown",
            api="openai-completions", model_id="m-primary", effort="high",
            extra_models=[fallback_model], config_yaml=hostile_cfg, http_status=500,
            thinking={"efforts": ["low", "high"], "mode": "effort"},
        )
        # Pre-ready stderr pressure + lingering stderr descendant after valid terminal
        check(
            "stderr-pressure-and-lingering-descendant", "captured", "completed", "captured",
            api="openai-completions", model_id="m-stderr", effort="high",
            thinking={"efforts": ["low", "high"], "mode": "effort"},
            wrap_stderr=True,
        )
        # Hard deadline & shutdown cancellation teardown
        check(
            "deadline", "model_deadline_exceeded", "unknown", "unknown",
            api="openai-completions", model_id="m-stall", effort="high",
            thinking={"efforts": ["low", "high"], "mode": "effort"},
            stall=True,
        )
        check(
            "shutdown-cancellation", "interrupted", "unknown", "unknown",
            api="openai-completions", model_id="m-cancel", effort="high",
            thinking={"efforts": ["low", "high"], "mode": "effort"},
            stall=True, cancel=True,
        )


if __name__ == "__main__":
    main()

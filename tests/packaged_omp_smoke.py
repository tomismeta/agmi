#!/usr/bin/env python3
"""Qualify packaged agmi -> pinned standalone omp -> loopback inference -> MinePOA.

The binary under test owns RPC negotiation and the embedded bridge. Only the
native profile/provider and hosted service are fixtures; no real credentials.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import tempfile
import threading
import time

from participation_smoke import ANSWER, Fixture

MODEL = "fixture/model"
PROVIDER = "openrouter"
WIRE_PROVIDER = "ordinary-fixture"
ARTIFACT = json.dumps(dict(answer=ANSWER, score=None, reasoning=None))
COMMENTARY = json.dumps(dict(answer=ANSWER + " This is not the final answer.",
                             score=None, reasoning=None))

# A native SDK factory, not a replacement agmi bridge, RPC shell or solver.
# Use the SDK's actual textSignature shape and separate upstreamModel field.
FACTORY = r'''
import { createAssistantMessageEventStream } from "@oh-my-pi/pi-ai";
export default function (pi) {
    const model = {id: "fixture/model", name: "Release fixture", reasoning: true,
        thinking: {efforts: ["low", "high"], requiresEffort: true}, input: ["text"],
        cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0},
        contextWindow: 1048576, maxTokens: 4096};
    function streamSimple(model, context, options) {
        const stream = createAssistantMessageEventStream();
        void (async () => {
            const message = {role: "assistant", api: model.api, provider: model.provider,
                model: model.id, content: [], stopReason: "stop", timestamp: Date.now(),
                usage: {input: 0, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 1,
                    cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0}}};
            try {
                const response = await fetch(__URL__ + "/inference", {method: "POST",
                    signal: options.signal, headers: {"content-type": "application/json"},
                    body: JSON.stringify({context, pid: process.pid, cwd: process.cwd(),
                        model: model.id, reasoning: options.reasoning,
                        toolChoice: options.toolChoice, sessionId: options.sessionId})});
                const result = await response.json();
                message.content = result.parts;
                if (result.upstreamModel) message.upstreamModel = result.upstreamModel;
                stream.push({type: "done", reason: "stop", message});
            } catch (error) {
                message.stopReason = "error";
                message.errorMessage = String(error);
                stream.push({type: "error", reason: "error", error: message});
            } finally {
                stream.end(message);
            }
        })();
        return stream;
    }
    pi.registerProvider(__PROVIDER__, {
        baseUrl: __URL__ + "/v1", apiKey: "fixture-not-a-secret",
        api: __WIRE__ ? "openai-completions" : "fixture-release",
        models: [model],
        ...(__WIRE__ ? {} : {streamSimple}),
    });
}
'''


def text_part(text, phase=None):
    part = {"type": "text", "text": text}
    if phase:
        part["textSignature"] = json.dumps({"v": 1, "id": "msg_" + phase, "phase": phase})
    return part


class Inference(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        assert (
            path in ("/inference", "/v1/chat/completions", "/v1/responses", "/v1/messages")
            or (path.startswith("/v1/models/") and path.endswith(":streamGenerateContent"))
        ), self.path
        size = int(self.headers["Content-Length"])
        assert 0 < size <= 2 * 1024 * 1024, size
        body = json.loads(self.rfile.read(size))
        self.server.calls.append((path, dict(self.headers), body))
        if path == "/v1/chat/completions":
            if self.server.expected_auth is not None:
                assert self.headers.get("Authorization") == f"Bearer {self.server.expected_auth}", dict(self.headers)
            common = {"id": "fixture", "object": "chat.completion.chunk",
                      "model": self.server.wire_model or body["model"]}
            chunks = [{**common, "choices": [{"index": 0, "finish_reason": None,
                      "delta": {"role": "assistant", "content": ARTIFACT}}]},
                      {**common, "choices": [{"index": 0, "finish_reason": "stop", "delta": {}}]}]
            data = b"".join(b"data: " + json.dumps(chunk).encode() + b"\n\n" for chunk in chunks)
            data += b"data: [DONE]\n\n"
            content_type = "text/event-stream"
        elif path == "/v1/responses":
            if self.server.expected_auth is not None:
                assert self.headers.get("Authorization") == f"Bearer {self.server.expected_auth}", dict(self.headers)
            model_name = self.server.wire_model or body["model"]
            response = {"id": "resp_fixture", "object": "response", "model": model_name}
            item = {"id": "msg_fixture_0", "type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": ARTIFACT, "annotations": []}]}
            events = [
                {"type": "response.created", "response": {**response, "status": "in_progress"}},
                {"type": "response.output_item.added", "output_index": 0,
                 "item": {"id": "msg_fixture_0", "type": "message", "role": "assistant",
                          "status": "in_progress", "content": []}},
                {"type": "response.output_item.done", "output_index": 0, "item": item},
                {"type": "response.completed", "response": {
                    **response, "status": "completed", "output": [item],
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                }},
            ]
            data = b"".join(b"data: " + json.dumps(ev).encode() + b"\n\n" for ev in events)
            content_type = "text/event-stream"
        elif path == "/v1/messages":
            if self.server.expected_auth is not None:
                assert (
                    self.headers.get("x-api-key") == self.server.expected_auth
                    or self.headers.get("Authorization") == f"Bearer {self.server.expected_auth}"
                ), dict(self.headers)
            model_name = self.server.wire_model or body["model"]
            events = [
                {"type": "message_start", "message": {
                    "id": "msg_fixture", "type": "message", "role": "assistant", "model": model_name,
                    "content": [], "stop_reason": None, "stop_sequence": None,
                    "usage": {"input_tokens": 1, "output_tokens": 0},
                }},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": ARTIFACT}},
                {"type": "content_block_stop", "index": 0},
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
            if self.server.expected_auth is not None:
                assert (
                    self.headers.get("x-goog-api-key") == self.server.expected_auth
                    or self.headers.get("Authorization") == f"Bearer {self.server.expected_auth}"
                ), dict(self.headers)
            gmodel = self.server.wire_model or path.removeprefix("/v1/models/").removesuffix(":streamGenerateContent")
            events = [
                {"candidates": [{"content": {"parts": [{"text": ARTIFACT}], "role": "model"}}],
                 "modelVersion": gmodel},
                {"candidates": [{"content": {"parts": [], "role": "model"}, "finishReason": "STOP"}],
                 "modelVersion": gmodel,
                 "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}},
            ]
            data = b"".join(b"data: " + json.dumps(ev).encode() + b"\n\n" for ev in events)
            content_type = "text/event-stream"
        elif self.server.stall:
            # Never send a result in this scenario. Only teardown releases us.
            self.server.release.wait(60)
            self.close_connection = True
            return
        else:
            data = json.dumps(self.server.response).encode()
            content_type = "application/json"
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
    # Valid UTF-8 and individually bounded, with worst-case JSON escapes.
    return label + char * (64 * 1024 - len(label))


def run_case(agmi, omp, root, case, output, code, execution, outcome, *,
             effort="low", upstream_model=None, wire=False, wire_model=None,
             large=False, stall=False, cancel=False, go_loopback_key=None,
             go_api=None, go_model_id=None, go_thinking=None, go_compat=None):
    root.mkdir()
    fixture = Fixture(agmi, root)
    provider = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Inference)
    provider.calls = []
    provider.stall = stall
    provider.release = threading.Event()
    provider.response = {"parts": output, "upstreamModel": upstream_model}
    provider.wire_model = wire_model
    provider.expected_auth = go_loopback_key
    thread = threading.Thread(target=provider.serve_forever, daemon=True)
    thread.start()
    try:
        home = root / "home"
        if go_loopback_key is not None:
            agent = home / ".omp/agent"
            agent.mkdir(parents=True)
            route = "opencode-go"
            model_id = go_model_id or "glm-5.3"
            base_url = (
                f"http://127.0.0.1:{provider.server_port}"
                if go_api == "anthropic-messages"
                else f"http://127.0.0.1:{provider.server_port}/v1"
            )
            go_cfg = {"baseUrl": base_url, "apiKey": go_loopback_key}
            if go_api is not None:
                model_cfg = {
                    "id": model_id,
                    "name": f"Go fixture {go_api}",
                    "api": go_api,
                    "reasoning": True,
                    "input": ["text"],
                    "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                    "contextWindow": 131072,
                    "maxTokens": 32768,
                }
                if go_thinking is not None:
                    model_cfg["thinking"] = go_thinking
                if go_compat is not None:
                    model_cfg["compat"] = go_compat
                go_cfg["api"] = go_api
                go_cfg["models"] = [model_cfg]
            (agent / "models.yml").write_text(json.dumps({"providers": {route: go_cfg}}))
            omp_cfg = dict(provider_discovery_cwd=str(home))
        else:
            agent = home / ".omp/profiles/fixture/agent"
            factories = agent / ("extensions" if wire else "hooks/pre")
            factories.mkdir(parents=True)
            route = WIRE_PROVIDER if wire else PROVIDER
            model_id = MODEL
            source = FACTORY.replace("__URL__", json.dumps(f"http://127.0.0.1:{provider.server_port}"))
            source = source.replace("__PROVIDER__", json.dumps(route)).replace("__WIRE__", str(wire).lower())
            (factories / "provider.ts").write_text(source)
            omp_cfg = dict(profile="fixture", provider_discovery_cwd=str(home))
        (agent / "config.yml").write_text("retry:\n  modelFallback: false\n")
        scratch = root / "tmp"
        scratch.mkdir(mode=0o700)
        fixture.env = dict(HOME=str(home), PATH=os.defpath, LANG="C.UTF-8",
                           TMPDIR=str(scratch), XDG_CONFIG_HOME=str(home / ".config"),
                           XDG_DATA_HOME=str(home / ".local/share"),
                           XDG_CACHE_HOME=str(home / ".cache"), AGMI_UPDATE_CHECKS="0",
                           NO_PROXY="127.0.0.1,localhost")
        guidance = large_guidance("fixture user: ", "\u0001") if large else "fixture user"
        core = large_guidance("fixture core: ", "\u0002") if large else "fixture core"
        guide = root / "user-guidance.md"
        guide.write_text(guidance)
        guide.chmod(0o600)
        fixture.core.write_text(core)
        lane = fixture.lanes["answer"]
        lane["model"] = dict(harness="omp", executable=str(omp), model=f"{route}/{model_id}",
                             reasoning=effort, core_guidance_file=str(fixture.core),
                             guidance_file=str(guide), omp=omp_cfg)
        # One accounted attempt makes acceptance/absence of replay deterministic.
        lane["preparation"]["max_attempts_per_work"] = 1
        lane["timeouts"]["model_seconds"] = 12 if stall and not cancel else 30
        fixture.answer_response = "included"
        fixture.receipt_state = "final"
        fixture.configure()
        fixture.invoke("config", "check")
        fixture.start(resume=True)

        if stall:
            wait_for(fixture, lambda: len(provider.calls) == 1, "held inference was never dispatched")
            held = provider.calls[0][2]
            assert pid_alive(held["pid"]) and Path(held["cwd"]).is_dir(), held["pid"]
            assert not fixture.writes and not fixture.dispatched()
            assert not any(record.get("completion") for _, record in model_attempts(fixture))
        if cancel:
            # Deliver SIGTERM only after the actual native request, not after a sleep.
            fixture.child.terminate()
            assert fixture.child.wait(timeout=10) == 0, (root / "runtime.stderr").read_text()
            # Stop tore down the process; allow the OS to finish reaping it.
            deadline = time.monotonic() + 5
            while pid_alive(held["pid"]) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not pid_alive(held["pid"]), "controller shutdown leaked standalone omp"
            assert not Path(held["cwd"]).exists(), "controller shutdown leaked the native workspace"
        else:
            wait_for(fixture, lambda: any(record.get("completion")
                                          for _, record in model_attempts(fixture)),
                     "terminal model evidence was not recorded")
            if stall:
                wait_for(fixture, lambda: not pid_alive(held["pid"]) and not Path(held["cwd"]).exists(),
                         "model deadline leaked standalone omp or its workspace", seconds=5)
            if outcome == "captured":
                wait_for(fixture, lambda: len(fixture.writes) == 1, "captured result was not submitted")
                wait_for(fixture, lambda: any(row["state"] == "final" for row in fixture.operations()),
                         "hosted acceptance was not recorded")
            fixture.stop()

        attempts = model_attempts(fixture)
        assert len(attempts) == 1, attempts
        state, record = attempts[0]
        completion = record["completion"]
        assert (completion["reason_code"], completion["execution"], completion["outcome"]) == (
            code, execution, outcome), completion
        if stall:
            cancellation = completion["cancellation"]
            assert cancellation["requested_at"] is not None, cancellation
            assert cancellation["remote_run_stop"] == "unknown", cancellation
        if outcome == "not_started":
            assert state == "prelaunch_failed" and not provider.calls, (state, completion)
            assert completion["inference_spawned_at"] is not None, completion
            if go_loopback_key is not None:
                assert go_loopback_key not in json.dumps(attempts)
                assert go_loopback_key not in (root / "runtime.stderr").read_text(errors="replace")
        elif wire or go_loopback_key is not None:
            assert len(provider.calls) == 1, f"{case}: fixture inference count {len(provider.calls)}"
            req_path, _req_headers, call = provider.calls[0]
            if go_api == "openai-responses":
                assert req_path == "/v1/responses", req_path
                assert call["model"] == model_id and call.get("reasoning", {}).get("effort") == effort
                assert not call.get("tools") and call.get("tool_choice") in (None, "none")
                assert "No tools or external actions" in json.dumps(call)
            elif go_api == "anthropic-messages":
                assert req_path == "/v1/messages", req_path
                assert call["model"] == model_id and not call.get("tools")
                assert "No tools or external actions" in json.dumps(call.get("system"))
            elif go_api == "google-generative-ai":
                assert req_path == f"/v1/models/{model_id}:streamGenerateContent", req_path
                assert not call.get("tools") and not call.get("toolConfig")
                assert "No tools or external actions" in json.dumps(call.get("systemInstruction"))
            else:
                assert req_path == "/v1/chat/completions", req_path
                assert call["model"] == model_id and call["reasoning_effort"] == effort
                assert not call.get("tools") and call.get("tool_choice") in (None, "none")
                assert "No tools or external actions" in json.dumps(call["messages"])
            reported = completion["reported"]
            assert reported["model"]["value"] == (wire_model or model_id), reported
        else:
            assert len(provider.calls) == 1, f"{case}: fixture inference count {len(provider.calls)}"
            _req_path, _req_headers, call = provider.calls[0]
            assert (call["model"], call["reasoning"], call["toolChoice"]) == (MODEL, "low", "none")
            context = call["context"]
            policy = context["systemPrompt"]
            assert context["tools"] == [] and len(policy) == 1 and "No tools or external actions" in policy[0]
            assert len(context["messages"]) == 1 and context["messages"][0]["role"] == "user"
            envelope = json.loads(context["messages"][0]["content"])
            request = envelope["request"]
            assert envelope["kind"] == "answer" and request["words"] == ["clock", "bridge"]
            assert request["guidance"] == guidance and request["core_guidance"] == core
            if large:
                # The Rust prompt carries the base64 of an outer JSON body with
                # request_json as a string. Even that field alone exceeds 1 MiB.
                request_json = json.dumps(request, separators=(",", ":"))
                assert (4 * len(json.dumps(request_json))) // 3 > 1024 * 1024
            if outcome == "captured" or upstream_model:
                reported = completion["reported"]
                assert reported["provider"]["value"] == route, reported
                assert reported["model"] is None, reported
                assert reported["run_id"]["value"] == call["sessionId"]
                if upstream_model:
                    assert reported["winner_model"]["value"] == upstream_model, reported
        if outcome == "captured":
            assert state == "final", state
            assert len(fixture.writes) == len(fixture.dispatched()) == 1, fixture.writes
            write = fixture.writes[0]
            assert write["route"].endswith("/api/hosted/answer") and write["body"]["answer"] == ANSWER, write
        else:
            assert not fixture.writes and not fixture.dispatched(), fixture.writes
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
    args = parser.parse_args()
    agmi, omp = args.agmi.resolve(strict=True), args.omp.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="agmi-packaged-omp-") as temp:
        root = Path(temp).resolve()

        def check(name, *args, **settings):
            run_case(agmi, omp, root / name, name, *args, **settings)

        unphased = [text_part(ARTIFACT)]
        commentary = text_part(COMMENTARY, "commentary")
        check("unphased-success", unphased, "captured", "completed", "captured")
        check("wire-success", unphased, "captured", "completed", "captured", wire=True)
        check("opencode-go-loopback-completions", unphased, "captured", "completed", "captured",
              effort="max", go_loopback_key="agmi-loopback-fixture")
        check("opencode-go-loopback-responses", unphased, "captured", "completed", "captured",
              effort="high", go_loopback_key="agmi-loopback-fixture",
              go_api="openai-responses", go_model_id="grok-4.7-fixture",
              go_thinking={"efforts": ["low", "medium", "high"], "mode": "effort"})
        check("opencode-go-loopback-anthropic", unphased, "captured", "completed", "captured",
              effort="high", go_loopback_key="agmi-loopback-fixture",
              go_api="anthropic-messages", go_model_id="qwen4-max-fixture",
              go_thinking={"efforts": ["minimal", "low", "medium", "high"], "mode": "budget"},
              go_compat={"supportsContextManagement": True, "supportsOutputEffort": True,
                         "supportsServerCompaction": False})
        check("opencode-go-loopback-google", unphased, "captured", "completed", "captured",
              effort="high", go_loopback_key="agmi-loopback-fixture",
              go_api="google-generative-ai", go_model_id="gemini-4-argon-fixture",
              go_thinking={"efforts": ["low", "medium", "high"], "mode": "google-level",
                           "requiresEffort": True})
        check("opencode-go-loopback-real-key-refusal", unphased, "native_auth_unavailable",
              "not_started", "not_started", effort="max", go_loopback_key="sk-real-secret-key")
        check("wire-model-contradiction", unphased, "native_provenance_mismatch",
              "unknown", "unknown", wire=True, wire_model="fixture/served-other")
        check("bind-refusal", unphased, "native_api_unsupported", "not_started", "not_started", effort="max")
        check("served-model-contradiction", unphased, "native_provenance_mismatch",
              "unknown", "unknown", upstream_model="fixture/served-other")
        check("commentary-only", [text_part(ARTIFACT, "commentary")], "native_api_unsupported",
              "unknown", "unknown")
        check("final-phase-large-input", [commentary, text_part(ARTIFACT, "final_answer")],
              "captured", "completed", "captured", large=True)
        check("deadline", unphased, "model_deadline_exceeded", "unknown", "unknown", stall=True)
        check("shutdown-cancellation", unphased, "interrupted", "unknown", "unknown", stall=True, cancel=True)


if __name__ == "__main__":
    main()

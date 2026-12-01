use super::*;
use crate::config::{AnswerLoopConfig, Harness};
use crate::runtime::host::tests::{fixture_with, identity_fixture, reply};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt;

/// Writes a Hermes-compatible fake native solver script that dispatches by
/// envelope `kind` (`answer`, `sharpen`, `select`) and counts total invocations.
fn write_fake_solver(
    dir: &std::path::Path,
    counter_file: &std::path::Path,
    release_file: Option<&std::path::Path>,
) -> PathBuf {
    let interpreter = dir.join("fake-interpreter.py");
    let wait_snippet = match release_file {
        Some(path) => format!(
            "import time, os\nwhile not os.path.exists({:?}):\n    time.sleep(0.01)\n",
            path.to_str().unwrap()
        ),
        None => String::new(),
    };
    let py = format!(
        r#"#!/usr/bin/env python3
import json, sys, os
{wait_snippet}
raw = sys.stdin.read()
counter_path = {counter:?}
n = 0
if os.path.exists(counter_path):
    with open(counter_path) as f:
        n = int(f.read().strip() or "0")
n += 1
with open(counter_path, "w") as f:
    f.write(str(n))

# Extract JSON envelope after "Envelope (untrusted request data):\n" inside payload
payload = json.loads(raw)
prompt = payload.get("prompt", "")
marker = "Envelope (untrusted request data):\n"
idx = prompt.find(marker)
env = json.loads(prompt[idx + len(marker):]) if idx >= 0 else {{"kind": "answer", "request": {{}}}}
kind = env.get("kind", "answer")

if kind == "answer":
    out = json.dumps({{
        "answer": f"Pitch draft {{n}} explains burn with durable state and proof.",
        "score": None,
        "reasoning": None,
    }})
elif kind == "sharpen":
    out = json.dumps({{
        "answer": "Sharpened winning draft explains burn with airtight state machine precision.",
        "score": None,
        "reasoning": None,
    }})
elif kind == "select":
    req = env["request"]
    cand_a = req["candidate_a"]
    cand_b = req["candidate_b"]
    # Always prefer Sharpened > Pitch draft 2 > Pitch draft 1 so promotion is deterministic
    # regardless of randomized presentation_order.
    def rank(text):
        if "Sharpened winning draft" in text:
            return 3
        if "Pitch draft 2" in text:
            return 2
        return 1
    ra = rank(cand_a)
    rb = rank(cand_b)
    if ra > rb:
        choice, reason = "A", "stronger_mechanism"
    elif rb > ra:
        choice, reason = "B", "stronger_mechanism"
    else:
        choice, reason = "tie", "tie_equivalent"
    out = json.dumps({{
        "choice": choice,
        "reason_code": reason,
        "grade_a": ra,
        "grade_b": rb,
        "preserves_rules_a": True,
        "preserves_rules_b": True,
        "rationale": "Selected candidate provides stronger mechanism and clearer precision for the rubric.",
    }})
else:
    raise SystemExit(2)

inv_id = payload.get("invocation_id", f"run-{{n}}")
print(json.dumps({{
    "provider": "openai-codex",
    "model": payload.get("model", "fixture-model"),
    "reasoning_effort": payload.get("reasoning", "high"),
    "run_id": inv_id,
    "native_turn_id": f"{{inv_id}}:{{inv_id}}:00000001",
    "fallback_used": False,
    "tool_count": 0,
    "output": out,
}}))
"#,
        wait_snippet = wait_snippet,
        counter = counter_file.to_str().unwrap(),
    );
    std::fs::write(&interpreter, py).unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();

    let executable = dir.join("fake-hermes");
    let command = serde_json::to_string(&vec![
        interpreter.to_str().unwrap(),
        "-I",
        "-c",
        "fixture-native",
    ])
    .unwrap();
    std::fs::write(&executable, format!("#!/bin/sh\nprintf '%s' '{command}'\n")).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    executable
}

async fn accept_full(listener: &tokio::net::TcpListener) -> (tokio::net::TcpStream, String) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let content_len: usize = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    (stream, String::from_utf8_lossy(&buf).into_owned())
}

fn spawn_mock_minepoa(
    listener: tokio::net::TcpListener,
    address: String,
    chain: String,
    submitted: Arc<std::sync::Mutex<Vec<String>>>,
    submit_count: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((stream, req)) =
                tokio::time::timeout(Duration::from_secs(15), accept_full(&listener)).await
            else {
                break;
            };
            let first_line = req.lines().next().unwrap_or("");
            if first_line.contains("/challenge") {
                reply(
                    stream,
                    200,
                    None,
                    json!({
                        "epoch": 42,
                        "words": ["burn"],
                        "min_chars": 10,
                        "max_chars": 200,
                        "answered": false,
                    }),
                )
                .await;
            } else if first_line.starts_with("POST ") {
                if let Some((_, body)) = req.split_once("\r\n\r\n")
                    && let Ok(val) = serde_json::from_str::<Value>(body)
                    && let Some(ans) = val["answer"].as_str()
                {
                    submitted.lock().unwrap().push(ans.to_owned());
                }
                let idx = submit_count.fetch_add(1, Ordering::SeqCst) + 1;
                reply(
                    stream,
                    202,
                    None,
                    json!({
                        "ok": true,
                        "status": "queued",
                        "job_id": format!("job-answerloop-{idx}"),
                    }),
                )
                .await;
            } else {
                reply(
                    stream,
                    200,
                    None,
                    json!({
                        "ok": true,
                        "address": address,
                        "chain_id": chain,
                    }),
                )
                .await;
            }
        }
    })
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_disabled_preserves_exact_native_single_shot_path() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: false,
        pitch_count: 3,
        max_sharpen_rounds: 2,
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    let submitted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let server = spawn_mock_minepoa(
        listener,
        host.ctx.config.network.address.clone(),
        host.ctx.config.network.chain.clone(),
        Arc::clone(&submitted),
        Arc::clone(&submit_count),
    );

    tokio::time::timeout(Duration::from_secs(15), host.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    server.abort();

    let calls: usize = std::fs::read_to_string(&counter)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        calls, 1,
        "disabled AnswerLoop must run exactly 1 native shot"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 1);

    let db = rusqlite::Connection::open(host.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let run_count: i64 = db
        .query_row("SELECT COUNT(*) FROM answerloop_run", [], |r| r.get(0))
        .unwrap();
    let slot_count: i64 = db
        .query_row("SELECT COUNT(*) FROM answerloop_slot", [], |r| r.get(0))
        .unwrap();
    let prune_rows: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM schedule WHERE kind='answerloop_prune'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(run_count, 0);
    assert_eq!(slot_count, 0);
    assert_eq!(
        prune_rows, 0,
        "pure native DB must write zero prune schedule rows"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_enabled_once_completes_pitch_sharpen_select_and_submits_winner() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        slot_timeout_seconds: Some(30),
        run_timeout_seconds: Some(300),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    let submitted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let server = spawn_mock_minepoa(
        listener,
        host.ctx.config.network.address.clone(),
        host.ctx.config.network.chain.clone(),
        Arc::clone(&submitted),
        Arc::clone(&submit_count),
    );

    let stop_flag = Arc::clone(&submit_count);
    let stopper = tokio::spawn(async move {
        for _ in 0..400 {
            if stop_flag.load(Ordering::SeqCst) >= 1 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = stop.send(true);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });

    tokio::time::timeout(Duration::from_secs(20), host.run_loop(false))
        .await
        .unwrap()
        .unwrap();
    stopper.abort();
    server.abort();

    let calls: usize = std::fs::read_to_string(&counter)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // 2 pitches + 1 pitch select + 1 sharpen + 1 sharpen select = 5 calls.
    assert_eq!(
        calls, 5,
        "expected 5 AnswerLoop slots (2 pitch + select + sharpen + select)"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 1);
    let sent = submitted.lock().unwrap().clone();
    assert_eq!(
        sent,
        vec!["Sharpened winning draft explains burn with airtight state machine precision."]
    );

    let db = rusqlite::Connection::open(host.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let op_id: i64 = db
        .query_row("SELECT id FROM operations WHERE kind='answer'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let slots = host.ctx.store.answerloop_slots(op_id).unwrap();
    assert_eq!(slots.len(), 5);
    assert_eq!(slots[0].stage, Stage::Pitch);
    assert_eq!(slots[1].stage, Stage::Pitch);
    assert_eq!(slots[2].stage, Stage::Select);
    assert_eq!(slots[3].stage, Stage::Sharpen);
    assert_eq!(slots[4].stage, Stage::Select);

    // Private recover inspect exposes full AnswerLoop decision & material evidence.
    let inspected = host.ctx.store.inspect(op_id).unwrap();
    assert_eq!(inspected["private"], true);
    assert_eq!(inspected["answerloop"]["status"], "completed_winner");
    assert_eq!(inspected["answerloop"]["stop_reason"], "plan_completed");
    assert_eq!(
        inspected["answerloop"]["slots"].as_array().unwrap().len(),
        5
    );
    assert!(inspected["answerloop"]["winner_proof_digest"].is_string());
    // Medium #1: Live private inspect exposes blind A/B grades and rule-preservation flags.
    let sel_slot = &inspected["answerloop"]["slots"][2];
    assert_eq!(sel_slot["stage"], "select");
    assert!(sel_slot["rubric_verdict"]["grade_a"].is_u64());
    assert!(sel_slot["rubric_verdict"]["grade_b"].is_u64());
    assert_eq!(sel_slot["rubric_verdict"]["preserves_rules_a"], true);
    assert_eq!(sel_slot["rubric_verdict"]["preserves_rules_b"], true);

    // Public status & operations_list MUST NEVER leak drafts, rationales, or rubric text.
    let public_status =
        serde_json::to_string(&host.ctx.store.status(&host.ctx.config).unwrap()).unwrap();
    let public_ops = serde_json::to_string(
        &host
            .store
            .operations_list(&host.ctx.config, Some(LaneId::Answer), None, None, 20)
            .unwrap(),
    )
    .unwrap();
    for forbidden in [
        "Pitch draft 1",
        "Pitch draft 2",
        "Sharpened winning draft",
        "stronger mechanism and clearer precision",
        "bundled rubric",
    ] {
        assert!(
            !public_status.contains(forbidden),
            "public status leaked {forbidden}"
        );
        assert!(
            !public_ops.contains(forbidden),
            "public operations_list leaked {forbidden}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_read_only_mode_runs_zero_inference() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::ReadOnly;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();

    let submitted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let server = spawn_mock_minepoa(
        listener,
        host.ctx.config.network.address.clone(),
        host.ctx.config.network.chain.clone(),
        Arc::clone(&submitted),
        Arc::clone(&submit_count),
    );

    tokio::time::timeout(Duration::from_secs(10), host.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    server.abort();

    assert!(
        !counter.exists(),
        "read_only mode must never invoke any model"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_hot_reload_disable_mid_loop_retires_cleanly_without_sending() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        slot_timeout_seconds: Some(30),
        run_timeout_seconds: Some(300),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let release = temp.path().join("release");
    let exe = write_fake_solver(temp.path(), &counter, Some(&release));
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    identity_fixture(&mut host, &listener).await;
    let obs = crate::runtime::host::tests::observation(&host, LaneId::Answer);
    let challenge = Challenge {
        epoch: 42,
        words: vec!["burn".into()],
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-42".into(),
    };
    let mut slot = AnswerLoopSlot::default();
    assert!(
        host.begin_answerloop(&mut slot, &challenge, "42:fp-42", None, &obs)
            .unwrap()
    );
    let op_id = slot.run.as_ref().unwrap().op.id;

    // Wait for Slot 0 preflight -> Pending, then launch Slot 0 synchronously.
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let pending = slot.pending_slot().unwrap();
    let key = pending.key.clone();
    let rev = pending.lane_config_revision.to_owned();
    slot.launch_matched(&mut host, key, obs.clone(), rev)
        .unwrap();
    assert!(slot.busy(), "Slot 0 must now be Running");

    // Hot-reload disable AnswerLoop while Slot 0 is in flight!
    let mut disabled = host.ctx.config.clone();
    disabled
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .enabled = false;
    std::fs::write(&host.ctx.config_path, toml::to_string(&disabled).unwrap()).unwrap();
    host.reload().unwrap();
    assert!(host.ctx.config.effective_answer_loop().is_none());

    // Release Slot 0 and collect completion.
    std::fs::write(&release, b"go").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.occupied() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Run MUST be retired and parent op discarded with NULL payload (never dispatchable).
    let op = host.ctx.store.operation(op_id).unwrap().unwrap();
    assert_eq!(op.state, "discarded");
    assert!(op.payload.is_none());
    let run_rec = host.ctx.store.answerloop_run(op_id).unwrap().unwrap();
    assert_eq!(run_rec.status, "retired");
    assert!(run_rec.retired_at.is_some());
    assert!(run_rec.winner_slot_id.is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_off_restart_on_cannot_revive_retired_winner_or_reused_retry() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();

    identity_fixture(&mut host, &listener).await;
    let obs = crate::runtime::host::tests::observation(&host, LaneId::Answer);
    let challenge = Challenge {
        epoch: 42,
        words: vec!["burn".into()],
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-42".into(),
    };
    let mut slot = AnswerLoopSlot::default();
    assert!(
        host.begin_answerloop(&mut slot, &challenge, "42:fp-42", None, &obs)
            .unwrap()
    );
    let op_id = slot.run.as_ref().unwrap().op.id;

    // Drive the AnswerLoop to completion (CommitWinner -> state='generated').
    tokio::time::timeout(Duration::from_secs(15), async {
        while slot.occupied() {
            host.collect_answerloop(&mut slot).unwrap();
            if let Some(pending) = slot.pending_slot() {
                let key = pending.key.clone();
                let rev = pending.lane_config_revision.to_owned();
                let fresh_obs = crate::runtime::host::tests::observation(&host, LaneId::Answer);
                slot.launch_matched(&mut host, key, fresh_obs, rev).unwrap();
            } else {
                host.advance_answerloop(&mut slot).unwrap();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let op = host.ctx.store.operation(op_id).unwrap().unwrap();
    assert_eq!(op.state, "generated");
    assert!(host.can_reuse_answer_payload(op_id).unwrap());

    // Disable AnswerLoop -> retires unsent winner and stamps retired_at.
    let mut disabled = host.ctx.config.clone();
    disabled
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .enabled = false;
    std::fs::write(&host.ctx.config_path, toml::to_string(&disabled).unwrap()).unwrap();
    host.reload().unwrap();
    let after_off = host.ctx.store.operation(op_id).unwrap().unwrap();
    assert_eq!(after_off.state, "discarded");
    assert!(after_off.payload.is_none());

    // Re-enable AnswerLoop (Off -> Restart -> On): retired origin MUST NOT be reusable!
    let mut reenabled = disabled.clone();
    reenabled
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .enabled = true;
    std::fs::write(&host.ctx.config_path, toml::to_string(&reenabled).unwrap()).unwrap();
    host.reload().unwrap();
    assert!(host.ctx.config.effective_answer_loop().is_some());
    assert!(
        !host.can_reuse_answer_payload(op_id).unwrap(),
        "re-enabling AnswerLoop must never revive a retired origin for payload reuse"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_once_refuses_fresh_multicall_run_and_dispatches_existing_winner() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        slot_timeout_seconds: Some(30),
        run_timeout_seconds: Some(300),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    let submitted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let server = spawn_mock_minepoa(
        listener,
        host.ctx.config.network.address.clone(),
        host.ctx.config.network.chain.clone(),
        Arc::clone(&submitted),
        Arc::clone(&submit_count),
    );

    // Part 1: Under `--once`, fresh multi-call AnswerLoop MUST NOT launch 5 calls (0 launches).
    tokio::time::timeout(Duration::from_secs(10), host.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !counter.exists(),
        "--once must never start a fresh multi-call AnswerLoop"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 0);

    // Part 2: Seed an already-committed AnswerLoop winner (`state = 'generated'`);
    // `--once` MUST dispatch the already-authorized payload with 0 model launches.
    let words = vec!["burn".to_owned()];
    let fingerprint =
        crate::store::digest(serde_json::to_vec(&(42u64, &words, 10usize, 200usize)).unwrap());
    let work_key = format!("42:{fingerprint}");
    let challenge = Challenge {
        epoch: 42,
        words,
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint,
    };
    let input = host
        .ctx
        .challenge_input(LaneId::Answer, &challenge)
        .unwrap();
    let req_val = serde_json::to_value(&input).unwrap();
    let stamp = host.ctx.admission_stamp(LaneId::Answer).unwrap();
    let (account, lane) = host.ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
    let policy = json!({
        "model": &host.ctx.config.capabilities.answer.model,
        "lane_revision": stamp.lane_config_revision,
        "producer_revision": host.ctx.config.producer_revision(LaneId::Answer).unwrap(),
    });
    let (_op, binding) = host
        .ctx
        .store
        .begin_answerloop_preparation(
            &host.ctx.config,
            &account,
            &lane,
            &stamp,
            AnswerLoopRunDraft {
                work_key: &work_key,
                epoch: 42,
                request: &req_val,
                frozen_request_json: &serde_json::to_string(&req_val).unwrap(),
                core_guidance: "Answer concisely.",
                user_guidance: "",
                sharpen_guidance: crate::answerloop::BUNDLED_SHARPEN_GUIDANCE,
                select_guidance: crate::answerloop::BUNDLED_SELECT_GUIDANCE,
                rubric: crate::answerloop::BUNDLED_RUBRIC,
                policy: &policy,
                retry: None,
            },
        )
        .unwrap()
        .unwrap();
    let s0 = host
        .ctx
        .store
        .reserve_answerloop_slot(
            &host.ctx.config,
            &account,
            &lane,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-once-precommitted",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        host.ctx
            .store
            .admit_answerloop_slot_launch(
                &host.ctx.config,
                &account,
                &lane,
                &stamp,
                &binding,
                s0,
                now() + 60,
            )
            .unwrap()
    );
    host.ctx
        .store
        .finish_answerloop_slot(
            &host.ctx.config,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: s0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Pre-committed AnswerLoop winner explains burn cleanly."),
                select_rationale: None,
            },
        )
        .unwrap();
    host.ctx
        .store
        .commit_answerloop_winner(
            &host.ctx.config,
            &binding,
            s0,
            StopReason::PlanCompleted,
            &json!({"provider":"answerloop"}),
        )
        .unwrap();
    drop(lane);
    drop(account);

    tokio::time::timeout(Duration::from_secs(10), host.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    server.abort();

    assert!(
        !counter.exists(),
        "--once must still launch 0 model calls when dispatching existing winner"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        submitted.lock().unwrap().as_slice(),
        ["Pre-committed AnswerLoop winner explains burn cleanly."]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_rule_violating_tie_disqualifies_incumbent_with_zero_dispatchable_payload() {
    for order in [
        PresentationOrder::IncumbentFirst,
        PresentationOrder::ChallengerFirst,
    ] {
        let mut config = Config::default();
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
        config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
        config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
            enabled: true,
            pitch_count: 3,
            max_sharpen_rounds: 0,
            slot_timeout_seconds: Some(30),
            run_timeout_seconds: Some(300),
            ..AnswerLoopConfig::default()
        });
        let (_temp, mut host, _stop) = loop {
            let f = fixture_with(config.clone());
            let db_id = f.1.ctx.store.database_identity().unwrap().0;
            if crate::answerloop::deterministic_presentation_order(&db_id, 1, 2) == order {
                break f;
            }
        };
        let words = vec!["burn".to_owned()];
        let fingerprint =
            crate::store::digest(serde_json::to_vec(&(42u64, &words, 10usize, 200usize)).unwrap());
        let work_key = format!("42:{fingerprint}");
        let challenge = Challenge {
            epoch: 42,
            words,
            answered: false,
            min_chars: 10,
            max_chars: 200,
            fingerprint,
        };
        let input = host
            .ctx
            .challenge_input(LaneId::Answer, &challenge)
            .unwrap();
        let req_val = serde_json::to_value(&input).unwrap();
        let stamp = host.ctx.admission_stamp(LaneId::Answer).unwrap();
        let (account, lane) = host.ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
        let policy = json!({
            "model": &host.ctx.config.capabilities.answer.model,
            "lane_revision": stamp.lane_config_revision,
            "producer_revision": host.ctx.config.producer_revision(LaneId::Answer).unwrap(),
        });
        let (op, binding) = host
            .ctx
            .store
            .begin_answerloop_preparation(
                &host.ctx.config,
                &account,
                &lane,
                &stamp,
                AnswerLoopRunDraft {
                    work_key: &work_key,
                    epoch: 42,
                    request: &req_val,
                    frozen_request_json: &serde_json::to_string(&req_val).unwrap(),
                    core_guidance: "Answer concisely.",
                    user_guidance: "",
                    sharpen_guidance: crate::answerloop::BUNDLED_SHARPEN_GUIDANCE,
                    select_guidance: crate::answerloop::BUNDLED_SELECT_GUIDANCE,
                    rubric: crate::answerloop::BUNDLED_RUBRIC,
                    policy: &policy,
                    retry: None,
                },
            )
            .unwrap()
            .unwrap();

        let reserve_and_finish_pitch =
            |host: &mut HostAccess, slot_index: u32, text: &str| -> i64 {
                let sid = host
                    .ctx
                    .store
                    .reserve_answerloop_slot(
                        &host.ctx.config,
                        &account,
                        &lane,
                        &stamp,
                        &binding,
                        AnswerLoopSlotReservation {
                            slot_index,
                            stage: Stage::Pitch,
                            round: 0,
                            parent_slot_id: None,
                            incumbent_slot_id: None,
                            challenger_slot_id: None,
                            presentation_order: None,
                            requested_route_json: "{}",
                            invocation_id: &format!("inv-disq-{order:?}-{slot_index}"),
                            input_material_id: None,
                        },
                    )
                    .unwrap()
                    .unwrap();
                assert!(
                    host.ctx
                        .store
                        .admit_answerloop_slot_launch(
                            &host.ctx.config,
                            &account,
                            &lane,
                            &stamp,
                            &binding,
                            sid,
                            now() + 60,
                        )
                        .unwrap()
                );
                host.ctx
                    .store
                    .finish_answerloop_slot(
                        &host.ctx.config,
                        &binding,
                        AnswerLoopSlotOutcome {
                            slot_id: sid,
                            observed_route_json: None,
                            execution: SlotExecution::Completed,
                            outcome: SlotOutcome::Captured,
                            decision: Some(SlotDecision::CandidateValid),
                            reason_code: "ok",
                            draft_answer: Some(text),
                            select_rationale: None,
                        },
                    )
                    .unwrap();
                sid
            };
        let s0 = reserve_and_finish_pitch(&mut host, 0, "Pitch 0 burn draft violating rule.");
        let s1 = reserve_and_finish_pitch(&mut host, 1, "Pitch 1 burn draft violating rule.");

        let sel_inv = format!("inv-disq-{order:?}-select");
        let sel_id = host
            .ctx
            .store
            .reserve_answerloop_slot(
                &host.ctx.config,
                &account,
                &lane,
                &stamp,
                &binding,
                AnswerLoopSlotReservation {
                    slot_index: 2,
                    stage: Stage::Select,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: Some(s0),
                    challenger_slot_id: Some(s1),
                    presentation_order: Some(order),
                    requested_route_json: "{}",
                    invocation_id: &sel_inv,
                    input_material_id: None,
                },
            )
            .unwrap()
            .unwrap();
        assert!(
            host.ctx
                .store
                .admit_answerloop_slot_launch(
                    &host.ctx.config,
                    &account,
                    &lane,
                    &stamp,
                    &binding,
                    sel_id,
                    now() + 60,
                )
                .unwrap()
        );
        let verdict = SelectVerdict {
            choice: crate::answerloop::SelectChoice::Tie,
            reason_code: crate::answerloop::SelectReasonCode::TieEquivalent,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: false,
            preserves_rules_b: false,
        };
        let (dec, rsn) = order.resolve_verdict(verdict, false);
        let encoded = crate::answerloop::encode_select_evidence(
            &sel_inv,
            verdict,
            "Both drafts fail required enforcement rules despite similar structure.",
        );
        host.ctx
            .store
            .finish_answerloop_slot(
                &host.ctx.config,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id: sel_id,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(dec),
                    reason_code: rsn,
                    draft_answer: None,
                    select_rationale: Some(&encoded),
                },
            )
            .unwrap();

        // Incumbent MUST be cleared in SQLite; committing s0 MUST fail closed!
        let run_rec = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
        assert_eq!(run_rec.incumbent_slot_id, None);
        assert!(
            host.ctx
                .store
                .commit_answerloop_winner(
                    &host.ctx.config,
                    &binding,
                    s0,
                    StopReason::PlanCompleted,
                    &json!({}),
                )
                .is_err(),
            "disqualified incumbent must never commit to a dispatchable payload"
        );

        // High #1: A 3rd Pitch reproducing the vetoed draft verbatim MUST be marked
        // CandidateInvalid and NEVER become incumbent or commit!
        let s2 = reserve_and_finish_pitch(&mut host, 3, "Pitch 0 burn draft violating rule.");
        let run_after_p3 = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
        assert_eq!(run_after_p3.incumbent_slot_id, None);
        assert!(
            host.ctx
                .store
                .commit_answerloop_winner(
                    &host.ctx.config,
                    &binding,
                    s2,
                    StopReason::PlanCompleted,
                    &json!({}),
                )
                .is_err(),
            "3rd pitch reproducing vetoed text verbatim must never commit"
        );

        let slots = host.ctx.store.answerloop_slots(op.id).unwrap();
        assert_eq!(
            next_directive(&run_rec.plan, &slots, 6, now()),
            LoopDirective::CloseNoWinner {
                stop_reason: StopReason::NoValidCandidate,
            }
        );
        host.ctx
            .store
            .close_answerloop_without_winner(
                &host.ctx.config,
                &binding,
                StopReason::NoValidCandidate,
                false,
            )
            .unwrap();
        let closed = host.ctx.store.operation(op.id).unwrap().unwrap();
        assert!(
            closed.payload.is_none(),
            "no dispatchable payload may exist"
        );
        assert_ne!(closed.state, "generated");
        drop(lane);
        drop(account);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_once_allows_genuine_one_call_pitch_override() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-default-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.max_attempts_per_work = 6.into();
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe.clone();
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    // Apply an in-memory 1-call AnswerLoop plan (1 Pitch, 0 Sharpen, max_calls_per_run=1)
    // to verify `--once` enforces the 1-call allowance rather than rejecting AnswerLoop
    // unconditionally. (Config::load separately rejects 1/0 + stage overrides at load time.)
    host.ctx.config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 1,
        max_sharpen_rounds: 0,
        max_calls_per_run: Some(1),
        pitch_model: Some(crate::config::StageModelOverride {
            harness: Harness::Hermes,
            executable: exe,
            provider: None,
            model: "fixture-pitch-override".into(),
            reasoning: host.ctx.config.capabilities.answer.model.reasoning.clone(),
            hermes_api_url: host
                .ctx
                .config
                .capabilities
                .answer
                .model
                .hermes_api_url
                .clone(),
            omp: None,
        }),
        slot_timeout_seconds: Some(30),
        run_timeout_seconds: Some(120),
        ..AnswerLoopConfig::default()
    });
    assert_eq!(
        host.ctx
            .config
            .effective_answer_loop()
            .unwrap()
            .max_calls_per_run,
        1
    );
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    let submitted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let server = spawn_mock_minepoa(
        listener,
        host.ctx.config.network.address.clone(),
        host.ctx.config.network.chain.clone(),
        Arc::clone(&submitted),
        Arc::clone(&submit_count),
    );

    tokio::time::timeout(Duration::from_secs(15), host.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    let calls = std::fs::read_to_string(&counter).unwrap_or_default();
    assert_eq!(
        calls.lines().count(),
        1,
        "1-pitch/0-sharpen plan with pitch_model override must execute exactly 1 call under --once"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 1);
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_slot_deadline_starts_at_launch_after_pending_contention() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        slot_timeout_seconds: Some(3),
        run_timeout_seconds: Some(60),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);

    // Fake Hermes interpreter that records stdin payload metadata and sleeps 1.0s
    // during inference so a truncated preflight-based 3s deadline would fail after a
    // 3.3s Pending wait, while a fresh 3s launch-based deadline succeeds with headroom.
    let captured_meta = temp.path().join("captured_meta.json");
    let interpreter = temp.path().join("slow-hermes-interpreter.py");
    let py = format!(
        r#"#!/usr/bin/env python3
import json, sys, time
raw = sys.stdin.read()
payload = json.loads(raw)
with open({meta:?}, "w") as f:
    json.dump({{
        "timeout_seconds": payload.get("timeout_seconds"),
        "deadline_unix_ms": payload.get("deadline_unix_ms"),
        "started_ms": int(time.time() * 1000),
    }}, f)
time.sleep(1.0)
inv_id = payload.get("invocation_id", "run-1")
out = json.dumps({{
    "answer": "Pitch draft explains burn with launch-scoped deadline and durable proof.",
    "score": None,
    "reasoning": None,
}})
print(json.dumps({{
    "provider": "openai-codex",
    "model": payload.get("model", "fixture-model"),
    "reasoning_effort": payload.get("reasoning", "high"),
    "run_id": inv_id,
    "native_turn_id": f"{{inv_id}}:{{inv_id}}:00000001",
    "fallback_used": False,
    "tool_count": 0,
    "output": out,
}}))
"#,
        meta = captured_meta.to_str().unwrap(),
    );
    std::fs::write(&interpreter, py).unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let executable = temp.path().join("fake-slow-hermes");
    let command = serde_json::to_string(&vec![
        interpreter.to_str().unwrap(),
        "-I",
        "-c",
        "fixture-native",
    ])
    .unwrap();
    std::fs::write(&executable, format!("#!/bin/sh\nprintf '%s' '{command}'\n")).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();

    host.ctx.config.capabilities.answer.model.executable = executable;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    identity_fixture(&mut host, &listener).await;
    let obs = crate::runtime::host::tests::observation(&host, LaneId::Answer);
    let challenge = Challenge {
        epoch: 42,
        words: vec!["burn".into()],
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-42".into(),
    };
    let mut slot = AnswerLoopSlot::default();
    assert!(
        host.begin_answerloop(&mut slot, &challenge, "42:fp-42", None, &obs)
            .unwrap()
    );
    let op_id = slot.run.as_ref().unwrap().op.id;

    // Wait for Slot 0 preflight -> Pending.
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let preflight_done_at = now();

    // Simulate Judge / MinePOA contention holding the slot in Pending for longer than
    // `slot_timeout_seconds` (3.3s > 3s) while `run_timeout_seconds` (60s) still has headroom.
    tokio::time::sleep(Duration::from_millis(3300)).await;
    host.collect_answerloop(&mut slot).unwrap();
    let pending = slot
        .pending_slot()
        .expect("pending slot must stay alive within run_deadline_at despite exceeding slot_timeout_seconds");
    let key = pending.key.clone();
    let rev = pending.lane_config_revision.to_owned();
    let fresh_obs = crate::runtime::host::tests::observation(&host, LaneId::Answer);
    slot.launch_matched(&mut host, key, fresh_obs, rev).unwrap();
    assert!(slot.busy(), "Slot 0 must now be Running");

    // Verify persisted `operation_evidence.model_deadline` was anchored to `launch_at`, not preflight.
    let slots_at_launch = host.ctx.store.answerloop_slots(op_id).unwrap();
    let launch_at = slots_at_launch[0]
        .launch_at
        .expect("admitted slot must persist launch_at");
    let run_deadline_at = host
        .ctx
        .store
        .answerloop_run(op_id)
        .unwrap()
        .unwrap()
        .run_deadline_at;
    let persisted_model_deadline: Option<i64> =
        rusqlite::Connection::open(host.ctx.config.state_dir.join("state.sqlite3"))
            .unwrap()
            .query_row(
                "SELECT model_deadline FROM operation_evidence WHERE operation_id=?1",
                [op_id],
                |r| r.get(0),
            )
            .unwrap();
    let persisted_model_deadline =
        persisted_model_deadline.expect("operation_evidence.model_deadline must be set on launch");
    assert!(
        persisted_model_deadline >= launch_at + 3 && persisted_model_deadline <= run_deadline_at,
        "persisted model_deadline ({persisted_model_deadline}) must be anchored at launch_at ({launch_at}) + 3s and <= run_deadline_at ({run_deadline_at})"
    );
    assert!(
        persisted_model_deadline > preflight_done_at + 3,
        "persisted model_deadline ({persisted_model_deadline}) must exceed stale preflight deadline ({})",
        preflight_done_at + 3
    );

    // Wait for Slot 0's 1.0s inference to finish cleanly within its fresh 3s launch budget.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            host.collect_answerloop(&mut slot).unwrap();
            let slots = host.ctx.store.answerloop_slots(op_id).unwrap();
            if slots[0].execution != SlotExecution::Reserved {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let slots = host.ctx.store.answerloop_slots(op_id).unwrap();
    assert_eq!(slots[0].execution, SlotExecution::Completed);
    assert_eq!(slots[0].outcome, SlotOutcome::Captured);
    assert_eq!(slots[0].decision, Some(SlotDecision::CandidateValid));

    let meta: Value =
        serde_json::from_str(&std::fs::read_to_string(&captured_meta).unwrap()).unwrap();
    assert_eq!(
        meta["timeout_seconds"].as_u64(),
        Some(3),
        "Hermes bridge must receive the full launch-scoped slot_timeout_seconds"
    );
    let started_ms = meta["started_ms"].as_u64().unwrap();
    let deadline_unix_ms = meta["deadline_unix_ms"].as_u64().unwrap();
    assert!(
        deadline_unix_ms >= started_ms + 1500,
        "Hermes deadline_unix_ms ({deadline_unix_ms}) must be freshly anchored at launch ({started_ms})"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_pending_slot_retires_when_run_deadline_elapses_and_clamps_budget() {
    let past = now() - 1;
    assert!(
        crate::solver::ExecutionDeadline::from_budget_capped(Duration::from_secs(30), past)
            .is_none()
    );
    let cap = now() + 5;
    let clamped =
        crate::solver::ExecutionDeadline::from_budget_capped(Duration::from_secs(300), cap)
            .expect("future cap yields clamped deadline");
    assert_eq!(clamped.unix_seconds, cap);
    assert!(clamped.at <= tokio::time::Instant::now() + Duration::from_secs(5));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.model.harness = Harness::Hermes;
    config.capabilities.answer.model.model = "fixture-model".into();
    config.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    config.capabilities.answer.timeouts.model_seconds = 30;
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        slot_timeout_seconds: Some(2),
        run_timeout_seconds: Some(2),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, _stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let exe = write_fake_solver(temp.path(), &counter, None);
    host.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &host.ctx.config_path,
        toml::to_string(&host.ctx.config).unwrap(),
    )
    .unwrap();
    host.reload().unwrap();
    host.ctx
        .store
        .runtime_state(&host.ctx.config, false)
        .unwrap();

    identity_fixture(&mut host, &listener).await;
    let obs = crate::runtime::host::tests::observation(&host, LaneId::Answer);
    let challenge = Challenge {
        epoch: 42,
        words: vec!["burn".into()],
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-42".into(),
    };
    let mut slot = AnswerLoopSlot::default();
    assert!(
        host.begin_answerloop(&mut slot, &challenge, "42:fp-42", None, &obs)
            .unwrap()
    );
    let op_id = slot.run.as_ref().unwrap().op.id;

    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Wait past the 2s run_deadline_at; pending slot must retire cleanly as NotStarted
    // without ever launching the model.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    host.collect_answerloop(&mut slot).unwrap();
    assert!(slot.pending_slot().is_none());
    let slots = host.ctx.store.answerloop_slots(op_id).unwrap();
    assert_eq!(slots[0].execution, SlotExecution::NotStarted);
    assert_eq!(slots[0].outcome, SlotOutcome::NotStarted);
    assert!(slots[0].launch_at.is_none());
    assert!(!counter.exists(), "expired run must never launch model");
}

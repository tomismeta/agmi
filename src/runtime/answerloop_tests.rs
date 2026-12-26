use super::*;
use crate::config::{AnswerLoopConfig, Harness};
use crate::runtime::host::tests::{fixture_with, identity_fixture, reply};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt;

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

    let inspected = host.ctx.store.inspect(op_id).unwrap();
    assert_eq!(inspected["private"], true);
    assert_eq!(inspected["answerloop"]["status"], "completed_winner");
    assert_eq!(inspected["answerloop"]["stop_reason"], "plan_completed");
    assert_eq!(
        inspected["answerloop"]["slots"].as_array().unwrap().len(),
        5
    );
    assert!(inspected["answerloop"]["winner_proof_digest"].is_string());
    let sel_slot = &inspected["answerloop"]["slots"][2];
    assert_eq!(sel_slot["stage"], "select");
    assert!(sel_slot["rubric_verdict"]["grade_a"].is_u64());
    assert!(sel_slot["rubric_verdict"]["grade_b"].is_u64());
    assert_eq!(sel_slot["rubric_verdict"]["preserves_rules_a"], true);
    assert_eq!(sel_slot["rubric_verdict"]["preserves_rules_b"], true);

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

    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(slot.pending_slot().is_some());
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &obs))
        .unwrap();
    assert!(slot.busy(), "Slot 0 must now be Running");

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

    std::fs::write(&release, b"go").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.occupied() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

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

    tokio::time::timeout(Duration::from_secs(15), async {
        while slot.occupied() {
            host.collect_answerloop(&mut slot).unwrap();
            if slot.pending_slot().is_some() {
                slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &obs))
                    .unwrap();
            } else {
                host.advance_answerloop(&mut slot, LoopInput::Cached(&challenge, &obs))
                    .unwrap();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let op = host.ctx.store.operation(op_id).unwrap().unwrap();
    assert_eq!(op.state, "generated");
    assert!(host.can_reuse_answer_payload(op_id).unwrap());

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

    tokio::time::timeout(Duration::from_secs(10), host.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !counter.exists(),
        "--once must never start a fresh multi-call AnswerLoop"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 0);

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
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        host.ctx
            .store
            .admit_answerloop_slot_launch(
                LaneAdmissionContext {
                    config: &host.ctx.config,
                    account: &account,
                    lane_guard: &lane,
                    stamp: &stamp,
                },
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
                        },
                    )
                    .unwrap()
                    .unwrap();
                assert!(
                    host.ctx
                        .store
                        .admit_answerloop_slot_launch(
                            LaneAdmissionContext {
                                config: &host.ctx.config,
                                account: &account,
                                lane_guard: &lane,
                                stamp: &stamp,
                            },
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
                },
            )
            .unwrap()
            .unwrap();
        assert!(
            host.ctx
                .store
                .admit_answerloop_slot_launch(
                    LaneAdmissionContext {
                        config: &host.ctx.config,
                        account: &account,
                        lane_guard: &lane,
                        stamp: &stamp,
                    },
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
            spool: None,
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

    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let preflight_done_at = now();

    tokio::time::sleep(Duration::from_millis(3300)).await;
    host.collect_answerloop(&mut slot).unwrap();
    assert!(
        slot.pending_slot().is_some(),
        "pending slot must stay alive within run_deadline_at despite exceeding slot_timeout_seconds"
    );
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &obs))
        .unwrap();
    assert!(slot.busy(), "Slot 0 must now be Running");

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

    tokio::time::sleep(Duration::from_millis(2500)).await;
    host.collect_answerloop(&mut slot).unwrap();
    assert!(slot.pending_slot().is_none());
    let slots = host.ctx.store.answerloop_slots(op_id).unwrap();
    assert_eq!(slots[0].execution, SlotExecution::NotStarted);
    assert_eq!(slots[0].outcome, SlotOutcome::NotStarted);
    assert!(slots[0].launch_at.is_none());
    assert!(!counter.exists(), "expired run must never launch model");
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_survives_mid_run_challenge_and_identity_outage_without_stalling() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.identity.read_http_seconds = 2;
    config.identity.permit_ttl_seconds = Some(1);
    config.identity.retry_seconds = 1;
    config.identity.backoff_max_seconds = 2;
    config.identity.jitter_seconds = 0;
    config.capabilities.answer.timeouts.read_http_seconds = 2;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 1;
    config.capabilities.answer.schedule.discovery_retry_seconds = Some(1);
    config
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(2);
    config.capabilities.answer.schedule.jitter_seconds = 0;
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
        run_timeout_seconds: Some(60),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, stop) = fixture_with(config);
    let counter = temp.path().join("calls.txt");
    let interpreter = temp.path().join("outage-hermes-interpreter.py");
    let py = format!(
        r#"#!/usr/bin/env python3
import json, os, sys, time
raw = sys.stdin.read()
counter_path = {counter:?}
n = 0
if os.path.exists(counter_path):
    with open(counter_path) as f:
        n = int(f.read().strip() or "0")
# Signal launch, not completion: ordinary discovery can refresh the challenge
# during the slow first pitch, before the targeted read is needed.
n += 1
with open(counter_path + ".next", "w") as f:
    f.write(str(n))
os.replace(counter_path + ".next", counter_path)
if n == 1:
    time.sleep(1.3)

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
    def rank(text):
        if "Sharpened winning draft" in text:
            return 3
        if "Pitch draft 2" in text:
            return 2
        return 1
    ra, rb = rank(req["candidate_a"]), rank(req["candidate_b"])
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
        "rationale": "Selected candidate provides stronger mechanism and clearer precision.",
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
        counter = counter.to_str().unwrap(),
    );
    std::fs::write(&interpreter, py).unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let executable = temp.path().join("fake-outage-hermes");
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

    let submitted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let post_outage_challenge_checks = Arc::new(AtomicUsize::new(0));
    let post_outage_identity_checks = Arc::new(AtomicUsize::new(0));
    let address = host.ctx.config.network.address.clone();
    let chain = host.ctx.config.network.chain.clone();
    let counter_for_server = counter.clone();
    let submitted_srv = Arc::clone(&submitted);
    let submit_count_srv = Arc::clone(&submit_count);
    let post_chal_srv = Arc::clone(&post_outage_challenge_checks);
    let post_id_srv = Arc::clone(&post_outage_identity_checks);

    let server = tokio::spawn(async move {
        let mut rejected_challenge = false;
        let mut rejected_identity = false;
        let mut refreshed = false;
        loop {
            let Ok((stream, req)) =
                tokio::time::timeout(Duration::from_secs(12), accept_full(&listener)).await
            else {
                break;
            };
            let calls: usize = std::fs::read_to_string(&counter_for_server)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            let first_line = req.lines().next().unwrap_or("");
            let challenge = first_line.contains("/challenge");
            if first_line.starts_with("POST ") {
                if let Some((_, body)) = req.split_once("\r\n\r\n")
                    && let Ok(val) = serde_json::from_str::<Value>(body)
                    && let Some(ans) = val["answer"].as_str()
                {
                    submitted_srv.lock().unwrap().push(ans.to_owned());
                }
                let idx = submit_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                reply(
                    stream,
                    202,
                    None,
                    json!({
                        "ok": true,
                        "status": "queued",
                        "job_id": format!("job-outage-{idx}"),
                    }),
                )
                .await;
            } else if calls >= 1
                && ((challenge && !rejected_challenge) || (!challenge && !rejected_identity))
            {
                rejected_challenge |= challenge;
                rejected_identity |= !challenge;
                reply(
                    stream,
                    503,
                    None,
                    json!({"ok": false, "error": "upstream_outage"}),
                )
                .await;
            } else if challenge {
                if rejected_challenge && !refreshed {
                    assert_eq!(calls, 1, "no new inference until challenge recovery");
                    refreshed = true;
                }
                if calls >= 5 && refreshed {
                    post_chal_srv.fetch_add(1, Ordering::SeqCst);
                }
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
            } else {
                if calls >= 1 {
                    post_id_srv.fetch_add(1, Ordering::SeqCst);
                }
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
    });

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

    let loop_res = tokio::time::timeout(Duration::from_secs(10), host.run_loop(false)).await;
    stopper.abort();
    server.abort();
    loop_res
        .expect("AnswerLoop stalled during mid-run /challenge + /identity outage")
        .unwrap();

    let calls: usize = std::fs::read_to_string(&counter)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        calls, 5,
        "all 5 AnswerLoop slots must complete despite mid-run outage"
    );
    assert_eq!(submit_count.load(Ordering::SeqCst), 1);
    assert!(
        post_outage_challenge_checks.load(Ordering::SeqCst) >= 1,
        "final submission must still perform fresh /challenge revalidation after outage lifts"
    );
    assert!(
        post_outage_identity_checks.load(Ordering::SeqCst) >= 1,
        "final submission must still require fresh /identity verification after outage lifts"
    );
    assert_eq!(
        submitted.lock().unwrap().as_slice(),
        &["Sharpened winning draft explains burn with airtight state machine precision."]
    );
}

#[cfg(unix)]
async fn rotation_fixture(
    listener: &tokio::net::TcpListener,
    mine: Mode,
) -> (tempfile::TempDir, HostAccess, watch::Sender<bool>) {
    let addr = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{addr}");
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = mine;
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
        run_timeout_seconds: Some(120),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut host, stop) = fixture_with(config);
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
    identity_fixture(&mut host, listener).await;
    (temp, host, stop)
}

async fn pending_pitch(host: &mut HostAccess) -> (AnswerLoopSlot, Challenge, Observation, i64) {
    let obs = crate::runtime::host::tests::observation(host, LaneId::Answer);
    let words = vec!["burn".to_owned()];
    let challenge = Challenge {
        epoch: 42,
        fingerprint: digest(serde_json::to_vec(&(42u64, &words, 10usize, 200usize)).unwrap()),
        words,
        answered: false,
        min_chars: 10,
        max_chars: 200,
    };
    let mut slot = AnswerLoopSlot::default();
    let key = format!("42:{}", challenge.fingerprint);
    assert!(
        host.begin_answerloop(&mut slot, &challenge, &key, None, &obs)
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
    (slot, challenge, obs, op_id)
}

#[tokio::test]
async fn newer_mine_epoch_vetoes_answerloop_spend_with_fresh_answer_cache() {
    for between_slots in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (temp, mut host, _stop) = rotation_fixture(&listener, Mode::ReadOnly).await;
        std::fs::write(temp.path().join("release"), b"go").unwrap();
        let (mut slot, challenge, obs, op_id) = pending_pitch(&mut host).await;
        let input = LoopInput::Cached(&challenge, &obs);
        if between_slots {
            slot.launch_pending(&mut host, input).unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while slot.busy() {
                    host.collect_answerloop(&mut slot).unwrap();
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        host.store.defer_until(LaneId::Mine, 0).unwrap();
        host.stage_ordinary_challenge(LaneId::Mine);
        host.flush_staged_ordinary_challenge().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (stream, _) = accept_full(&listener).await;
            reply(stream, 200, None, json!({"epoch":43,"words":["next"],"min_chars":10,"max_chars":200,"answered":false})).await;
            while host.lanes.mine.has_read() {
                host.collect().await.unwrap();
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        if between_slots {
            host.advance_answerloop(&mut slot, input).unwrap();
        } else {
            slot.launch_pending(&mut host, input).unwrap();
        }
        assert_eq!(
            host.store.operation(op_id).unwrap().unwrap().state,
            "discarded"
        );
        let slots = host.store.answerloop_slots(op_id).unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].launch_at.is_some(), between_slots);
        assert_eq!(temp.path().join("calls.txt").exists(), between_slots);
    }
}

#[tokio::test]
async fn stale_pitch_uses_due_ordinary_poll_without_a_second_blocking_read() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (temp, mut host, _stop) = rotation_fixture(&listener, Mode::Off).await;
    let (slot, challenge, mut obs, op_id) = pending_pitch(&mut host).await;
    obs.admit_before = Instant::now();
    host.lanes.answer =
        crate::runtime::answer::AnswerLane::with_loop_for_test(slot, challenge, obs);
    host.store.defer_until(LaneId::Answer, 0).unwrap();
    host.plan().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let (stream, _) = accept_full(&listener).await;
        reply(
            stream,
            200,
            None,
            json!({"epoch":42,"words":["burn"],"min_chars":10,"max_chars":200,"answered":false}),
        )
        .await;
        while host.lanes.answer.has_read() {
            host.collect().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    host.plan().unwrap();
    assert!(
        !host.lanes.answer.has_read(),
        "one current poll satisfies both needs"
    );
    assert!(
        host.store.answerloop_slots(op_id).unwrap()[0]
            .launch_at
            .is_some()
    );
    std::fs::write(temp.path().join("release"), b"go").unwrap();
    host.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_waits_for_refresh_before_spending_on_a_rotated_prompt() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (temp, mut host, _stop) = rotation_fixture(&listener, Mode::Off).await;
    let counter = temp.path().join("calls.txt");
    std::fs::write(temp.path().join("release"), b"go").unwrap();
    let lane = LaneId::Answer;
    let (mut slot, challenge, obs, op_id) = pending_pitch(&mut host).await;
    let mut stale = obs.clone();
    stale.admit_before = Instant::now();
    let read_key = HostContext::discovery_key(lane);
    host.store.fail_read(&read_key, 60, 60, 0).unwrap();
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &stale))
        .unwrap();
    assert!(slot.pending_slot().is_some());
    assert!(!host.has_staged_challenge(lane));
    assert!(
        host.store.answerloop_slots(op_id).unwrap()[0]
            .launch_at
            .is_none()
    );
    host.store.reset_read(&read_key).unwrap();

    slot.launch_pending(&mut host, LoopInput::Reading).unwrap();
    assert!(slot.pending_slot().is_some());
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &obs))
        .unwrap();
    assert!(slot.busy());
    assert!(!host.has_staged_challenge(lane));
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.busy() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // The ordinary poll is far in the future. The occupied loop must stage a
    // targeted read instead of reserving the next pitch on expired evidence.
    host.store.defer(lane, 3600).unwrap();
    host.lanes.answer =
        crate::runtime::answer::AnswerLane::with_loop_for_test(slot, challenge, stale);
    host.store.fail_read(&read_key, 60, 60, 0).unwrap();
    host.lanes
        .answer
        .plan(&mut AnswerServices::new(&mut host.ctx))
        .unwrap();
    assert!(!host.has_staged_challenge(lane));
    assert_eq!(host.store.answerloop_slots(op_id).unwrap().len(), 1);
    host.store.reset_read(&read_key).unwrap();
    host.lanes
        .answer
        .plan(&mut AnswerServices::new(&mut host.ctx))
        .unwrap();
    assert_eq!(host.store.answerloop_slots(op_id).unwrap().len(), 1);
    host.flush_staged_ordinary_challenge().unwrap();
    assert!(host.lanes.answer.has_read());
    tokio::time::timeout(Duration::from_secs(5), async {
        let (stream, req) = accept_full(&listener).await;
        assert!(req.lines().next().unwrap().contains("/challenge"));
        reply(
            stream,
            200,
            None,
            json!({"epoch":42,"words":["new"],"min_chars":10,"max_chars":200,"answered":false}),
        )
        .await;
        while host.lanes.answer.has_read() {
            host.collect().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!host.lanes.answer.answerloop_occupied());
    let op = host.store.operation(op_id).unwrap().unwrap();
    assert_eq!(op.state, "discarded");
    assert!(op.payload.is_none());
    assert_eq!(host.store.answerloop_slots(op_id).unwrap().len(), 1);
    assert_eq!(std::fs::read_to_string(counter).unwrap(), "1");
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_opportunistically_retires_monotonically_and_ignores_stale_older_epoch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (temp, mut host, _stop) = rotation_fixture(&listener, Mode::Off).await;
    let counter = temp.path().join("calls.txt");
    let release = temp.path().join("release");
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

    let stale_old_epoch = Challenge {
        epoch: 41,
        words: vec!["old".into()],
        answered: true,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-41".into(),
    };
    host.observe_answerloop_challenge(&mut slot, &stale_old_epoch)
        .unwrap();
    assert!(slot.occupied(), "stale older epoch must not close run");
    assert!(
        slot.pending_slot().is_some(),
        "stale older epoch must not retire pending slot"
    );

    host.observe_answerloop_challenge(&mut slot, &challenge)
        .unwrap();
    assert!(slot.occupied());
    assert!(slot.pending_slot().is_some());

    let newer_epoch = Challenge {
        epoch: 43,
        words: vec!["next".into()],
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-43".into(),
    };
    host.observe_answerloop_challenge(&mut slot, &newer_epoch)
        .unwrap();
    assert!(!slot.occupied(), "newer epoch must close pending run");
    let op = host.ctx.store.operation(op_id).unwrap().unwrap();
    assert_eq!(op.state, "discarded");
    let slots = host.ctx.store.answerloop_slots(op_id).unwrap();
    assert_eq!(slots[0].execution, SlotExecution::NotStarted);
    assert_eq!(slots[0].outcome, SlotOutcome::NotStarted);
    assert!(!counter.exists(), "superseded pending slot must not launch");

    let challenge_43 = Challenge {
        epoch: 43,
        words: vec!["burn".into()],
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: "fp-43b".into(),
    };
    let obs2 = crate::runtime::host::tests::observation(&host, LaneId::Answer);
    assert!(
        host.begin_answerloop(&mut slot, &challenge_43, "43:fp-43b", None, &obs2)
            .unwrap()
    );
    let op_id_2 = slot.run.as_ref().unwrap().op.id;
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge_43, &obs2))
        .unwrap();
    assert!(slot.busy());

    let answered_43 = Challenge {
        answered: true,
        ..challenge_43.clone()
    };
    host.observe_answerloop_challenge(&mut slot, &answered_43)
        .unwrap();
    assert!(slot.busy());
    std::fs::write(&release, b"go").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.occupied() {
            host.collect_answerloop(&mut slot).unwrap();
            host.advance_answerloop(&mut slot, LoopInput::Missing)
                .unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let op2 = host.ctx.store.operation(op_id_2).unwrap().unwrap();
    assert_eq!(
        op2.state, "discarded",
        "superseded run must close discarded without model_unknown"
    );
    let slots2 = host.ctx.store.answerloop_slots(op_id_2).unwrap();
    assert_eq!(
        slots2.len(),
        1,
        "must skip all subsequent slots after running slot completes"
    );
    assert_eq!(slots2[0].execution, SlotExecution::Completed);
}

#[cfg(unix)]
#[tokio::test]
async fn answerloop_401_rejection_fences_launch_and_pending_telemetry_projects_accurately() {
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
        run_timeout_seconds: Some(120),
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
    let run_deadline_at = slot.run.as_ref().unwrap().run_deadline_at;

    tokio::time::timeout(Duration::from_secs(5), async {
        while slot.pending_slot().is_none() {
            host.collect_answerloop(&mut slot).unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let status_pending = host.ctx.store.status(&host.ctx.config).unwrap();
    assert_eq!(
        status_pending["work"]["answer"]["phase"],
        "awaiting_admission"
    );
    assert_eq!(
        status_pending["work"]["answer"]["reason"],
        "awaiting_admission"
    );
    let captured_row = status_pending["captured_work"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["operation_id"] == op_id)
        .expect("loop_active operation in captured_work");
    assert_eq!(
        captured_row["pending_execution_deadline"].as_i64(),
        Some(run_deadline_at)
    );
    assert_eq!(captured_row["diagnostic"]["state"], "awaiting_admission");

    let health_before_deadline = crate::health::evaluate(
        &host.ctx.config,
        crate::health::Options::default(),
        &status_pending,
        run_deadline_at - 10,
    );
    assert_eq!(
        health_before_deadline["work"]["answer"]["intervention"]["reason"],
        "model_launch_awaiting_admission"
    );
    let health_at_deadline = crate::health::evaluate(
        &host.ctx.config,
        crate::health::Options::default(),
        &status_pending,
        run_deadline_at,
    );
    assert_eq!(
        health_at_deadline["work"]["answer"]["intervention"]["reason"],
        "pending_model_execution_expired"
    );

    let id_policy = host.ctx.identity_policy();
    host.ctx
        .store
        .complete_identity_read(
            Some(401),
            Some("authentication"),
            HostedIdentityOutcome::AuthenticationFailed,
            id_policy,
        )
        .unwrap();
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &obs))
        .unwrap();
    assert!(
        !slot.busy() && slot.pending_slot().is_some(),
        "authoritative 401 rejection must fence AnswerLoop slot launch"
    );
    assert!(!counter.exists(), "fenced slot must never spawn model");

    host.ctx
        .store
        .complete_identity_read(Some(200), None, HostedIdentityOutcome::Verified, id_policy)
        .unwrap();
    slot.launch_pending(&mut host, LoopInput::Cached(&challenge, &obs))
        .unwrap();
    assert!(slot.busy(), "verified identity must allow slot launch");

    let status_running = host.ctx.store.status(&host.ctx.config).unwrap();
    assert_eq!(status_running["work"]["answer"]["phase"], "preparing");
    assert_eq!(status_running["work"]["answer"]["reason"], "model_running");
    let running_row = status_running["captured_work"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["operation_id"] == op_id)
        .unwrap();
    assert!(running_row["pending_execution_deadline"].is_null());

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
    let ev: Option<String> =
        rusqlite::Connection::open(host.ctx.config.state_dir.join("state.sqlite3"))
            .unwrap()
            .query_row(
                "SELECT evidence FROM operation_evidence WHERE operation_id=?1",
                [op_id],
                |r| r.get(0),
            )
            .unwrap();
    assert!(
        ev.is_none(),
        "slot finish must clear operation_evidence.evidence"
    );
}

#[test]
fn transient_sqlite_busy_and_locked_errors_are_detected_for_c14_commit_retry() {
    let busy = anyhow::Error::new(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::DatabaseBusy,
            extended_code: rusqlite::ffi::SQLITE_BUSY,
        },
        None,
    ));
    let locked = anyhow::Error::new(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::DatabaseLocked,
            extended_code: rusqlite::ffi::SQLITE_LOCKED,
        },
        None,
    ));
    let constraint = anyhow::Error::new(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::ConstraintViolation,
            extended_code: rusqlite::ffi::SQLITE_CONSTRAINT,
        },
        None,
    ));
    assert!(is_transient_sqlite_error(&busy));
    assert!(is_transient_sqlite_error(&locked));
    assert!(!is_transient_sqlite_error(&constraint));
    assert!(!is_transient_sqlite_error(&anyhow::anyhow!(
        "fatal continuity"
    )));
}

#[test]
fn status_projects_sanitized_answerloop_progress_neon_c9_fault_and_epoch_filter() {
    let mut cfg = Config::default();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    cfg.capabilities.answer.preparation.max_attempts_per_work = 6.into();
    cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        ..AnswerLoopConfig::default()
    });
    let (_temp, mut host, _stop) = fixture_with(cfg);
    let cfg = host.ctx.config.clone();
    let words = vec!["state".to_owned(), "journal".to_owned()];
    let fingerprint =
        crate::store::digest(serde_json::to_vec(&(91u64, &words, 10usize, 200usize)).unwrap());
    let work_key = format!("91:{fingerprint}");
    let challenge = Challenge {
        epoch: 91,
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
        "model": &cfg.capabilities.answer.model,
        "lane_revision": stamp.lane_config_revision,
        "producer_revision": cfg.producer_revision(LaneId::Answer).unwrap(),
    });
    let (op, binding) = host
        .ctx
        .store
        .begin_answerloop_preparation(
            &cfg,
            &account,
            &lane,
            &stamp,
            AnswerLoopRunDraft {
                work_key: &work_key,
                epoch: 91,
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
            &cfg,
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
                requested_route_json: "{\"harness\":\"omp\",\"model\":\"test\"}",
                invocation_id: "inv-c9-0",
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        host.ctx
            .store
            .admit_answerloop_slot_launch(
                LaneAdmissionContext {
                    config: &cfg,
                    account: &account,
                    lane_guard: &lane,
                    stamp: &stamp,
                },
                &binding,
                s0,
                now() + 60,
            )
            .unwrap()
    );
    host.ctx
        .store
        .finish_answerloop_slot(
            &cfg,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: s0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "captured",
                draft_answer: Some("PRIVATE_DRAFT_CANARY_999 state journal answer."),
                select_rationale: None,
            },
        )
        .unwrap();

    let s1 = host
        .ctx
        .store
        .reserve_answerloop_slot(
            &cfg,
            &account,
            &lane,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 1,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{\"harness\":\"omp\",\"model\":\"test\"}",
                invocation_id: "inv-c9-1",
            },
        )
        .unwrap()
        .unwrap();
    host.ctx
        .store
        .finish_answerloop_slot(
            &cfg,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: s1,
                observed_route_json: None,
                execution: SlotExecution::NotStarted,
                outcome: SlotOutcome::NotStarted,
                decision: None,
                reason_code: "executable_unavailable",
                draft_answer: None,
                select_rationale: None,
            },
        )
        .unwrap();

    let _s2_unlaunched = host
        .ctx
        .store
        .reserve_answerloop_slot(
            &cfg,
            &account,
            &lane,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 2,
                stage: Stage::Sharpen,
                round: 1,
                parent_slot_id: Some(s0),
                incumbent_slot_id: Some(s0),
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-c9-2",
            },
        )
        .unwrap()
        .unwrap();

    let mut status = host.ctx.store.status(&cfg).unwrap();
    let al = &status["work"]["answer"]["answerloop"];
    assert_eq!(al["operation_id"], op.id);
    assert_eq!(al["epoch"], 91);
    assert_eq!(al["status"], "active");
    assert_eq!(
        al["slots_executed"], 1,
        "unlaunched reserved slot must not count as executed"
    );
    assert_eq!(al["slots_recorded"], 3);
    assert_eq!(al["current_stage"], "sharpen");
    assert_eq!(al["has_incumbent"], true);
    assert_eq!(al["last_prelaunch_fault"], "executable_unavailable");
    assert!(
        !status.to_string().contains("PRIVATE_DRAFT_CANARY_999"),
        "public status projection must never leak draft text"
    );
    let epoch_rep = host
        .ctx
        .store
        .epoch_page(91, true, &[], None, 10, false)
        .unwrap();
    assert_eq!(
        epoch_rep["rows"][0]["answerloop"]["slots_executed"], 1,
        "epoch summary must match ObservedSlot::charges_budget and exclude unlaunched reserved slots"
    );

    crate::health::compact_diagnostics(&mut status);
    assert_eq!(
        status["work"]["answer"]["answerloop"]["last_prelaunch_fault"],
        "executable_unavailable"
    );
    assert!(!status.to_string().contains("PRIVATE_DRAFT_CANARY_999"));

    {
        let conn = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        conn.execute(
            "UPDATE answerloop_slot SET reason_code='ARBITRARY_SECRET_TEXT_999' WHERE id=?1",
            [s1],
        )
        .unwrap();
        conn.execute(
            "UPDATE answerloop_run SET stop_reason='ARBITRARY_STOP_TEXT_999' WHERE operation_id=?1",
            [op.id],
        )
        .unwrap();
    }
    let sanitized_status = host.ctx.store.status(&cfg).unwrap();
    assert_eq!(
        sanitized_status["work"]["answer"]["answerloop"]["last_prelaunch_fault"],
        "unknown_reason"
    );
    assert_eq!(
        sanitized_status["work"]["answer"]["answerloop"]["stop_reason"],
        "unknown_reason"
    );
    assert!(
        !sanitized_status
            .to_string()
            .contains("ARBITRARY_SECRET_TEXT_999")
    );
    assert!(
        !sanitized_status
            .to_string()
            .contains("ARBITRARY_STOP_TEXT_999")
    );

    let ep91 = host
        .ctx
        .store
        .operations_list_filtered(&cfg, Some(LaneId::Answer), None, Some(91), None, 20)
        .unwrap();
    assert_eq!(ep91["operations"].as_array().unwrap().len(), 1);
    assert_eq!(ep91["operations"][0]["operation_id"], op.id);
    let ep92 = host
        .ctx
        .store
        .operations_list_filtered(&cfg, Some(LaneId::Answer), None, Some(92), None, 20)
        .unwrap();
    assert!(ep92["operations"].as_array().unwrap().is_empty());

    drop(lane);
    drop(account);
}

#[tokio::test]
async fn commit_pending_winner_retries_exact_winner_after_real_sqlite_busy_lock() {
    let mut cfg = Config::default();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    cfg.capabilities.answer.preparation.max_attempts_per_work = 6.into();
    cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        ..AnswerLoopConfig::default()
    });
    let (_temp, mut host, _stop) = fixture_with(cfg);
    let cfg = host.ctx.config.clone();
    let words = vec!["state".to_owned(), "journal".to_owned()];
    let fingerprint =
        crate::store::digest(serde_json::to_vec(&(92u64, &words, 10usize, 200usize)).unwrap());
    let work_key = format!("92:{fingerprint}");
    let challenge = Challenge {
        epoch: 92,
        words,
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: fingerprint.clone(),
    };
    let input = host
        .ctx
        .challenge_input(LaneId::Answer, &challenge)
        .unwrap();
    let req_val = serde_json::to_value(&input).unwrap();
    let stamp = host.ctx.admission_stamp(LaneId::Answer).unwrap();
    let (account, lane) = host.ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
    let policy = json!({
        "model": &cfg.capabilities.answer.model,
        "lane_revision": stamp.lane_config_revision,
        "producer_revision": cfg.producer_revision(LaneId::Answer).unwrap(),
    });
    let (op, binding) = host
        .ctx
        .store
        .begin_answerloop_preparation(
            &cfg,
            &account,
            &lane,
            &stamp,
            AnswerLoopRunDraft {
                work_key: &work_key,
                epoch: 92,
                request: &req_val,
                frozen_request_json: "{}",
                core_guidance: "Answer concisely.",
                user_guidance: "",
                sharpen_guidance: "",
                select_guidance: "",
                rubric: "rubric",
                policy: &policy,
                retry: None,
            },
        )
        .unwrap()
        .unwrap();
    let slot_id = host
        .ctx
        .store
        .reserve_answerloop_slot(
            &cfg,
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
                invocation_id: "inv-busy-0",
            },
        )
        .unwrap()
        .unwrap();
    host.ctx
        .store
        .admit_answerloop_slot_launch(
            LaneAdmissionContext {
                config: &cfg,
                account: &account,
                lane_guard: &lane,
                stamp: &stamp,
            },
            &binding,
            slot_id,
            now() + 60,
        )
        .unwrap();
    host.ctx
        .store
        .finish_answerloop_slot(
            &cfg,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id,
                observed_route_json: Some("{}"),
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "captured",
                draft_answer: Some("state journal verified winner answer"),
                select_rationale: None,
            },
        )
        .unwrap();
    drop(lane);
    drop(account);

    let run_rec = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
    let eff = cfg.effective_answer_loop().unwrap();
    let mut slot = AnswerLoopSlot {
        run: Some(ActiveRun {
            op: op.clone(),
            binding: binding.clone(),
            challenge_fingerprint: fingerprint,
            request: input.solver,
            core_guidance: "Answer concisely.".into(),
            user_guidance: String::new(),
            sharpen_guidance: String::new(),
            select_guidance: String::new(),
            rubric: "rubric".into(),
            lane_config_revision: stamp.lane_config_revision,
            producer_revision: cfg.producer_revision(LaneId::Answer).unwrap(),
            authority_epoch: host.ctx.authority_epoch,
            run_deadline_at: run_rec.run_deadline_at,
            run_deadline_instant: tokio::time::Instant::now() + Duration::from_secs(300),
            challenge_superseded: false,
            commit_retries: 0,
            pending_winner: Some((slot_id, StopReason::PrelaunchStoppedSharpen)),
            eff,
            slot: None,
        }),
        setup_rejected: false,
    };

    let once_plan = OncePlan::capture(&mut host.ctx).unwrap();

    let db_path = cfg.state_dir.join("state.sqlite3");
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    host.ctx
        .store
        .db_for_test_busy_timeout(Duration::from_millis(25));

    slot.run.as_mut().unwrap().pending_winner = None;
    slot.finalize_stage_blocked(&mut host.ctx, Stage::Sharpen)
        .expect("transient SQLite busy on blocked-stage must defer, not error");
    let retained = slot.run.as_ref().expect("active run must stay retained");
    assert_eq!(retained.commit_retries, 1);
    assert_eq!(
        retained.pending_winner,
        Some((slot_id, StopReason::PrelaunchStoppedSharpen)),
        "pending_winner must preserve exact (slot_id, stop_reason) across transient contention"
    );

    slot.run.as_mut().unwrap().commit_retries = 5;
    let exhausted_err = slot
        .finalize_stage_blocked(&mut host.ctx, Stage::Sharpen)
        .expect_err("exhausted busy retries must propagate Err, never fabricate AbortedPrelaunch");
    assert!(is_transient_sqlite_error(&exhausted_err));
    assert!(
        slot.run.is_some(),
        "in-memory run must not be removed before a durable outcome"
    );
    assert_eq!(
        host.ctx.store.operation(op.id).unwrap().unwrap().state,
        "loop_active",
        "operation must remain loop_active rather than closing as AbortedPrelaunch"
    );

    slot.run.as_mut().unwrap().commit_retries = 0;
    host.ctx.once = Some(once_plan);
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(45));
        blocker.execute_batch("ROLLBACK;").unwrap();
    });
    slot.finalize_stalled_once(&mut host.ctx)
        .expect("--once must retry brief SQLite contention and commit exact pending winner");
    releaser.join().unwrap();
    host.ctx
        .store
        .db_for_test_busy_timeout(Duration::from_secs(5));
    assert!(
        slot.run.is_none(),
        "winner commit must succeed once lock clears"
    );
    let finished_run = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
    assert_eq!(
        finished_run.stop_reason.as_deref(),
        Some(StopReason::PrelaunchStoppedSharpen.as_str()),
        "retried commit must preserve the exact original StopReason"
    );
    let finished_op = host.ctx.store.operation(op.id).unwrap().unwrap();
    assert_eq!(finished_op.state, "generated");
}

#[tokio::test]
async fn cancel_commits_pending_winner_and_failed_close_retains_run() {
    let mut cfg = Config::default();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    cfg.capabilities.answer.preparation.max_attempts_per_work = 6.into();
    cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        ..AnswerLoopConfig::default()
    });
    let (_temp, mut host, stop_tx) = fixture_with(cfg);
    let cfg = host.ctx.config.clone();

    let seed_run_with_winner = |ctx: &mut HostContext, epoch: u64, inv_id: &str| {
        let words = vec!["state".to_owned(), "journal".to_owned()];
        let fingerprint =
            crate::store::digest(serde_json::to_vec(&(epoch, &words, 10usize, 200usize)).unwrap());
        let work_key = format!("{epoch}:{fingerprint}");
        let challenge = Challenge {
            epoch,
            words,
            answered: false,
            min_chars: 10,
            max_chars: 200,
            fingerprint: fingerprint.clone(),
        };
        let input = ctx.challenge_input(LaneId::Answer, &challenge).unwrap();
        let req_val = serde_json::to_value(&input).unwrap();
        let stamp = ctx.admission_stamp(LaneId::Answer).unwrap();
        let (account, lane) = ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
        let policy = json!({
            "model": &cfg.capabilities.answer.model,
            "lane_revision": stamp.lane_config_revision,
            "producer_revision": cfg.producer_revision(LaneId::Answer).unwrap(),
        });
        let (op, binding) = ctx
            .store
            .begin_answerloop_preparation(
                &cfg,
                &account,
                &lane,
                &stamp,
                AnswerLoopRunDraft {
                    work_key: &work_key,
                    epoch,
                    request: &req_val,
                    frozen_request_json: "{}",
                    core_guidance: "Answer concisely.",
                    user_guidance: "",
                    sharpen_guidance: "",
                    select_guidance: "",
                    rubric: "rubric",
                    policy: &policy,
                    retry: None,
                },
            )
            .unwrap()
            .unwrap();
        let slot_id = ctx
            .store
            .reserve_answerloop_slot(
                &cfg,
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
                    invocation_id: inv_id,
                },
            )
            .unwrap()
            .unwrap();
        ctx.store
            .admit_answerloop_slot_launch(
                LaneAdmissionContext {
                    config: &cfg,
                    account: &account,
                    lane_guard: &lane,
                    stamp: &stamp,
                },
                &binding,
                slot_id,
                now() + 60,
            )
            .unwrap();
        ctx.store
            .finish_answerloop_slot(
                &cfg,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id,
                    observed_route_json: Some("{}"),
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "captured",
                    draft_answer: Some("state journal verified winner preserved on shutdown"),
                    select_rationale: None,
                },
            )
            .unwrap();
        drop(lane);
        drop(account);
        let run_rec = ctx.store.answerloop_run(op.id).unwrap().unwrap();
        let active = ActiveRun {
            op: op.clone(),
            binding,
            challenge_fingerprint: fingerprint,
            request: input.solver,
            core_guidance: "Answer concisely.".into(),
            user_guidance: String::new(),
            sharpen_guidance: String::new(),
            select_guidance: String::new(),
            rubric: "rubric".into(),
            lane_config_revision: stamp.lane_config_revision,
            producer_revision: cfg.producer_revision(LaneId::Answer).unwrap(),
            authority_epoch: ctx.authority_epoch,
            run_deadline_at: run_rec.run_deadline_at,
            run_deadline_instant: tokio::time::Instant::now() + Duration::from_secs(300),
            challenge_superseded: false,
            commit_retries: 0,
            pending_winner: Some((slot_id, StopReason::PrelaunchStoppedSharpen)),
            eff: cfg.effective_answer_loop().unwrap(),
            slot: None,
        };
        (op, slot_id, active)
    };

    let (op, _slot_id, mut active1) = seed_run_with_winner(&mut host.ctx, 101, "inv-cancel-p0");
    active1.commit_retries = 5;
    let mut slot = AnswerLoopSlot {
        run: Some(active1),
        setup_rejected: false,
    };

    let db_path = cfg.state_dir.join("state.sqlite3");
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    host.ctx
        .store
        .db_for_test_busy_timeout(Duration::from_millis(25));

    let err = slot
        .finalize_stage_blocked(&mut host.ctx, Stage::Sharpen)
        .expect_err("exhausted contention must propagate");
    assert!(is_transient_sqlite_error(&err));
    assert!(slot.run.is_some());

    stop_tx.send(true).unwrap();
    assert!(host.ctx.stopping());
    assert!(!host.ctx.active(LaneId::Answer).unwrap());
    assert!(host.ctx.can_persist_completed(LaneId::Answer).unwrap());
    let slots_before = host.ctx.store.answerloop_slots(op.id).unwrap().len();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        blocker.execute_batch("ROLLBACK;").unwrap();
    });
    let shutdown_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    slot.cancel(&mut host.ctx, shutdown_deadline)
        .await
        .expect("signal-triggered cancel must commit pending winner once SQLite lock clears");
    releaser.join().unwrap();
    assert!(slot.run.is_none());
    assert_eq!(
        host.ctx.store.answerloop_slots(op.id).unwrap().len(),
        slots_before,
        "signalled shutdown must never launch new slots while committing pending winner"
    );
    let run_rec = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
    assert_eq!(
        run_rec.stop_reason.as_deref(),
        Some(StopReason::PrelaunchStoppedSharpen.as_str()),
        "signalled shutdown cancel must preserve verified pending winner instead of InterruptedRecovery"
    );
    assert_eq!(
        host.ctx.store.operation(op.id).unwrap().unwrap().state,
        "generated"
    );
    stop_tx.send(false).unwrap();

    host.ctx
        .store
        .db_for_test_busy_timeout(Duration::from_secs(5));
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute("UPDATE operations SET state='final' WHERE id=?1", [op.id])
        .unwrap();
    let (op2, _slot2, mut active2) = seed_run_with_winner(&mut host.ctx, 102, "inv-inv-p0");
    active2.challenge_superseded = true;
    active2.pending_winner = None;
    slot.run = Some(active2);

    let blocker2 = rusqlite::Connection::open(&db_path).unwrap();
    blocker2.execute_batch("BEGIN IMMEDIATE;").unwrap();
    host.ctx
        .store
        .db_for_test_busy_timeout(Duration::from_millis(25));
    let close_err = slot
        .close_invalidated(&mut host.ctx)
        .expect_err("close_invalidated under write lock must propagate error");
    assert!(is_transient_sqlite_error(&close_err));
    assert!(
        slot.run.is_some(),
        "close_invalidated must not drop self.run before durable close succeeds"
    );
    blocker2.execute_batch("ROLLBACK;").unwrap();
    host.ctx
        .store
        .db_for_test_busy_timeout(Duration::from_secs(5));
    slot.close_invalidated(&mut host.ctx)
        .expect("close_invalidated must succeed once lock clears");
    assert!(slot.run.is_none());
    assert_eq!(
        host.ctx
            .store
            .answerloop_run(op2.id)
            .unwrap()
            .unwrap()
            .stop_reason
            .as_deref(),
        Some(StopReason::Invalidated.as_str())
    );
}

#[tokio::test]
async fn answerloop_slot_capture_retained_across_sqlite_contention_and_cancel() {
    for via_cancel in [false, true] {
        let mut cfg = Config::default();
        cfg.capabilities.answer.mode = Mode::Active;
        cfg.capabilities.judge.mode = Mode::Off;
        cfg.capabilities.mine.mode = Mode::Off;
        cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
        cfg.capabilities.answer.preparation.max_attempts_per_work = 6.into();
        cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
            enabled: true,
            pitch_count: 2,
            max_sharpen_rounds: 0,
            ..AnswerLoopConfig::default()
        });
        let (_temp, mut host, _stop) = fixture_with(cfg);
        let cfg = host.ctx.config.clone();
        let epoch = if via_cancel { 112 } else { 111 };
        let words = vec!["state".to_owned(), "journal".to_owned()];
        let fingerprint =
            crate::store::digest(serde_json::to_vec(&(epoch, &words, 10usize, 200usize)).unwrap());
        let work_key = format!("{epoch}:{fingerprint}");
        let challenge = Challenge {
            epoch,
            words,
            answered: false,
            min_chars: 10,
            max_chars: 200,
            fingerprint: fingerprint.clone(),
        };
        let input = host
            .ctx
            .challenge_input(LaneId::Answer, &challenge)
            .unwrap();
        let req_val = serde_json::to_value(&input).unwrap();
        let stamp = host.ctx.admission_stamp(LaneId::Answer).unwrap();
        let (account, lane) = host.ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
        let policy = json!({
            "model": &cfg.capabilities.answer.model,
            "lane_revision": stamp.lane_config_revision,
            "producer_revision": cfg.producer_revision(LaneId::Answer).unwrap(),
        });
        let (op, binding) = host
            .ctx
            .store
            .begin_answerloop_preparation(
                &cfg,
                &account,
                &lane,
                &stamp,
                AnswerLoopRunDraft {
                    work_key: &work_key,
                    epoch,
                    request: &req_val,
                    frozen_request_json: "{}",
                    core_guidance: "Answer concisely.",
                    user_guidance: "",
                    sharpen_guidance: "",
                    select_guidance: "",
                    rubric: "rubric",
                    policy: &policy,
                    retry: None,
                },
            )
            .unwrap()
            .unwrap();
        let slot_id = host
            .ctx
            .store
            .reserve_answerloop_slot(
                &cfg,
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
                    invocation_id: "inv-busy-slot",
                },
            )
            .unwrap()
            .unwrap();
        host.ctx
            .store
            .admit_answerloop_slot_launch(
                LaneAdmissionContext {
                    config: &cfg,
                    account: &account,
                    lane_guard: &lane,
                    stamp: &stamp,
                },
                &binding,
                slot_id,
                now() + 60,
            )
            .unwrap();
        drop(lane);
        drop(account);

        let run_rec = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
        let prepared = PreparedSlotCapture::from_completion(
            &ActiveSlot {
                slot_id,
                invocation_id: "inv-busy-slot".into(),
                stage: Stage::Pitch,
                presentation_order: None,
                require_strict_upgrade: false,
                request_digest: "d".into(),
                flight: SlotFlight::Admitting,
                pending: None,
                launch_admitted: true,
                preflight_started_at: Some(now()),
                inference_spawned_at: Some(now()),
            },
            NativeCompletion {
                result: Ok(NativeArtifact::Answer(
                    crate::solver::contract::AnswerArtifact::from_test(SolverResult {
                        answer: Some("state journal draft retained across busy lock".into()),
                        score: None,
                        reasoning: None,
                        provider: "fixture".into(),
                        model: "model".into(),
                        run_id: "r-busy".into(),
                    }),
                )),
                evidence: NativeAttemptCompletion {
                    phase: NativePhase::Inference,
                    execution: NativeExecution::Completed,
                    outcome: NativeOutcome::Captured,
                    reason_code: NativeReasonCode::Captured,
                    grade_failure: None,
                    select_failure: None,
                    process_failure: None,
                    collected_at: Some(now()),
                    preflight_started_at: Some(now()),
                    inference_spawned_at: Some(now()),
                    reported: Default::default(),
                    cancellation: Default::default(),
                },
                diagnostics: Default::default(),
            },
        )
        .unwrap();

        let mut slot_runner = AnswerLoopSlot {
            run: Some(ActiveRun {
                op: op.clone(),
                binding,
                challenge_fingerprint: fingerprint,
                request: input.solver,
                core_guidance: "Answer concisely.".into(),
                user_guidance: String::new(),
                sharpen_guidance: String::new(),
                select_guidance: String::new(),
                rubric: "rubric".into(),
                lane_config_revision: stamp.lane_config_revision,
                producer_revision: cfg.producer_revision(LaneId::Answer).unwrap(),
                authority_epoch: host.ctx.authority_epoch,
                run_deadline_at: run_rec.run_deadline_at,
                run_deadline_instant: tokio::time::Instant::now() + Duration::from_secs(300),
                challenge_superseded: false,
                commit_retries: 0,
                pending_winner: None,
                eff: cfg.effective_answer_loop().unwrap(),
                slot: Some(ActiveSlot {
                    slot_id,
                    invocation_id: "inv-busy-slot".into(),
                    stage: Stage::Pitch,
                    presentation_order: None,
                    require_strict_upgrade: false,
                    request_digest: "d".into(),
                    flight: SlotFlight::PendingCapture(Box::new(prepared)),
                    pending: None,
                    launch_admitted: true,
                    preflight_started_at: Some(now()),
                    inference_spawned_at: Some(now()),
                }),
            }),
            setup_rejected: false,
        };

        let db_path = cfg.state_dir.join("state.sqlite3");
        let blocker = rusqlite::Connection::open(&db_path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
        host.ctx
            .store
            .db_for_test_busy_timeout(Duration::from_millis(25));

        slot_runner.collect(&mut host.ctx).unwrap();
        assert!(slot_runner.has_pending_capture());

        if via_cancel {
            let releaser = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(75));
                blocker.execute_batch("ROLLBACK;").unwrap();
            });
            slot_runner
                .cancel(
                    &mut host.ctx,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                )
                .await
                .expect("cancel must persist pending slot capture once SQLite lock clears");
            releaser.join().unwrap();
        } else {
            blocker.execute_batch("ROLLBACK;").unwrap();
            host.ctx
                .store
                .db_for_test_busy_timeout(Duration::from_secs(5));
            slot_runner.collect(&mut host.ctx).unwrap();
            assert!(!slot_runner.has_pending_capture());
        }

        let draft = host
            .ctx
            .store
            .answerloop_slot_draft(op.id, slot_id)
            .unwrap();
        assert_eq!(
            draft.as_deref(),
            Some("state journal draft retained across busy lock")
        );
    }
}

#[tokio::test]
async fn winner_commit_propagates_non_transient_fault_and_closes_only_on_domain_refusal() {
    let mut cfg = Config::default();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    cfg.capabilities.answer.preparation.max_attempts_per_work = 6.into();
    cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 0,
        ..AnswerLoopConfig::default()
    });
    let (_temp, mut host, _stop) = fixture_with(cfg);
    let cfg = host.ctx.config.clone();
    let db_path = cfg.state_dir.join("state.sqlite3");

    let seed = |ctx: &mut HostContext, epoch: u64, inv: &str, draft: &str| {
        let words = vec!["state".to_owned(), "journal".to_owned()];
        let fingerprint =
            crate::store::digest(serde_json::to_vec(&(epoch, &words, 10usize, 200usize)).unwrap());
        let work_key = format!("{epoch}:{fingerprint}");
        let challenge = Challenge {
            epoch,
            words,
            answered: false,
            min_chars: 10,
            max_chars: 200,
            fingerprint: fingerprint.clone(),
        };
        let input = ctx.challenge_input(LaneId::Answer, &challenge).unwrap();
        let req_val = serde_json::to_value(&input).unwrap();
        let stamp = ctx.admission_stamp(LaneId::Answer).unwrap();
        let (account, lane) = ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
        let policy = json!({
            "model": &cfg.capabilities.answer.model,
            "lane_revision": stamp.lane_config_revision,
            "producer_revision": cfg.producer_revision(LaneId::Answer).unwrap(),
        });
        let (op, binding) = ctx
            .store
            .begin_answerloop_preparation(
                &cfg,
                &account,
                &lane,
                &stamp,
                AnswerLoopRunDraft {
                    work_key: &work_key,
                    epoch,
                    request: &req_val,
                    frozen_request_json: "{}",
                    core_guidance: "Answer concisely.",
                    user_guidance: "",
                    sharpen_guidance: "",
                    select_guidance: "",
                    rubric: "rubric",
                    policy: &policy,
                    retry: None,
                },
            )
            .unwrap()
            .unwrap();
        let slot_id = ctx
            .store
            .reserve_answerloop_slot(
                &cfg,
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
                    invocation_id: inv,
                },
            )
            .unwrap()
            .unwrap();
        ctx.store
            .admit_answerloop_slot_launch(
                LaneAdmissionContext {
                    config: &cfg,
                    account: &account,
                    lane_guard: &lane,
                    stamp: &stamp,
                },
                &binding,
                slot_id,
                now() + 60,
            )
            .unwrap();
        ctx.store
            .finish_answerloop_slot(
                &cfg,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id,
                    observed_route_json: Some("{}"),
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "captured",
                    draft_answer: Some(draft),
                    select_rationale: None,
                },
            )
            .unwrap();
        drop(lane);
        drop(account);
        let run_rec = ctx.store.answerloop_run(op.id).unwrap().unwrap();
        let active = ActiveRun {
            op: op.clone(),
            binding,
            challenge_fingerprint: fingerprint,
            request: input.solver,
            core_guidance: "Answer concisely.".into(),
            user_guidance: String::new(),
            sharpen_guidance: String::new(),
            select_guidance: String::new(),
            rubric: "rubric".into(),
            lane_config_revision: stamp.lane_config_revision,
            producer_revision: cfg.producer_revision(LaneId::Answer).unwrap(),
            authority_epoch: ctx.authority_epoch,
            run_deadline_at: run_rec.run_deadline_at,
            run_deadline_instant: tokio::time::Instant::now() + Duration::from_secs(300),
            challenge_superseded: false,
            commit_retries: 0,
            pending_winner: None,
            eff: cfg.effective_answer_loop().unwrap(),
            slot: None,
        };
        (op, active)
    };

    // Case A: Non-transient structural fault (corrupt persisted request JSON bounds) must
    // propagate and NEVER fall through into `close_answerloop_without_winner`.
    let (op_fault, active_fault) = seed(
        &mut host.ctx,
        121,
        "inv-fault",
        "state journal valid verified answer text",
    );
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute(
            "UPDATE operations SET request='{\"solver\":{}}' WHERE id=?1",
            [op_fault.id],
        )
        .unwrap();
    let mut runner_fault = AnswerLoopSlot {
        run: Some(active_fault),
        setup_rejected: false,
    };
    let err = runner_fault
        .finalize_stage_blocked(&mut host.ctx, Stage::Pitch)
        .expect_err("non-transient fault must propagate instead of destroying winner");
    assert!(err.downcast_ref::<WinnerCommitRefusal>().is_none());
    assert_eq!(
        host.ctx
            .store
            .operation(op_fault.id)
            .unwrap()
            .unwrap()
            .state,
        "loop_active",
        "non-transient fault must not overwrite loop_active without winner"
    );

    // Mark first op final so second run can start cleanly.
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute(
            "UPDATE operations SET state='final' WHERE id=?1",
            [op_fault.id],
        )
        .unwrap();

    // Case B: Authentic candidate content refusal (missing required challenge words)
    // returns WinnerCommitRefusal and cleanly falls back to close_answerloop_without_winner.
    let (op_refusal, active_refusal) = seed(
        &mut host.ctx,
        122,
        "inv-refusal",
        "this draft omits the required challenge vocabulary entirely",
    );
    let mut runner_refusal = AnswerLoopSlot {
        run: Some(active_refusal),
        setup_rejected: false,
    };
    runner_refusal
        .finalize_stage_blocked(&mut host.ctx, Stage::Pitch)
        .expect("domain refusal must fall back cleanly to no-winner close");
    assert!(runner_refusal.run.is_none());
    let closed_run = host
        .ctx
        .store
        .answerloop_run(op_refusal.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        closed_run.stop_reason.as_deref(),
        Some(StopReason::AbortedPrelaunch.as_str())
    );
}

#[tokio::test]
async fn paused_answerloop_expires_on_monotonic_deadline_despite_future_wall_clock() {
    let mut cfg = Config::default();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    cfg.capabilities.answer.preparation.max_attempts_per_work = 6.into();
    cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 0,
        ..AnswerLoopConfig::default()
    });
    let (_temp, mut host, stop) = fixture_with(cfg);
    let cfg = host.ctx.config.clone();
    let words = vec!["clock".to_owned(), "skew".to_owned()];
    let fingerprint =
        crate::store::digest(serde_json::to_vec(&(131u64, &words, 10usize, 200usize)).unwrap());
    let work_key = format!("131:{fingerprint}");
    let challenge = Challenge {
        epoch: 131,
        words,
        answered: false,
        min_chars: 10,
        max_chars: 200,
        fingerprint: fingerprint.clone(),
    };
    let input = host
        .ctx
        .challenge_input(LaneId::Answer, &challenge)
        .unwrap();
    let req_val = serde_json::to_value(&input).unwrap();
    let stamp = host.ctx.admission_stamp(LaneId::Answer).unwrap();
    let (account, lane) = host.ctx.lane_gates(LaneId::Answer).unwrap().unwrap();
    let policy = json!({
        "model": &cfg.capabilities.answer.model,
        "lane_revision": stamp.lane_config_revision,
        "producer_revision": cfg.producer_revision(LaneId::Answer).unwrap(),
    });
    let (op, binding) = host
        .ctx
        .store
        .begin_answerloop_preparation(
            &cfg,
            &account,
            &lane,
            &stamp,
            AnswerLoopRunDraft {
                work_key: &work_key,
                epoch: 131,
                request: &req_val,
                frozen_request_json: "{}",
                core_guidance: "Answer concisely.",
                user_guidance: "",
                sharpen_guidance: "",
                select_guidance: "",
                rubric: "rubric",
                policy: &policy,
                retry: None,
            },
        )
        .unwrap()
        .unwrap();
    drop(lane);
    drop(account);
    stop.send(true).unwrap();

    let mut runner = AnswerLoopSlot {
        run: Some(ActiveRun {
            op: op.clone(),
            binding,
            challenge_fingerprint: fingerprint,
            request: input.solver,
            core_guidance: "Answer concisely.".into(),
            user_guidance: String::new(),
            sharpen_guidance: String::new(),
            select_guidance: String::new(),
            rubric: "rubric".into(),
            lane_config_revision: stamp.lane_config_revision,
            producer_revision: cfg.producer_revision(LaneId::Answer).unwrap(),
            authority_epoch: host.ctx.authority_epoch,
            // Future wall clock (simulating backward NTP jump) + already-elapsed monotonic clock.
            run_deadline_at: now() + 3600,
            run_deadline_instant: tokio::time::Instant::now() - Duration::from_secs(1),
            challenge_superseded: false,
            commit_retries: 0,
            pending_winner: None,
            eff: cfg.effective_answer_loop().unwrap(),
            slot: None,
        }),
        setup_rejected: false,
    };

    runner.advance(&mut host.ctx, LoopInput::Missing).unwrap();
    assert!(runner.run.is_none());
    let run_rec = host.ctx.store.answerloop_run(op.id).unwrap().unwrap();
    assert_eq!(
        run_rec.stop_reason.as_deref(),
        Some(StopReason::AbortedDeadline.as_str())
    );
}

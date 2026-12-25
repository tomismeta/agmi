#[path = "../../src/decision/mod.rs"]
mod decision;
#[path = "../../src/journal.rs"]
mod journal;

mod answer_loop;
mod circuit_breaker;
mod fairness;
mod lifecycle;
mod origin_routing;
mod outcome;
mod pacing;
mod profile_switch;
mod read_demand;
mod rebind;
mod reconciliation;
mod spool_arbiter;
mod store_control;
mod update_policy;

use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_REPLY_BYTES: usize = 16_384;
const ORACLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

#[derive(Default)]
pub(crate) struct VectorSink {
    vectors: Vec<(String, String, Value)>,
    seen_ids: HashSet<String>,
}

impl VectorSink {
    pub(crate) fn push(&mut self, id: String, req: String, expected: Value) {
        assert!(self.seen_ids.insert(id.clone()), "duplicate case id {id}");
        self.vectors.push((id, req, expected));
    }

    fn into_vec(self) -> Vec<(String, String, Value)> {
        self.vectors
    }
}

pub(crate) fn encode_u64(v: u64) -> Value {
    json!(v.to_string())
}

pub(crate) fn encode_u32(v: u32) -> Value {
    json!(v.to_string())
}

pub(crate) fn encode_u16(v: u16) -> Value {
    json!(v.to_string())
}

pub(crate) fn encode_u8(v: u8) -> Value {
    json!(v.to_string())
}

pub(crate) fn encode_i64(v: i64) -> Value {
    json!(v.to_string())
}

pub(crate) fn encode_opt_i64(opt: Option<i64>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_i64(v)]),
    }
}

pub(crate) fn encode_opt_u8(opt: Option<u8>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_u8(v)]),
    }
}

pub(crate) fn encode_opt_u64(opt: Option<u64>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_u64(v)]),
    }
}

#[derive(Default)]
struct BranchCoverage {
    answer_loop: answer_loop::Coverage,
    lifecycle: lifecycle::Coverage,
    outcome: outcome::Coverage,
    fairness: fairness::Coverage,
    reconciliation: reconciliation::Coverage,
    update_policy: update_policy::Coverage,
    origin_routing: origin_routing::Coverage,
    rebind: rebind::Coverage,
    pacing: pacing::Coverage,
    profile_switch: profile_switch::Coverage,
    read_demand: read_demand::Coverage,
    circuit_breaker: circuit_breaker::Coverage,
    spool_arbiter: spool_arbiter::Coverage,
    store_control: store_control::Coverage,
}

impl BranchCoverage {
    fn assert_complete(&self) {
        self.answer_loop.assert_complete();
        self.lifecycle.assert_complete();
        self.outcome.assert_complete();
        self.fairness.assert_complete();
        self.reconciliation.assert_complete();
        self.update_policy.assert_complete();
        self.origin_routing.assert_complete();
        self.rebind.assert_complete();
        self.pacing.assert_complete();
        self.profile_switch.assert_complete();
        self.read_demand.assert_complete();
        self.circuit_breaker.assert_complete();
        self.spool_arbiter.assert_complete();
        self.store_control.assert_complete();
    }

    fn total(&self) -> usize {
        self.answer_loop.total()
            + self.lifecycle.total()
            + self.outcome.total()
            + self.fairness.total()
            + self.reconciliation.total()
            + self.update_policy.total()
            + self.origin_routing.total()
            + self.rebind.total()
            + self.pacing.total()
            + self.profile_switch.total()
            + self.read_demand.total()
            + self.circuit_breaker.total()
            + self.spool_arbiter.total()
            + self.store_control.total()
    }
}

fn build_vectors() -> (Vec<(String, String, Value)>, BranchCoverage) {
    let mut sink = VectorSink::default();
    let mut rng = Rng::new(0x5a17d1ff);
    let mut cov = BranchCoverage::default();

    answer_loop::push_allowance_vectors(&mut sink, &mut rng, &mut cov.answer_loop);
    lifecycle::push_vectors(&mut sink, &mut rng, &mut cov.lifecycle);
    outcome::push_vectors(&mut sink, &mut rng, &mut cov.outcome);
    answer_loop::push_loop_vectors(&mut sink, &mut rng, &mut cov.answer_loop);
    fairness::push_vectors(&mut sink, &mut rng, &mut cov.fairness);
    reconciliation::push_vectors(&mut sink, &mut cov.reconciliation);
    update_policy::push_vectors(&mut sink, &mut cov.update_policy);
    origin_routing::push_vectors(&mut sink, &mut rng, &mut cov.origin_routing);
    rebind::push_vectors(&mut sink, &mut rng, &mut cov.rebind);
    pacing::push_vectors(&mut sink, &mut rng, &mut cov.pacing);
    profile_switch::push_vectors(&mut sink, &mut rng, &mut cov.profile_switch);
    read_demand::push_vectors(&mut sink, &mut rng, &mut cov.read_demand);
    circuit_breaker::push_vectors(&mut sink, &mut rng, &mut cov.circuit_breaker);
    spool_arbiter::push_vectors(&mut sink, &mut rng, &mut cov.spool_arbiter);
    store_control::push_vectors(&mut sink, &mut cov.store_control);

    cov.assert_complete();
    (sink.into_vec(), cov)
}

#[test]
fn vector_manifest_covers_all_branches() {
    let (vectors, cov) = build_vectors();
    cov.assert_complete();
    assert_eq!(vectors.len(), cov.total());
    assert!(vectors.len() >= 25_000);
    eprintln!(
        "Verified {} formal conformance vectors ({} circuit breaker, {} spool arbiter, {} store control).",
        vectors.len(),
        cov.circuit_breaker.total(),
        cov.spool_arbiter.total(),
        cov.store_control.total()
    );
}

#[test]
#[ignore = "requires Lean toolchain"]
fn lockstep() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let oracle = manifest_dir.join("formal/lean/.lake/build/bin/agmi-oracle");
    assert!(
        oracle.is_file(),
        "missing built Lean oracle at {}",
        oracle.display()
    );

    let (vectors, cov) = build_vectors();
    cov.assert_complete();

    let mut child = Command::new(&oracle)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agmi-oracle");

    let mut stdin = child.stdin.take().expect("oracle stdin");
    let stdout = child.stdout.take().expect("oracle stdout");
    let stderr = child.stderr.take().expect("oracle stderr");

    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(MAX_REPLY_BYTES as u64).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let (tx, rx) = mpsc::channel::<Result<Option<String>, String>>();
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut raw = Vec::new();
            let mut limited = (&mut reader).take((MAX_REPLY_BYTES + 2) as u64);
            match limited.read_until(b'\n', &mut raw) {
                Ok(0) => {
                    let _ = tx.send(Ok(None));
                    break;
                }
                Ok(_) => {
                    if raw.len() > MAX_REPLY_BYTES + 1 {
                        let _ = tx.send(Err("oracle reply exceeded 16384 bytes".into()));
                        break;
                    }
                    if !raw.ends_with(b"\n") {
                        let _ = tx.send(Err("oracle reply missing LF".into()));
                        break;
                    }
                    match String::from_utf8(raw) {
                        Ok(s) => {
                            if tx.send(Ok(Some(s))).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(format!("invalid UTF-8 reply: {e}")));
                            break;
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("stdout read error: {e}")));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + ORACLE_TIMEOUT;
    let mut failure: Option<String> = None;
    for (expected_id, req, expected_val) in &vectors {
        if let Err(e) = writeln!(stdin, "{req}").and_then(|()| stdin.flush()) {
            failure = Some(format!("write failed on {expected_id}: {e}"));
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            failure = Some(format!("oracle timeout before reply for {expected_id}"));
            break;
        }
        match rx.recv_timeout(rem) {
            Ok(Ok(Some(line))) => {
                let parsed: Value = match serde_json::from_str(line.trim_end_matches('\n')) {
                    Ok(v) => v,
                    Err(e) => {
                        failure = Some(format!("invalid JSON for {expected_id}: {e}: {line}"));
                        break;
                    }
                };
                let Some(arr) = parsed.as_array() else {
                    failure = Some(format!("non-array reply for {expected_id}: {parsed}"));
                    break;
                };
                if arr.len() != 3 || arr[0] != json!(1) || arr[1] != json!(expected_id) {
                    failure = Some(format!("envelope mismatch for {expected_id}: {parsed}"));
                    break;
                }
                let Some(res_arr) = arr[2].as_array() else {
                    failure = Some(format!("result not array for {expected_id}: {parsed}"));
                    break;
                };
                if res_arr.len() != 1 || &res_arr[0] != expected_val {
                    failure = Some(format!(
                        "Lean/Rust divergence on {expected_id} req={req} expected={expected_val} got={parsed}"
                    ));
                    break;
                }
            }
            Ok(Ok(None)) => {
                failure = Some(format!("unexpected EOF before {expected_id}"));
                break;
            }
            Ok(Err(e)) => {
                failure = Some(format!("reader error on {expected_id}: {e}"));
                break;
            }
            Err(_) => {
                failure = Some(format!("timeout waiting for {expected_id}"));
                break;
            }
        }
    }

    drop(stdin);
    if failure.is_none() {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(extra))) => failure = Some(format!("trailing output: {extra}")),
            Ok(Err(e)) => failure = Some(e),
            Err(_) => failure = Some("timeout waiting for oracle EOF".into()),
        }
    }

    if failure.is_some() {
        let _ = child.kill();
    }
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait agmi-oracle") {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            if failure.is_none() {
                failure = Some("timeout waiting for agmi-oracle process exit".into());
            }
            break child.wait().expect("wait killed agmi-oracle");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let _ = reader_handle.join();
    let err_out = stderr_handle.join().unwrap_or_default();

    if let Some(msg) = failure {
        panic!("{msg}; status={status}; stderr={err_out}");
    }
    assert!(
        status.success(),
        "agmi-oracle exited with {status}; stderr={err_out}"
    );
    assert!(err_out.is_empty(), "unexpected oracle stderr: {err_out}");
}

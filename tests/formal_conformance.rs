#[path = "../src/decision/mod.rs"]
mod decision;

use decision::answer_loop::{Allowance, approve, debit};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn encode_u64(v: u64) -> Value {
    json!(v.to_string())
}

fn encode_allowance(a: Allowance) -> Value {
    json!([encode_u64(a.approved), encode_u64(a.spent)])
}

fn encode_option_allowance(opt: Option<Allowance>) -> Value {
    match opt {
        None => json!([]),
        Some(a) => json!([encode_allowance(a)]),
    }
}

fn build_vectors() -> (Vec<(String, String, Value)>, usize, usize) {
    let mut vectors: Vec<(String, String, Value)> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut push = |id: String, req: String, expected: Value| {
        assert!(seen_ids.insert(id.clone()), "duplicate case id {id}");
        vectors.push((id, req, expected));
    };

    let boundaries: [u64; 14] = [
        0,
        1,
        2,
        3,
        6,
        8,
        32,
        33,
        63,
        64,
        65,
        300,
        u64::MAX - 1,
        u64::MAX,
    ];

    let mut approve_true = 0usize;
    let mut approve_false = 0usize;
    let mut debit_some = 0usize;
    let mut debit_none = 0usize;

    let mut seq = 0usize;
    for &approved in &boundaries {
        for &spent in &boundaries {
            let a = Allowance { approved, spent };
            for &loop_max in &[0u64, 1, 2, 3, 32, 33, u64::MAX - 1, u64::MAX] {
                for comparison in [false, true] {
                    seq += 1;
                    let id = format!("a.approve.b.{seq}");
                    let res = approve(a, loop_max, comparison);
                    if res {
                        approve_true += 1;
                    } else {
                        approve_false += 1;
                    }
                    let req = json!([
                        1,
                        id,
                        "A.approve",
                        [encode_allowance(a), encode_u64(loop_max), comparison]
                    ])
                    .to_string();
                    push(id, req, json!(res));
                }
            }
            seq += 1;
            let id = format!("a.debit.b.{seq}");
            let res = debit(a);
            if res.is_some() {
                debit_some += 1;
            } else {
                debit_none += 1;
            }
            let req = json!([1, id, "A.debit", [encode_allowance(a)]]).to_string();
            push(id, req, encode_option_allowance(res));
        }
    }

    let mut rng = Rng::new(0x5a17d1ff);
    for i in 0..4096usize {
        let approved = match i % 4 {
            0 => rng.next_u64() % 64,
            1 => rng.next_u64(),
            2 => u64::MAX - (rng.next_u64() % 64),
            _ => rng.next_u64() % 1024,
        };
        let spent = match i % 5 {
            0 => approved.saturating_sub(rng.next_u64() % 8),
            1 => approved.saturating_add(rng.next_u64() % 8),
            2 => rng.next_u64() % 64,
            3 => rng.next_u64(),
            _ => 0,
        };
        let loop_max = match i % 4 {
            0 => rng.next_u64() % 40,
            1 => approved.saturating_sub(spent),
            2 => u64::MAX - (rng.next_u64() % 4),
            _ => rng.next_u64(),
        };
        let comparison = (rng.next_u64() & 1) == 1;
        let a = Allowance { approved, spent };

        let id = format!("a.approve.r.{i}");
        let res = approve(a, loop_max, comparison);
        if res {
            approve_true += 1;
        } else {
            approve_false += 1;
        }
        let req = json!([
            1,
            id,
            "A.approve",
            [encode_allowance(a), encode_u64(loop_max), comparison]
        ])
        .to_string();
        push(id, req, json!(res));

        let did = format!("a.debit.r.{i}");
        let dres = debit(a);
        if dres.is_some() {
            debit_some += 1;
        } else {
            debit_none += 1;
        }
        let dreq = json!([1, did, "A.debit", [encode_allowance(a)]]).to_string();
        push(did, dreq, encode_option_allowance(dres));
    }

    assert!(approve_true > 0 && approve_false > 0);
    assert!(debit_some > 0 && debit_none > 0);
    (
        vectors,
        approve_true + approve_false,
        debit_some + debit_none,
    )
}

#[test]
fn vector_manifest_covers_all_wave0_branches() {
    let (vectors, approve_count, debit_count) = build_vectors();
    assert!(approve_count >= 4096);
    assert!(debit_count >= 4096);
    assert_eq!(vectors.len(), approve_count + debit_count);
}

#[test]
#[ignore = "requires Lean toolchain"]
fn lockstep() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let lean_dir = manifest_dir.join("formal/lean");
    let oracle = lean_dir.join(".lake/build/bin/agmi-oracle");
    assert!(
        oracle.is_file(),
        "missing built Lean oracle at {}",
        oracle.display()
    );

    let (vectors, approve_count, debit_count) = build_vectors();
    assert!(approve_count > 0 && debit_count > 0);

    let mut child = Command::new(&oracle)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agmi-oracle");

    let mut stdin = child.stdin.take().expect("oracle stdin");
    let stdout = child.stdout.take().expect("oracle stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    for (expected_id, req, expected_val) in &vectors {
        writeln!(stdin, "{req}").expect("write oracle request");
        stdin.flush().expect("flush oracle request");
        line.clear();
        let n = reader.read_line(&mut line).expect("read oracle reply");
        assert!(n > 0, "unexpected EOF before case {expected_id}");
        assert!(line.ends_with('\n'), "reply missing LF for {expected_id}");
        let parsed: Value = serde_json::from_str(line.trim_end_matches('\n'))
            .unwrap_or_else(|e| panic!("invalid JSON reply for {expected_id}: {e}: {line}"));
        let arr = parsed.as_array().expect("reply must be JSON array");
        assert_eq!(
            arr.len(),
            3,
            "reply arity mismatch for {expected_id}: {parsed}"
        );
        assert_eq!(arr[0], json!(1));
        assert_eq!(arr[1], json!(expected_id));
        let res_arr = arr[2].as_array().expect("result must be 1-element array");
        assert_eq!(res_arr.len(), 1);
        assert_eq!(
            &res_arr[0], expected_val,
            "Lean/Rust divergence on {expected_id} req={req}"
        );
    }

    drop(stdin);
    line.clear();
    let trailing = reader.read_line(&mut line).expect("check EOF");
    assert_eq!(trailing, 0, "unexpected trailing oracle output: {line}");

    let status = child.wait().expect("wait agmi-oracle");
    assert!(status.success(), "agmi-oracle exited with {status}");
}

use crate::decision::fairness::{Bid as FBid, Choice as FChoice, choose as f_choose};
use crate::{Rng, VectorSink, encode_i64, encode_u8, encode_u32, encode_u64};
use serde_json::{Value, json};

fn encode_f_bid(b: FBid) -> Value {
    json!([
        b.served,
        encode_u64(b.remaining_s),
        encode_u32(b.subsec_ns),
        encode_i64(b.due_at)
    ])
}

fn encode_f_bids(bids: &[Option<FBid>; 3]) -> Value {
    let enc = |ob: Option<FBid>| match ob {
        None => json!([]),
        Some(b) => json!([encode_f_bid(b)]),
    };
    json!([enc(bids[0]), enc(bids[1]), enc(bids[2])])
}

fn encode_f_opt_choice(c: Option<FChoice>) -> Value {
    match c {
        None => json!([]),
        Some(ch) => json!([[encode_u8(ch.winner), encode_u8(ch.reset_mask)]]),
    }
}

#[derive(Default)]
pub(crate) struct Coverage {
    f_choose_none: usize,
    f_choose_winners: [usize; 3],
    f_choose_resets: [usize; 8],
    f_choose_wide: usize,
}

impl Coverage {
    fn record_f_choose(&mut self, res: Option<FChoice>) {
        match res {
            None => self.f_choose_none += 1,
            Some(c) => {
                self.f_choose_winners[usize::from(c.winner)] += 1;
                self.f_choose_resets[usize::from(c.reset_mask)] += 1;
            }
        }
    }

    pub(crate) fn assert_complete(&self) {
        assert!(self.f_choose_none > 0);
        for (i, &cnt) in self.f_choose_winners.iter().enumerate() {
            assert!(cnt > 0, "F.choose missing winner {i}");
        }
        for (m, &cnt) in self.f_choose_resets.iter().enumerate() {
            assert!(cnt > 0, "F.choose missing reset_mask {m}");
        }
        assert!(self.f_choose_wide >= 4096);
    }

    pub(crate) fn total(&self) -> usize {
        self.f_choose_none + self.f_choose_winners.iter().sum::<usize>()
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let weak_orders: [[u8; 3]; 13] = [
        [0, 0, 0],
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
        [0, 0, 1],
        [0, 1, 0],
        [1, 0, 0],
        [0, 1, 1],
        [1, 0, 1],
        [1, 1, 0],
    ];
    let due_levels: [i64; 3] = [i64::MIN, 0, i64::MAX];
    let mut f_seq = 0usize;
    for cfg in 0usize..27 {
        let st = [cfg % 3, (cfg / 3) % 3, (cfg / 9) % 3];
        for (di, &d_ord) in weak_orders.iter().enumerate() {
            for (ti, &t_ord) in weak_orders.iter().enumerate() {
                let use_ns = ((cfg + di + ti) & 1) == 1;
                let mut bids: [Option<FBid>; 3] = [None, None, None];
                for lane in 0usize..3 {
                    if st[lane] != 0 {
                        let (rem_s, ns) = if use_ns {
                            (
                                10u64,
                                match d_ord[lane] {
                                    0 => 0u32,
                                    1 => 500_000_000u32,
                                    _ => 999_999_999u32,
                                },
                            )
                        } else {
                            (u64::from(d_ord[lane]), 0u32)
                        };
                        bids[lane] = Some(FBid {
                            served: st[lane] == 2,
                            remaining_s: rem_s,
                            subsec_ns: ns,
                            due_at: due_levels[usize::from(t_ord[lane])],
                        });
                    }
                }
                f_seq += 1;
                let id = format!("f.choose.g.{f_seq}");
                let res = f_choose(&bids);
                cov.record_f_choose(res);
                let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
                sink.push(id, req, encode_f_opt_choice(res));
            }
        }
    }

    let edge_bids: [[Option<FBid>; 3]; 5] = [
        [
            Some(FBid {
                served: false,
                remaining_s: 1,
                subsec_ns: 999_999_999,
                due_at: i64::MAX,
            }),
            Some(FBid {
                served: false,
                remaining_s: 2,
                subsec_ns: 0,
                due_at: i64::MIN,
            }),
            None,
        ],
        [
            Some(FBid {
                served: true,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: i64::MAX,
            }),
            Some(FBid {
                served: true,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: i64::MIN,
            }),
            Some(FBid {
                served: true,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: -1,
            }),
        ],
        [
            Some(FBid {
                served: false,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: false,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: false,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: 0,
            }),
        ],
        [
            Some(FBid {
                served: true,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: i64::MIN,
            }),
            Some(FBid {
                served: false,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: i64::MAX,
            }),
            None,
        ],
        [
            None,
            Some(FBid {
                served: true,
                remaining_s: 5,
                subsec_ns: 999_999_999,
                due_at: -1,
            }),
            Some(FBid {
                served: true,
                remaining_s: 5,
                subsec_ns: 0,
                due_at: 1,
            }),
        ],
    ];
    for (idx, bids) in edge_bids.iter().enumerate() {
        let id = format!("f.choose.edge.{idx}");
        let res = f_choose(bids);
        cov.record_f_choose(res);
        let req = json!([1, id, "F.choose", [encode_f_bids(bids)]]).to_string();
        sink.push(id, req, encode_f_opt_choice(res));
    }

    let tight_rems: [[u64; 3]; 5] = [[10, 1, 2], [10, 10, 2], [10, 5, 1], [10, 1, 1], [10, 1, 1]];
    let tight_expected: [(u8, u8); 5] = [(1, 0), (2, 0), (2, 7), (1, 0), (0, 0)];
    let mut tight_mask: u8 = 1;
    for step in 0usize..5 {
        let bids = [
            Some(FBid {
                served: (tight_mask & 1) != 0,
                remaining_s: tight_rems[step][0],
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: (tight_mask & 2) != 0,
                remaining_s: tight_rems[step][1],
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: (tight_mask & 4) != 0,
                remaining_s: tight_rems[step][2],
                subsec_ns: 0,
                due_at: 0,
            }),
        ];
        let res = f_choose(&bids);
        let ch = res.expect("tight trace choice");
        assert_eq!((ch.winner, ch.reset_mask), tight_expected[step]);
        tight_mask = (tight_mask & !ch.reset_mask) | (1u8 << ch.winner);
        let id = format!("f.choose.tight.{step}");
        cov.record_f_choose(res);
        let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
        sink.push(id, req, encode_f_opt_choice(res));
    }

    let mut sub_mask: u8 = 0b101;
    let sub_offers: [([bool; 3], [u64; 3]); 5] = [
        ([true, true, false], [5, 1, 9]),
        ([true, true, false], [5, 1, 9]),
        ([true, false, true], [5, 9, 1]),
        ([true, true, true], [5, 1, 2]),
        ([true, false, true], [5, 9, 1]),
    ];
    let mut answer_won_sub = false;
    for (step, (present, rems)) in sub_offers.iter().enumerate() {
        let mut bids: [Option<FBid>; 3] = [None, None, None];
        for lane in 0usize..3 {
            if present[lane] {
                bids[lane] = Some(FBid {
                    served: (sub_mask & (1u8 << lane)) != 0,
                    remaining_s: rems[lane],
                    subsec_ns: 0,
                    due_at: 0,
                });
            }
        }
        let res = f_choose(&bids);
        let ch = res.expect("changing subset trace choice");
        if ch.winner == 0 {
            answer_won_sub = true;
        }
        sub_mask = (sub_mask & !ch.reset_mask) | (1u8 << ch.winner);
        let id = format!("f.choose.subset.{step}");
        cov.record_f_choose(res);
        let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
        sink.push(id, req, encode_f_opt_choice(res));
    }
    assert!(answer_won_sub);

    for i in 0..4096usize {
        let mut bids: [Option<FBid>; 3] = [None, None, None];
        for slot in &mut bids {
            if !rng.next_u64().is_multiple_of(4) {
                let remaining_s = match rng.next_u64() % 5 {
                    0 => 0,
                    1 => 1,
                    2 => u64::MAX,
                    3 => rng.next_u64() % 16,
                    _ => rng.next_u64(),
                };
                let subsec_ns = match rng.next_u64() % 5 {
                    0 => 0,
                    1 => 999_999_999,
                    2 => u32::MAX,
                    3 => (rng.next_u64() % 16) as u32,
                    _ => (rng.next_u64() % 1_000_000_000) as u32,
                };
                let due_at = match rng.next_u64() % 6 {
                    0 => i64::MIN,
                    1 => i64::MAX,
                    2 => 0,
                    3 => -1,
                    4 => 1,
                    _ => rng.next_u64() as i64,
                };
                *slot = Some(FBid {
                    served: rng.next_bool(),
                    remaining_s,
                    subsec_ns,
                    due_at,
                });
            }
        }
        let id = format!("f.choose.r.{i}");
        let res = f_choose(&bids);
        cov.record_f_choose(res);
        cov.f_choose_wide += 1;
        let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
        sink.push(id, req, encode_f_opt_choice(res));
    }
}

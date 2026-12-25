use super::super::classify_source;
use super::*;
use crate::{config::Config, protocol::ReadFailure};
use serde_json::{Value, json};

fn meta() -> RequestMeta {
    RequestMeta {
        request_id: "captured-request".into(),
        database_id: "journal".into(),
        authority_epoch: 7,
        owner: Some(LaneId::Answer),
        operation_id: Some("operation".into()),
        read_key: Some("job:1".into()),
        binding_revision: Some(1),
        dispatch_sequence: None,
    }
}
fn observed(endpoint: Endpoint, body: Value, status: u16, delay: Option<u64>) -> HostedResponse {
    let protocol = Protocol::new(&Config::default()).unwrap();
    HostedResponse {
        context: RequestContext::capture(&protocol, endpoint, Some("old-job"), meta()),
        response: Response {
            status,
            body,
            retry_after_seconds: delay,
            read_failure: None,
        },
        header_retry_after_seconds: delay,
        header_retry_after_invalid: false,
        observed_at: 100,
        completed_at: 120,
        class_settlement: None,
    }
}

#[test]
fn bare_429_uses_original_observation_and_versioned_local_basis() {
    let mut response = observed(Endpoint::Job, Value::Null, 429, None);
    response.response.read_failure = Some(ReadFailure::BodyInterrupted);
    let evidence = response.restrictions().pop().unwrap();
    assert_eq!(evidence.not_before, 130);
    assert_eq!(evidence.observed_at, 100);
    assert_eq!(evidence.basis, RestrictionBasis::LocalUnscoped429Cooldown);
    assert_eq!(evidence.server_minimum_seconds, None);
    assert_eq!(
        evidence.policy.as_deref(),
        Some("agmi.local_bare_429_cooldown.v1")
    );
    response.completed_at = 999;
    assert_eq!(response.restrictions()[0].not_before, 130);
}

#[test]
fn public_minima_require_a_bound_explorer_transaction_and_restriction_status() {
    let mut public = observed(Endpoint::ExplorerTx, Value::Null, 429, Some(9));
    assert!(public.restrictions().is_empty(), "unbound resource");
    public.context.resource = Some("a".repeat(64));
    assert_eq!(public.authenticated_retry_minimum(), None);
    assert_eq!(
        public.restrictions()[0].basis,
        RestrictionBasis::ServerRetryAfter
    );
    public.response.status = 200;
    assert!(public.restrictions().is_empty());
    public.response.status = 429;
    public.header_retry_after_seconds = None;
    public.response.retry_after_seconds = None;
    assert!(public.restrictions().is_empty(), "no public local cooldown");
}

#[test]
fn queued_minimum_is_actual_resource_only_after_body_validation() {
    let mut response = observed(
        Endpoint::Job,
        json!({"job_id":"old-job","state":"queued"}),
        202,
        Some(90),
    );
    let evidence = response.restrictions().pop().unwrap();
    assert_eq!(
        evidence.scope,
        RestrictionScope::Resource {
            endpoint: Endpoint::Job,
            resource: "old-job".into()
        }
    );
    assert_eq!(evidence.context.meta.binding_revision, Some(1));
    assert_eq!(evidence.not_before, 190);
    for body in [
        Value::Null,
        json!({"job_id":"replacement-job"}),
        json!({"job_id":"old-job","state":"done"}),
        json!({"job_id":"old-job","txid":"a".repeat(64)}),
        json!({"error":"unavailable","job_id":"old-job"}),
    ] {
        response.response.body = body;
        assert_eq!(
            response.restrictions()[0].scope,
            RestrictionScope::AccountAuthenticated
        );
    }
    response.response.body = json!({"state":"running"});
    assert!(matches!(
        response.restrictions()[0].scope,
        RestrictionScope::Resource { .. }
    ));
    response.response.read_failure = Some(ReadFailure::BodyInterrupted);
    assert_eq!(
        response.restrictions()[0].scope,
        RestrictionScope::AccountAuthenticated
    );
}

#[test]
fn exact_halt_minimum_does_not_expand_to_mine_or_reads() {
    let mut response = observed(
        Endpoint::Answer,
        json!({"error":super::super::HALT_MIDDLEWARE_ERROR}),
        503,
        Some(60),
    );
    assert_eq!(
        response.restrictions()[0].scope,
        RestrictionScope::AnswerJudgeEffects
    );
    response.context.endpoint = Endpoint::Mine;
    response.context.meta.owner = Some(LaneId::Mine);
    assert_eq!(
        response.restrictions()[0].scope,
        RestrictionScope::AccountAuthenticated
    );
}

#[tokio::test]
async fn assembled_body_minimum_preserves_headerless_429_local_cooldown() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    let protocol = Protocol::new(&config).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        receive_headers(&mut stream).await;
        let body = r#"{"retry_after_seconds":7,"error":"limited"}"#;
        stream.write_all(format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        stream.write_all(body.as_bytes()).await.unwrap();
    });
    let result = protocol
        .get(
            Endpoint::Job,
            Some("old-job"),
            ReadDeadline::seconds(2).unwrap(),
            meta(),
        )
        .await
        .unwrap();
    let observed_through = observed_now();
    assert!(result.context.started_at <= observed_through);
    assert!(result.completed_at <= observed_through);
    assert_eq!(result.header_retry_after_seconds, None);
    assert_eq!(result.response.retry_after_seconds, Some(7));
    assert_eq!(
        result.authenticated_retry_minimum(),
        Some((30, RestrictionBasis::LocalUnscoped429Cooldown))
    );
    let restrictions = result.restrictions();
    assert_eq!(restrictions.len(), 2);
    let server_floor = restrictions
        .iter()
        .find(|item| item.basis == RestrictionBasis::ServerRetryAfter)
        .unwrap();
    assert_eq!(server_floor.server_minimum_seconds, Some(7));
    assert_eq!(server_floor.not_before, result.observed_at + 7);
    assert_eq!(server_floor.policy, None);
    let local_floor = restrictions
        .iter()
        .find(|item| item.basis == RestrictionBasis::LocalUnscoped429Cooldown)
        .unwrap();
    assert_eq!(local_floor.scope, RestrictionScope::AccountAuthenticated);
    assert_eq!(local_floor.server_minimum_seconds, None);
    assert_eq!(local_floor.not_before, result.observed_at + 30);
    assert_eq!(
        local_floor.policy.as_deref(),
        Some("agmi.local_bare_429_cooldown.v1")
    );
    let effective = restrictions
        .iter()
        .map(RestrictionEvidence::not_before)
        .max()
        .unwrap();
    assert!(effective >= result.observed_at + 30);
    server.await.unwrap();
}

#[tokio::test]
async fn assembled_bound_expiry_conflict_preserves_authenticated_retry_minimum() {
    use super::super::{BOUND_JOB_EXPIRY_CONFLICT, response_candidates, unknown};
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    let protocol = Protocol::with_key(
        &config,
        Some(reqwest::header::HeaderValue::from_static("pk_fixture")),
    )
    .unwrap();
    let cases = [
        (LaneId::Answer, "", "13", 13),
        (
            LaneId::Judge,
            "Retry-After: 9\r\n",
            r#"24,"retry_after_seconds":6"#,
            24,
        ),
        (
            LaneId::Answer,
            "Retry-After: 2\r\n",
            r#"19,"retry_after_seconds":"60""#,
            19,
        ),
        (LaneId::Judge, "Retry-After: 31\r\n", "8", 31),
        (
            LaneId::Answer,
            "Retry-After: 7\r\nRetry-After: 18446744073709551616\r\n",
            "8",
            u64::MAX,
        ),
    ];
    let server = tokio::spawn(async move {
        for (_, header, delays, _) in cases {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_headers(&mut stream).await;
            let body = format!(
                concat!(
                    r#"{{"state":"expired","error":"job_expired","processed":true,"processed":false,"#,
                    r#""job_id":"other-job","txid":"{}","metadata":{{"retry_after_seconds":900}},"#,
                    r#""retry_after_seconds":{}}}"#,
                ),
                "a".repeat(64),
                delays,
            );
            let reply = format!(
                "HTTP/1.1 408 Request Timeout\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });

    for (kind, _, _, expected) in cases {
        let result = protocol
            .get(
                Endpoint::Job,
                Some("old-job"),
                ReadDeadline::seconds(2).unwrap(),
                RequestMeta {
                    owner: Some(kind),
                    ..meta()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            result.response.read_failure,
            Some(super::super::ReadFailure::BoundJobExpiryConflict)
        );
        assert_eq!(
            classify_source(kind, &result.response, ResponseSource::BoundJob),
            unknown(BOUND_JOB_EXPIRY_CONFLICT),
        );
        let candidates = response_candidates(&result.response);
        assert!(candidates.job_id.is_none());
        assert!(candidates.transaction_ids.is_empty());

        let restrictions = result.restrictions();
        let [restriction] = restrictions.as_slice() else {
            panic!("expected exactly one authenticated retry restriction");
        };
        assert_eq!(restriction.scope, RestrictionScope::AccountAuthenticated);
        assert_eq!(restriction.basis, RestrictionBasis::ServerRetryAfter);
        assert_eq!(restriction.server_minimum_seconds, Some(expected));
        assert_eq!(
            restriction.not_before,
            result
                .observed_at
                .saturating_add(i64::try_from(expected).unwrap_or(i64::MAX))
        );
        assert_eq!(restriction.context.resource.as_deref(), Some("old-job"));
        assert_eq!(restriction.context.meta.binding_revision, Some(1));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn independent_owner_deadlines_bound_complete_bodies_including_mine() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    let mut protocol = Protocol::new(&config).unwrap();
    protocol.key = Some(reqwest::header::HeaderValue::from_static("pk_fixture"));
    protocol.address = "configured-account".into();
    let server = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            tasks.push(tokio::spawn(async move {
                    receive_headers(&mut stream).await;
                    stream.write_all(b"HTTP/1.1 202 Accepted\r\nRetry-After: 9\r\nContent-Length: 20\r\nConnection: close\r\n\r\n").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(1300)).await;
                    let _ = stream.write_all(b"{\"job_id\":\"old-job\"}").await;
                }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });
    let mut mine_meta = meta();
    mine_meta.owner = Some(LaneId::Mine);
    let payload = json!({});
    let mine = protocol
        .prepare_submission(
            LaneId::Mine,
            &payload,
            EffectDeadline::seconds(1).unwrap(),
            mine_meta,
        )
        .unwrap();
    let (short, long, mine) = tokio::join!(
        protocol.get(
            Endpoint::Job,
            Some("old-job"),
            ReadDeadline::seconds(1).unwrap(),
            meta()
        ),
        protocol.get(
            Endpoint::Job,
            Some("old-job"),
            ReadDeadline::seconds(3).unwrap(),
            meta()
        ),
        mine.dispatch_unchecked_for_test(),
    );
    let short = short.unwrap();
    let long = long.unwrap();
    let mine = mine.unwrap();
    assert_eq!(short.response.read_failure, Some(ReadFailure::Timeout));
    assert_eq!(mine.response.read_failure, Some(ReadFailure::Timeout));
    assert_eq!(mine.context.method, "GET");
    assert_eq!(long.response.read_failure, None);
    assert_eq!(short.response.retry_after_seconds, Some(9));
    assert_eq!(
        short.restrictions()[0].scope,
        RestrictionScope::AccountAuthenticated
    );
    assert!(matches!(
        long.restrictions()[0].scope,
        RestrictionScope::Resource { .. }
    ));
    server.await.unwrap();
}

mod authority_tests {
    use super::super::*;
    use crate::config::Config;
    use crate::protocol::{Outcome, classify_source};

    #[cfg(unix)]
    #[test]
    fn credential_instance_survives_lane_reload_but_not_material_rotation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("credential");
        std::fs::write(&key, "pk_original_fixture").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut config = Config::default();
        config.network.credential_file = key.clone();
        let first = Protocol::new(&config).unwrap();
        config.capabilities.judge.timeouts.read_http_seconds += 1;
        let unchanged = Protocol::reload(&config, &first).unwrap();
        assert_eq!(first.credential_instance(), unchanged.credential_instance());
        std::fs::write(&key, "pk_rotated_fixture").unwrap();
        let rotated = Protocol::reload(&config, &unchanged).unwrap();
        assert_ne!(
            unchanged.credential_instance(),
            rotated.credential_instance()
        );
    }

    #[tokio::test]
    async fn prepared_effect_owns_request_without_polling_network() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut protocol = Protocol::new(&config).unwrap();
        protocol.key = Some(reqwest::header::HeaderValue::from_static("pk_fixture"));
        protocol.address = "configured-account".into();
        let meta = RequestMeta {
            request_id: "effect".into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Mine),
            operation_id: Some("mine".into()),
            read_key: None,
            binding_revision: None,
            dispatch_sequence: Some(1),
        };
        let payload = serde_json::json!({});
        let future = protocol
            .prepare_submission(
                LaneId::Mine,
                &payload,
                EffectDeadline::seconds(2).unwrap(),
                meta,
            )
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        drop(payload);
        drop(protocol);
        let task = tokio::spawn(future.dispatch_unchecked_for_test());
        let (mut stream, _) = listener.accept().await.unwrap();
        receive_headers(&mut stream).await;
        let body = r#"{"ok":true,"attested":0}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let response = task.await.unwrap().unwrap();
        assert_eq!(response.context.endpoint, Endpoint::Mine);
        assert_eq!(response.context.meta.dispatch_sequence, Some(1));
        assert_eq!(
            classify_source(LaneId::Mine, &response.response, ResponseSource::Submit),
            Outcome::Completed
        );
    }

    #[tokio::test]
    async fn idempotent_get_retries_once_on_stale_pooled_socket_but_mine_never_retries() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut protocol = Protocol::new(&config).unwrap();
        protocol.key = Some(reqwest::header::HeaderValue::from_static("pk_fixture"));
        protocol.address = "configured-account".into();

        let challenge_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&challenge_hits);
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            receive_headers(&mut s1).await;
            hits.fetch_add(1, Ordering::SeqCst);
            let body =
                r#"{"epoch":1,"words":["burn"],"min_chars":4,"max_chars":100,"answered":false}"#;
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            receive_headers(&mut s1).await;
            hits.fetch_add(1, Ordering::SeqCst);
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            receive_headers(&mut s2).await;
            hits.fetch_add(1, Ordering::SeqCst);
            s2.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            let (mut s3, _) = listener.accept().await.unwrap();
            receive_headers(&mut s3).await;
            hits.fetch_add(1, Ordering::SeqCst);
            drop(s3);

            let extra = tokio::time::timeout(Duration::from_millis(150), listener.accept()).await;
            assert!(
                extra.is_err(),
                "effectful GET /mine must never auto-retry on socket drop"
            );
        });

        let meta = |id: &str| RequestMeta {
            request_id: id.into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };
        let r1 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                meta("c1"),
            )
            .await
            .unwrap();
        assert_eq!(r1.response.status, 200);

        let r2 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                meta("c2"),
            )
            .await
            .expect(
                "idempotent GET /challenge should transparently retry once on stale socket drop",
            );
        assert_eq!(r2.response.status, 200);
        assert_eq!(challenge_hits.load(Ordering::SeqCst), 3);

        let mine_meta = RequestMeta {
            request_id: "m1".into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Mine),
            operation_id: Some("mine-1".into()),
            read_key: None,
            binding_revision: None,
            dispatch_sequence: Some(1),
        };
        let mine_res = protocol
            .prepare_submission(
                LaneId::Mine,
                &serde_json::json!({}),
                EffectDeadline::seconds(3).unwrap(),
                mine_meta,
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await;
        assert!(
            mine_res.is_err(),
            "dropped Mine socket must error without retry"
        );
        server.await.unwrap();
        assert_eq!(challenge_hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn origin_failover_read_and_restriction_matrix_preserves_canonical_origin() {
        use crate::net::origins::OriginPlan;
        use crate::protocol::ReadFailure;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("credential");
        std::fs::write(&cred, "pk_secret_failover_token_999\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_url = format!("http://{}", primary.local_addr().unwrap());
        let mirror_url = format!("http://{}", mirror.local_addr().unwrap());
        let trap_url = format!("http://{}", trap.local_addr().unwrap());

        let mut config = Config::default();
        config.network.base_url = primary_url.clone();
        config.network.trusted_origins = vec![primary_url.clone(), mirror_url.clone()];
        config.network.credential_file = cred;
        config.network.address = format!("poa1{}", "1".repeat(32));

        let plan = OriginPlan::validated(
            reqwest::Url::parse(&primary_url).unwrap(),
            vec![reqwest::Url::parse(&mirror_url).unwrap()],
            Some(3),
            2,
            2,
            0,
            true,
        )
        .unwrap();
        let protocol = Protocol::new_with_plan(&config, plan).unwrap();

        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);
        let th = Arc::clone(&trap_hits);

        let trap_task = tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_millis(600), trap.accept())
                .await
                .is_ok()
            {
                th.fetch_add(1, Ordering::SeqCst);
            }
        });

        let primary_responses: Vec<(&'static str, String)> = vec![
            ("502 Bad Gateway", "<html>502</html>".into()),
            ("522 Origin Timed Out", String::new()),
            ("503 Service Unavailable\r\nRetry-After: 45", "{}".into()),
            ("503 Service Unavailable\r\nRetry-After: nope", "{}".into()),
            (
                "503 Service Unavailable",
                r#"{"retry_after_seconds":30}"#.into(),
            ),
            (
                "503 Service Unavailable",
                format!(
                    r#"{{"error":"{}"}}"#,
                    crate::protocol::HALT_MIDDLEWARE_ERROR
                ),
            ),
            ("502 Bad Gateway", r#"{"error":"a","error":"b"}"#.into()),
            (
                "502 Bad Gateway",
                "oops pk_secret_failover_token_999".into(),
            ),
            ("500 Internal Server Error", r#"{"error":"boom"}"#.into()),
            ("429 Too Many Requests", r#"{"error":"slow down"}"#.into()),
            ("404 Not Found", r#"{"error":"missing"}"#.into()),
            ("302 Found", format!("redirect:{trap_url}")),
        ];

        let trap_for_header = trap_url.clone();
        let primary_task = tokio::spawn(async move {
            for (idx, (status_line, body)) in primary_responses.into_iter().enumerate() {
                let (mut s, _) = primary.accept().await.unwrap();
                receive_headers(&mut s).await;
                let extra_hdr = if idx == 11 {
                    format!("Location: {trap_for_header}/steal\r\n")
                } else {
                    String::new()
                };
                s.write_all(
                    format!(
                        "HTTP/1.1 {status_line}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
        });

        let mirror_task = tokio::spawn(async move {
            let ok_body = r#"{"epoch":11,"words":["alpha","beta"],"answered":false}"#;
            for _ in 0..2 {
                let (mut s, _) = mirror.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 512];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                let headers = String::from_utf8_lossy(&raw);
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains("x-api-key: pk_secret_failover_token_999")
                );
                mh.fetch_add(1, Ordering::SeqCst);
                s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_body}",
                        ok_body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
            let extra = tokio::time::timeout(Duration::from_millis(250), mirror.accept()).await;
            assert!(extra.is_err(), "terminal statuses must never reach mirror");
        });

        let req_meta = |id: &str| RequestMeta {
            request_id: id.into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };

        for case_id in ["c1", "c2"] {
            let resp = protocol
                .get(
                    Endpoint::Challenge,
                    None,
                    ReadDeadline::seconds(3).unwrap(),
                    req_meta(case_id),
                )
                .await
                .unwrap();
            assert_eq!(resp.response.status, 200);
            assert_eq!(resp.context.origin, primary_url);
        }
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 2);

        let r3 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                req_meta("c3"),
            )
            .await
            .unwrap();
        assert_eq!(r3.response.status, 503);
        assert_eq!(r3.header_retry_after_seconds, Some(45));

        let r4 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                req_meta("c4"),
            )
            .await
            .unwrap();
        assert_eq!(r4.response.status, 503);
        assert!(r4.header_retry_after_invalid);

        let r5 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                req_meta("c5"),
            )
            .await
            .unwrap();
        assert_eq!(r5.response.status, 503);
        assert_eq!(r5.response.retry_after_seconds, Some(30));

        let r6 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                req_meta("c6"),
            )
            .await
            .unwrap();
        assert_eq!(r6.response.status, 503);

        let r7 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                req_meta("c7"),
            )
            .await
            .unwrap();
        assert_eq!(r7.response.read_failure, Some(ReadFailure::InvalidJson));

        let r8 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                req_meta("c8"),
            )
            .await
            .unwrap();
        assert_eq!(
            r8.response.read_failure,
            Some(ReadFailure::CredentialEchoRedacted)
        );

        for (id, expected_status) in [("c9", 500), ("c10", 429), ("c11", 404), ("c12", 302)] {
            let resp = protocol
                .get(
                    Endpoint::Challenge,
                    None,
                    ReadDeadline::seconds(3).unwrap(),
                    req_meta(id),
                )
                .await
                .unwrap();
            assert_eq!(resp.response.status, expected_status);
        }

        primary_task.await.unwrap();
        mirror_task.await.unwrap();
        trap_task.await.unwrap();
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 2);
        assert_eq!(trap_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn effect_mutations_advance_only_on_preconnect_and_never_after_delivery_or_expired_cutoff()
     {
        use crate::net::origins::OriginPlan;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("credential");
        std::fs::write(&cred, "pk_mutation_conservation_key\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_primary_url = format!("http://{}", closed_listener.local_addr().unwrap());
        drop(closed_listener);

        let mirror1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror1_url = format!("http://{}", mirror1.local_addr().unwrap());
        let mirror1_hits = Arc::new(AtomicUsize::new(0));
        let m1h = Arc::clone(&mirror1_hits);

        let mirror1_task = tokio::spawn(async move {
            let (mut s, _) = mirror1.accept().await.unwrap();
            receive_headers(&mut s).await;
            m1h.fetch_add(1, Ordering::SeqCst);
            let body = format!(r#"{{"ok":true,"challenge_txid":"{}"}}"#, "a".repeat(64));
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let extra = tokio::time::timeout(Duration::from_millis(200), mirror1.accept()).await;
            assert!(
                extra.is_err(),
                "expired cutoff must prevent alternate mutation delivery"
            );
        });

        let mut cfg1 = Config::default();
        cfg1.network.base_url = dead_primary_url.clone();
        cfg1.network.trusted_origins = vec![dead_primary_url.clone(), mirror1_url.clone()];
        cfg1.network.credential_file = cred.clone();
        cfg1.network.address = format!("poa1{}", "1".repeat(32));
        let plan1 = OriginPlan::validated(
            reqwest::Url::parse(&dead_primary_url).unwrap(),
            vec![reqwest::Url::parse(&mirror1_url).unwrap()],
            None,
            2,
            3,
            0,
            true,
        )
        .unwrap();
        let proto1 = Protocol::new_with_plan(&cfg1, plan1).unwrap();
        let answer_payload = serde_json::json!({"answer":"A sufficiently long valid test answer for conservation check."});
        let intent = crate::protocol::EffectIntent::Answer(
            crate::protocol::AnswerIntent::new(&answer_payload).unwrap(),
        );
        let meta = RequestMeta {
            request_id: "eff-1".into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: Some("op-1".into()),
            read_key: None,
            binding_revision: Some(1),
            dispatch_sequence: Some(1),
        };
        let ok = intent
            .prepare_with_header_slot_and_cutoff(
                &proto1,
                &answer_payload,
                EffectDeadline::seconds(3).unwrap(),
                meta.clone(),
                HeaderRestrictionsSlot::new(),
                Some(EffectDispatchCutoff {
                    observation_admit_before: Some(
                        std::time::Instant::now() + Duration::from_secs(10),
                    ),
                    identity_permit_admit_before: Some(
                        std::time::Instant::now() + Duration::from_secs(10),
                    ),
                    stop: None,
                }),
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await
            .unwrap();
        assert_eq!(ok.response.status, 200);
        assert_eq!(ok.context.origin, dead_primary_url);
        assert!(matches!(
            classify_source(LaneId::Answer, &ok.response, ResponseSource::Submit),
            Outcome::Included { .. }
        ));
        assert_eq!(proto1.delivery_snapshot().usable_fallback_completions, 0);
        ok.class_settlement.unwrap().record_validation(true);
        assert_eq!(proto1.delivery_snapshot().usable_fallback_completions, 1);

        let blocked = intent
            .prepare_with_header_slot_and_cutoff(
                &proto1,
                &answer_payload,
                EffectDeadline::seconds(3).unwrap(),
                meta,
                HeaderRestrictionsSlot::new(),
                Some(EffectDispatchCutoff {
                    observation_admit_before: Some(std::time::Instant::now()),
                    identity_permit_admit_before: None,
                    stop: None,
                }),
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await;
        assert!(blocked.is_err());
        mirror1_task.await.unwrap();
        assert_eq!(mirror1_hits.load(Ordering::SeqCst), 1);

        let primary2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2_url = format!("http://{}", primary2.local_addr().unwrap());
        let m2_url = format!("http://{}", mirror2.local_addr().unwrap());
        let mirror2_hits = Arc::new(AtomicUsize::new(0));
        let m2h = Arc::clone(&mirror2_hits);

        let p2_task = tokio::spawn(async move {
            let (mut s1, _) = primary2.accept().await.unwrap();
            receive_headers(&mut s1).await;
            drop(s1);
            let (mut s2, _) = primary2.accept().await.unwrap();
            receive_headers(&mut s2).await;
            s2.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let (mut s3, _) = primary2.accept().await.unwrap();
            receive_headers(&mut s3).await;
            drop(s3);
        });
        let m2_task = tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_millis(400), mirror2.accept())
                .await
                .is_ok()
            {
                m2h.fetch_add(1, Ordering::SeqCst);
            }
        });

        let mut cfg2 = Config::default();
        cfg2.network.base_url = p2_url.clone();
        cfg2.network.trusted_origins = vec![p2_url.clone(), m2_url.clone()];
        cfg2.network.credential_file = cred;
        cfg2.network.address = format!("poa1{}", "1".repeat(32));
        let plan2 = OriginPlan::validated(
            reqwest::Url::parse(&p2_url).unwrap(),
            vec![reqwest::Url::parse(&m2_url).unwrap()],
            None,
            2,
            3,
            0,
            true,
        )
        .unwrap();
        let proto2 = Protocol::new_with_plan(&cfg2, plan2).unwrap();

        let ans_err = proto2
            .prepare_submission(
                LaneId::Answer,
                &answer_payload,
                EffectDeadline::seconds(3).unwrap(),
                RequestMeta {
                    request_id: "e-ans".into(),
                    database_id: "journal".into(),
                    authority_epoch: 1,
                    owner: Some(LaneId::Answer),
                    operation_id: Some("op-ans".into()),
                    read_key: None,
                    binding_revision: Some(1),
                    dispatch_sequence: Some(1),
                },
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await;
        assert!(ans_err.is_err());

        let grade_payload = serde_json::json!({
            "assignment": "a".repeat(64),
            "score": 2,
            "reasoning": "Clear and accurate reasoning for conservation check."
        });
        let grade_resp = proto2
            .prepare_submission(
                LaneId::Judge,
                &grade_payload,
                EffectDeadline::seconds(3).unwrap(),
                RequestMeta {
                    request_id: "e-grade".into(),
                    database_id: "journal".into(),
                    authority_epoch: 1,
                    owner: Some(LaneId::Judge),
                    operation_id: Some("op-grade".into()),
                    read_key: None,
                    binding_revision: Some(1),
                    dispatch_sequence: Some(2),
                },
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await
            .unwrap();
        assert_eq!(grade_resp.response.status, 502);

        let mine_err = proto2
            .prepare_submission(
                LaneId::Mine,
                &serde_json::json!({}),
                EffectDeadline::seconds(3).unwrap(),
                RequestMeta {
                    request_id: "e-mine".into(),
                    database_id: "journal".into(),
                    authority_epoch: 1,
                    owner: Some(LaneId::Mine),
                    operation_id: Some("op-mine".into()),
                    read_key: None,
                    binding_revision: Some(1),
                    dispatch_sequence: Some(3),
                },
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await;
        assert!(mine_err.is_err());

        p2_task.await.unwrap();
        m2_task.await.unwrap();
        assert_eq!(
            mirror2_hits.load(Ordering::SeqCst),
            0,
            "post-connect failure or 502 on any mutation must NEVER touch mirror"
        );
    }

    #[test]
    fn edge_classifier_rejects_json_halt_rate_limit_and_unknown_plain_text() {
        use crate::protocol::{is_edge_failover_body_safe, is_edge_failover_response_safe};

        assert!(is_edge_failover_response_safe(None, b"", None));
        assert!(is_edge_failover_response_safe(
            Some("text/html; charset=utf-8"),
            b"<!DOCTYPE html><html><title>502 Bad Gateway</title></html>",
            None,
        ));
        assert!(is_edge_failover_response_safe(
            Some("text/plain"),
            b"502 Bad Gateway",
            None,
        ));
        assert!(is_edge_failover_response_safe(
            Some("text/plain"),
            b"upstream connect error or disconnect/reset before headers",
            None,
        ));

        assert!(!is_edge_failover_response_safe(
            Some("application/json"),
            b"",
            None,
        ));
        for body in [
            br#"{"status":"halted"}"#.as_slice(),
            br#"{"status":"paused"}"#,
            br#"{"code":"rate_limited"}"#,
            br#"{"error":{"nested":"unavailable"}}"#,
            br#"{"retry_after_seconds":120}"#,
            b"\"error\"",
            b"503",
            b"true",
            b"null",
            b"{malformed",
            b"[1, 2]",
            b"endpoint temporarily halted",
            b"service halted by operator",
            b"Service unavailable: emergency halt in effect.",
            b"Service unavailable: API hardening in progress",
            b"rate limit exceeded",
            b"<html><body>service halted for maintenance</body></html>",
            b"<html><body>origin application notice</body></html>",
            b"<html><body>origin paused</body></html>",
            b"arbitrary unrecognised application text",
        ] {
            assert!(
                !is_edge_failover_body_safe(body, None),
                "body must NOT pass edge failover classifier: {:?}",
                String::from_utf8_lossy(body)
            );
        }
        assert!(!is_edge_failover_response_safe(
            Some("text/html"),
            b"<html>502 Bad Gateway pk_secret_123</html>",
            Some("pk_secret_123"),
        ));
    }

    #[tokio::test]
    async fn authority_revocation_blocks_inflight_read_from_contacting_revoked_mirror() {
        use crate::net::origins::OriginPlan;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", primary.local_addr().unwrap());
        let m_url = format!("http://{}", mirror.local_addr().unwrap());
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);

        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let p_task = tokio::spawn(async move {
            let (mut s, _) = primary.accept().await.unwrap();
            receive_headers(&mut s).await;
            let _ = arrived_tx.send(());
            let _ = release_rx.await;
            let body = b"<html>502 Bad Gateway</html>";
            s.write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.write_all(body).await.unwrap();
        });
        let m_task = tokio::spawn(async move {
            if let Ok(Ok((mut s, _))) =
                tokio::time::timeout(Duration::from_millis(400), mirror.accept()).await
            {
                mh.fetch_add(1, Ordering::SeqCst);
                receive_headers(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await
                    .unwrap();
            }
        });

        let mut config = Config::default();
        config.network.base_url = p_url.clone();
        config.network.address = format!("poa1{}", "1".repeat(32));
        config.network.trusted_origins = vec![p_url.clone(), m_url.clone()];
        let plan = OriginPlan::validated(
            reqwest::Url::parse(&p_url).unwrap(),
            vec![reqwest::Url::parse(&m_url).unwrap()],
            None,
            5,
            15,
            300,
            true,
        )
        .unwrap();
        let old_proto = Arc::new(
            Protocol::with_credential_and_plan(&config, b"pk_f1_revoke_secret", plan).unwrap(),
        );
        let token = old_proto.capture_fence_token();
        let slot = HeaderRestrictionsSlot::new();
        let old_clone = Arc::clone(&old_proto);
        let inflight = tokio::spawn(async move {
            old_clone
                .get_with_header_slot_and_token(
                    Endpoint::Identity,
                    None,
                    ReadDeadline::seconds(5).unwrap(),
                    RequestMeta {
                        request_id: "f1-inflight".into(),
                        database_id: "journal".into(),
                        authority_epoch: 1,
                        owner: None,
                        operation_id: None,
                        read_key: None,
                        binding_revision: None,
                        dispatch_sequence: None,
                    },
                    slot,
                    token,
                )
                .await
        });

        arrived_rx.await.unwrap();
        let mut downgraded_cfg = config.clone();
        downgraded_cfg.network.trusted_origins = vec![p_url.clone()];
        let primary_only = OriginPlan::primary_only(reqwest::Url::parse(&p_url).unwrap());
        let _new_proto =
            Protocol::reload_with_plan(&downgraded_cfg, &old_proto, primary_only, true).unwrap();
        let _ = release_tx.send(());

        let resp = inflight.await.unwrap().unwrap();
        assert_eq!(resp.response.status, 502);
        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(
            mirror_hits.load(Ordering::SeqCst),
            0,
            "F1: revoked mirror must never receive credentials from outstanding reads"
        );
    }

    #[tokio::test]
    async fn body_only_restriction_trips_shared_fence_for_concurrent_reads() {
        use crate::net::origins::OriginPlan;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", primary.local_addr().unwrap());
        let m_url = format!("http://{}", mirror.local_addr().unwrap());
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);

        let (y_arrived_tx, y_arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (y_release_tx, y_release_rx) = tokio::sync::oneshot::channel::<()>();

        let p_task = tokio::spawn(async move {
            let (mut sy, _) = primary.accept().await.unwrap();
            receive_headers(&mut sy).await;
            let _ = y_arrived_tx.send(());

            let (mut sx, _) = primary.accept().await.unwrap();
            receive_headers(&mut sx).await;
            let body_x = br#"{"retry_after_seconds":120}"#;
            sx.write_all(
                format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_x.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            sx.write_all(body_x).await.unwrap();

            let _ = y_release_rx.await;
            let body_y = b"<html>502 Bad Gateway</html>";
            sy.write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_y.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            sy.write_all(body_y).await.unwrap();
        });
        let m_task = tokio::spawn(async move {
            if let Ok(Ok((mut s, _))) =
                tokio::time::timeout(Duration::from_millis(400), mirror.accept()).await
            {
                mh.fetch_add(1, Ordering::SeqCst);
                receive_headers(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await
                    .unwrap();
            }
        });

        let mut config = Config::default();
        config.network.base_url = p_url.clone();
        config.network.address = format!("poa1{}", "1".repeat(32));
        config.network.trusted_origins = vec![p_url.clone(), m_url.clone()];
        let plan = OriginPlan::validated(
            reqwest::Url::parse(&p_url).unwrap(),
            vec![reqwest::Url::parse(&m_url).unwrap()],
            None,
            5,
            15,
            300,
            true,
        )
        .unwrap();
        let proto = Arc::new(
            Protocol::with_credential_and_plan(&config, b"pk_f2_body_fence_secret", plan).unwrap(),
        );

        let tok_y = proto.capture_fence_token();
        let slot_y = HeaderRestrictionsSlot::new();
        let py = Arc::clone(&proto);
        let task_y = tokio::spawn(async move {
            py.get_with_header_slot_and_token(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                RequestMeta {
                    request_id: "f2-read-y".into(),
                    database_id: "journal".into(),
                    authority_epoch: 1,
                    owner: None,
                    operation_id: None,
                    read_key: None,
                    binding_revision: None,
                    dispatch_sequence: None,
                },
                slot_y,
                tok_y,
            )
            .await
        });
        y_arrived_rx.await.unwrap();

        let tok_x = proto.capture_fence_token();
        let slot_x = HeaderRestrictionsSlot::new();
        let resp_x = proto
            .get_with_header_slot_and_token(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                RequestMeta {
                    request_id: "f2-read-x".into(),
                    database_id: "journal".into(),
                    authority_epoch: 1,
                    owner: None,
                    operation_id: None,
                    read_key: None,
                    binding_revision: None,
                    dispatch_sequence: None,
                },
                slot_x.clone(),
                tok_x,
            )
            .await
            .unwrap();
        assert_eq!(resp_x.response.status, 503);
        assert_eq!(resp_x.response.retry_after_seconds, Some(120));
        let _ = y_release_tx.send(());
        let resp_y = task_y.await.unwrap().unwrap();
        assert_eq!(resp_y.response.status, 502);
        let drained = slot_x.take_evidence();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].server_minimum_seconds, Some(120));
        slot_x.acknowledge_fence();

        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(
            mirror_hits.load(Ordering::SeqCst),
            0,
            "F2: body-only retry_after_seconds must veto sibling secondary origin failover"
        );
    }

    fn accept_identity(hosted: &HostedResponse) {
        assert!(matches!(
            hosted
                .response
                .hosted_identity_body(Some(&hosted.context.address), &hosted.context.chain),
            HostedIdentityBody::Verified(_)
        ));
        hosted
            .class_settlement
            .as_ref()
            .unwrap()
            .record_validation(true);
    }

    #[tokio::test]
    async fn three_origin_probe_failover_commits_c_and_only_verified_mirrors_stick() {
        use crate::net::origins::OriginPlan;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let make_meta = |id: &str| RequestMeta {
            request_id: id.into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: None,
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };

        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_url = format!("http://{}", a.local_addr().unwrap());
        let b_url = format!("http://{}", b.local_addr().unwrap());
        let c_url = format!("http://{}", c.local_addr().unwrap());

        let addr = format!("poa1{}", "1".repeat(32));
        let ok_body = format!(r#"{{"address":"{addr}","chain_id":"poa-mainnet-1"}}"#);

        let a_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut s, _) = a.accept().await.unwrap();
                receive_headers(&mut s).await;
                let body = b"<html>502 Bad Gateway</html>";
                s.write_all(
                    format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                s.write_all(body).await.unwrap();
            }
        });
        let ok_b = ok_body.clone();
        let b_task = tokio::spawn(async move {
            let (mut s1, _) = b.accept().await.unwrap();
            receive_headers(&mut s1).await;
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )
            .await
            .unwrap();
            let (mut invalid, _) = b.accept().await.unwrap();
            receive_headers(&mut invalid).await;
            invalid
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            let (mut s2, _) = b.accept().await.unwrap();
            receive_headers(&mut s2).await;
            s2.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    ok_b.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s2.write_all(ok_b.as_bytes()).await.unwrap();
            let (mut s3, _) = b.accept().await.unwrap();
            receive_headers(&mut s3).await;
            let body = b"<html>502 Bad Gateway</html>";
            s3.write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s3.write_all(body).await.unwrap();
        });
        let ok_c = ok_body.clone();
        let c_task = tokio::spawn(async move {
            let (mut s, _) = c.accept().await.unwrap();
            receive_headers(&mut s).await;
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    ok_c.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.write_all(ok_c.as_bytes()).await.unwrap();
        });

        let mut config = Config::default();
        config.network.base_url = a_url.clone();
        config.network.address = addr;
        config.network.trusted_origins = vec![a_url.clone(), b_url.clone(), c_url.clone()];
        let plan = OriginPlan::validated(
            reqwest::Url::parse(&a_url).unwrap(),
            vec![
                reqwest::Url::parse(&b_url).unwrap(),
                reqwest::Url::parse(&c_url).unwrap(),
            ],
            None,
            5,
            15,
            1,
            true,
        )
        .unwrap();
        let proto = Protocol::with_credential_and_plan(&config, b"pk_f8_f13_secret", plan).unwrap();

        let r1 = proto
            .get(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                make_meta("f13-401"),
            )
            .await
            .unwrap();
        assert_eq!(r1.response.status, 401);
        assert_eq!(proto.origin_router().delivery_snapshot().preferred_index, 0);

        let invalid = proto
            .get(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                make_meta("empty-identity"),
            )
            .await
            .unwrap();
        assert_eq!(invalid.response.status, 200);
        assert!(invalid.response.read_failure.is_none());
        assert!(matches!(
            invalid
                .response
                .hosted_identity_body(Some(&config.network.address), &config.network.chain),
            HostedIdentityBody::Invalid
        ));
        invalid
            .class_settlement
            .as_ref()
            .unwrap()
            .record_validation(false);
        drop(invalid);
        let snap = proto.delivery_snapshot();
        assert_eq!(snap.logical_requests_attempting_fallback, 2);
        assert_eq!(snap.usable_fallback_completions, 0);
        assert_eq!(snap.preferred_index, 0);
        assert_eq!(snap.origins[1].last_success_at, None);
        let windows = proto.delivery_windows_snapshot();
        assert_eq!(
            windows.window_15m.origins[1].failures_by_reason["unusable_http"],
            2
        );
        assert_eq!(windows.window_15m.origins[2].requests, 0);

        let r2 = proto
            .get(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                make_meta("f8-setup-b"),
            )
            .await
            .unwrap();
        assert_eq!(r2.response.status, 200);
        assert_eq!(proto.delivery_snapshot().preferred_index, 0);
        accept_identity(&r2);
        assert_eq!(proto.delivery_snapshot().preferred_index, 1);
        assert_eq!(proto.delivery_snapshot().usable_fallback_completions, 1);
        assert_eq!(
            proto.delivery_windows_snapshot().window_1h.origins[1].successes,
            1
        );

        tokio::time::sleep(Duration::from_millis(1100)).await;

        let r3 = proto
            .get(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                make_meta("f8-probe-c"),
            )
            .await
            .unwrap();
        assert_eq!(r3.response.status, 200);
        accept_identity(&r3);
        assert_eq!(
            proto.origin_router().delivery_snapshot().preferred_index,
            2,
            "F8: failed probe A->B->C must commit C instead of renewing failing B"
        );

        a_task.await.unwrap();
        b_task.await.unwrap();
        c_task.await.unwrap();
    }

    #[tokio::test]
    async fn revoked_sticky_mirror_is_blocked_before_initial_dispatch() {
        use crate::net::origins::OriginPlan;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", primary.local_addr().unwrap());
        let m_url = format!("http://{}", mirror.local_addr().unwrap());
        let addr = format!("poa1{}", "1".repeat(32));
        let ok_body = format!(r#"{{"address":"{addr}","chain_id":"poa-mainnet-1"}}"#);
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);

        let p_task = tokio::spawn(async move {
            let (mut s, _) = primary.accept().await.unwrap();
            receive_headers(&mut s).await;
            let body = b"<html>502 Bad Gateway</html>";
            s.write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.write_all(body).await.unwrap();
        });
        let ok_m = ok_body.clone();
        let m_task = tokio::spawn(async move {
            let (mut s1, _) = mirror.accept().await.unwrap();
            mh.fetch_add(1, Ordering::SeqCst);
            receive_headers(&mut s1).await;
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    ok_m.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s1.write_all(ok_m.as_bytes()).await.unwrap();

            if let Ok(Ok((mut s2, _))) =
                tokio::time::timeout(Duration::from_millis(300), mirror.accept()).await
            {
                mh.fetch_add(1, Ordering::SeqCst);
                receive_headers(&mut s2).await;
                s2.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await
                .unwrap();
            }
        });

        let mut config = Config::default();
        config.network.base_url = p_url.clone();
        config.network.address = addr;
        config.network.trusted_origins = vec![p_url.clone(), m_url.clone()];
        let plan = OriginPlan::validated(
            reqwest::Url::parse(&p_url).unwrap(),
            vec![reqwest::Url::parse(&m_url).unwrap()],
            None,
            5,
            15,
            300,
            true,
        )
        .unwrap();
        let old_proto = Arc::new(
            Protocol::with_credential_and_plan(&config, b"pk_f1_sticky_init_secret", plan).unwrap(),
        );
        let mk_meta = |id: &str| RequestMeta {
            request_id: id.into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: None,
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };
        let r1 = old_proto
            .get(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                mk_meta("f1-sticky-setup"),
            )
            .await
            .unwrap();
        assert_eq!(r1.response.status, 200);
        accept_identity(&r1);
        assert_eq!(
            old_proto
                .origin_router()
                .delivery_snapshot()
                .preferred_index,
            1
        );

        let queued_token = old_proto.capture_fence_token();
        let slot = HeaderRestrictionsSlot::new();
        let mut downgraded_cfg = config.clone();
        downgraded_cfg.network.trusted_origins = vec![p_url.clone()];
        let primary_only = OriginPlan::primary_only(reqwest::Url::parse(&p_url).unwrap());
        let _new_proto =
            Protocol::reload_with_plan(&downgraded_cfg, &old_proto, primary_only, true).unwrap();

        let res = old_proto
            .get_with_header_slot_and_token(
                Endpoint::Identity,
                None,
                ReadDeadline::seconds(5).unwrap(),
                mk_meta("f1-sticky-post-revoke"),
                slot,
                queued_token,
            )
            .await;
        assert!(res.is_err());

        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(
            mirror_hits.load(Ordering::SeqCst),
            1,
            "F1: revoked sticky mirror must never receive an initial credential-bearing dispatch"
        );
    }

    #[tokio::test]
    async fn c4_ambiguous_5xx_on_effect_post_never_advances_and_preserves_unknown_classification() {
        use crate::net::origins::{OriginEndpointClass, OriginPlan};
        use crate::protocol::ReadFailure;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", primary.local_addr().unwrap());
        let m_url = format!("http://{}", mirror.local_addr().unwrap());
        let addr = format!("poa1{}", "1".repeat(32));
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let cases: [(LaneId, u16, &'static str, &'static str, &'static str); 6] = [
            (
                LaneId::Answer,
                502,
                "502 Bad Gateway",
                "text/html",
                "<html>502 Bad Gateway</html>",
            ),
            (
                LaneId::Answer,
                503,
                "503 Service Unavailable",
                "text/plain",
                "503 Service Unavailable",
            ),
            (LaneId::Answer, 504, "504 Gateway Timeout", "text/plain", ""),
            (LaneId::Judge, 502, "502 Bad Gateway", "text/plain", ""),
            (
                LaneId::Judge,
                503,
                "503 Service Unavailable",
                "text/html",
                "<html>503 Service Unavailable</html>",
            ),
            (
                LaneId::Judge,
                504,
                "504 Gateway Timeout",
                "text/plain",
                "504 Gateway Timeout",
            ),
        ];

        let server_cases = cases;
        let p_task = tokio::spawn(async move {
            for (_, _, status_line, content_type, body) in server_cases {
                let (mut s, _) = primary.accept().await.unwrap();
                receive_headers(&mut s).await;
                s.write_all(
                    format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
        });
        let m_task = tokio::spawn(async move {
            tokio::select! {
                accepted = mirror.accept() => {
                    if let Ok((mut s, _)) = accepted {
                        mh.fetch_add(1, Ordering::SeqCst);
                        receive_headers(&mut s).await;
                        let body = r#"{"ok":true,"job_id":"mirror_should_never_run"}"#;
                        let _ = s.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    }
                }
                _ = done_rx => {}
            }
        });

        let mut config = Config::default();
        config.network.base_url = p_url.clone();
        config.network.address = addr;
        config.network.trusted_origins = vec![p_url.clone(), m_url.clone()];
        let plan = OriginPlan::validated(
            reqwest::Url::parse(&p_url).unwrap(),
            vec![reqwest::Url::parse(&m_url).unwrap()],
            None,
            5,
            15,
            60,
            true,
        )
        .unwrap();
        let proto =
            Protocol::with_credential_and_plan(&config, b"pk_c4_effect_5xx_secret", plan).unwrap();

        let answer_payload = serde_json::json!({
            "answer": "A sufficiently long valid test answer for ambiguous 5xx conservation."
        });
        let grade_payload = serde_json::json!({
            "assignment": "a".repeat(64),
            "score": 2,
            "reasoning": "Clear and accurate reasoning for ambiguous 5xx conservation."
        });

        for (idx, (kind, expected_status, _, _, _)) in cases.into_iter().enumerate() {
            let payload = if kind == LaneId::Answer {
                &answer_payload
            } else {
                &grade_payload
            };
            let resp = proto
                .prepare_submission(
                    kind,
                    payload,
                    EffectDeadline::seconds(3).unwrap(),
                    RequestMeta {
                        request_id: format!("c4-eff-{idx}"),
                        database_id: "journal".into(),
                        authority_epoch: 1,
                        owner: Some(kind),
                        operation_id: Some(format!("op-c4-{idx}")),
                        read_key: None,
                        binding_revision: Some(1),
                        dispatch_sequence: Some(u64::try_from(idx + 1).unwrap()),
                    },
                )
                .unwrap()
                .dispatch_unchecked_for_test()
                .await
                .unwrap();
            assert_eq!(resp.response.status, expected_status);
            assert_eq!(resp.response.read_failure, Some(ReadFailure::InvalidJson));
            assert!(
                matches!(
                    classify_source(kind, &resp.response, ResponseSource::Submit),
                    Outcome::Unknown { .. }
                ),
                "ambiguous {expected_status} on {kind:?} must classify as Unknown"
            );
        }

        let _ = done_tx.send(());
        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(
            mirror_hits.load(Ordering::SeqCst),
            0,
            "ambiguous 502/503/504 on Answer/Grade POST must NEVER advance to fallback origin"
        );
        let snap = proto.delivery_snapshot();
        assert_eq!(snap.preferred_index, 0);
        assert_eq!(snap.failover_count, 0);
        assert_eq!(snap.logical_requests_attempting_fallback, 0);
        assert_eq!(snap.usable_fallback_completions, 0);
        assert_eq!(snap.origins.len(), 2);
        assert_eq!(
            snap.origins[0].last_failure_reason.as_deref(),
            Some("edge_unavailable")
        );
        assert_eq!(
            snap.origins[0].last_endpoint_class,
            Some(OriginEndpointClass::Effect)
        );
        assert_eq!(snap.origins[0].usable_completions, 0);
        assert_eq!(snap.origins[1].usable_completions, 0);
    }

    #[tokio::test]
    async fn c4_origin_disagreement_503_advances_read_and_429_retry_after_vetoes_sibling_secondary()
    {
        use crate::net::origins::OriginPlan;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", primary.local_addr().unwrap());
        let m_url = format!("http://{}", mirror.local_addr().unwrap());
        let addr = format!("poa1{}", "1".repeat(32));
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);

        let (y_arrived_tx, y_arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (y_release_tx, y_release_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let p_task = tokio::spawn(async move {
            let (mut s_edge, _) = primary.accept().await.unwrap();
            receive_headers(&mut s_edge).await;
            let edge_body = "503 Service Unavailable";
            s_edge
                .write_all(
                    format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{edge_body}",
                        edge_body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let (mut sy, _) = primary.accept().await.unwrap();
            receive_headers(&mut sy).await;
            let _ = y_arrived_tx.send(());

            let (mut sx, _) = primary.accept().await.unwrap();
            receive_headers(&mut sx).await;
            let body_429 = r#"{"error":"rate_limited"}"#;
            sx.write_all(
                format!(
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_429}",
                    body_429.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            let _ = y_release_rx.await;
            sy.write_all(
                format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{edge_body}",
                    edge_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let m_task = tokio::spawn(async move {
            let (mut s1, _) = mirror.accept().await.unwrap();
            mh.fetch_add(1, Ordering::SeqCst);
            receive_headers(&mut s1).await;
            let ok_body = r#"{"epoch":42,"words":["amber"],"answered":false}"#;
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_body}",
                    ok_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            tokio::select! {
                accepted = mirror.accept() => {
                    if let Ok((mut s2, _)) = accepted {
                        mh.fetch_add(1, Ordering::SeqCst);
                        receive_headers(&mut s2).await;
                        let _ = s2.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                    }
                }
                _ = done_rx => {}
            }
        });

        let mut config = Config::default();
        config.network.base_url = p_url.clone();
        config.network.address = addr;
        config.network.trusted_origins = vec![p_url.clone(), m_url.clone()];
        let plan = OriginPlan::validated(
            reqwest::Url::parse(&p_url).unwrap(),
            vec![reqwest::Url::parse(&m_url).unwrap()],
            None,
            5,
            15,
            0,
            true,
        )
        .unwrap();
        let proto = Arc::new(
            Protocol::with_credential_and_plan(&config, b"pk_c4_disagreement_secret", plan)
                .unwrap(),
        );

        let mk_meta = |id: &str, owner: LaneId| RequestMeta {
            request_id: id.into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(owner),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };

        let r_edge = proto
            .get_with_slot(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(5).unwrap(),
                mk_meta("c4-edge-503", LaneId::Answer),
                None,
                None,
                None,
                Some(proto.reserve_read_lease(Endpoint::Challenge).unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(r_edge.response.status, 200);
        assert_eq!(r_edge.context.origin, p_url);
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 1);
        assert_eq!(proto.delivery_snapshot().usable_fallback_completions, 0);
        let sibling = r_edge.clone();
        for consumer in [r_edge, sibling] {
            crate::protocol::parse_challenge(&consumer.response).unwrap();
            consumer.class_settlement.unwrap().record_validation(true);
        }
        let windows = proto.delivery_windows_snapshot();
        assert_eq!(windows.window_1h.origins[1].requests, 1);
        assert_eq!(windows.window_1h.origins[1].successes, 1);
        let snap_a = proto.delivery_snapshot();
        assert_eq!(snap_a.logical_requests_attempting_fallback, 1);
        assert_eq!(snap_a.usable_fallback_completions, 1);
        assert_eq!(snap_a.failover_count, 1);
        assert!(snap_a.last_failover_at.is_some());
        assert_eq!(
            snap_a.origins[0].last_failure_reason.as_deref(),
            Some("edge_unavailable")
        );
        assert_eq!(snap_a.origins[1].usable_completions, 1);

        let tok_y = proto.capture_fence_token();
        let slot_y = HeaderRestrictionsSlot::new();
        let meta_y = mk_meta("c4-sibling-y", LaneId::Judge);
        let py = Arc::clone(&proto);
        let task_y = tokio::spawn(async move {
            py.assignment_page_with_header_slot_and_token(
                0,
                10,
                ReadDeadline::seconds(5).unwrap(),
                meta_y,
                slot_y,
                tok_y,
            )
            .await
        });
        y_arrived_rx.await.unwrap();

        let tok_x = proto.capture_fence_token();
        let slot_x = HeaderRestrictionsSlot::new();
        let resp_x = proto
            .get_with_header_slot_and_token(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(5).unwrap(),
                mk_meta("c4-429-x", LaneId::Answer),
                slot_x.clone(),
                tok_x,
            )
            .await
            .unwrap();
        assert_eq!(resp_x.response.status, 429);
        assert_eq!(resp_x.header_retry_after_seconds, Some(45));
        assert!(
            !proto
                .origin_router()
                .fence()
                .secondary_attempt_allowed(tok_y),
            "429 Retry-After on Answer lane must veto sibling Judge lane fence token immediately"
        );

        let _ = y_release_tx.send(());
        let resp_y = task_y.await.unwrap().unwrap();
        assert_eq!(resp_y.response.status, 503);

        let drained = slot_x.take_evidence();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].server_minimum_seconds, Some(45));
        slot_x.acknowledge_fence();

        let _ = done_tx.send(());
        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(
            mirror_hits.load(Ordering::SeqCst),
            1,
            "cross-lane RetryAdmissionFence must block secondary origin attempts after 429 Retry-After"
        );
        let snap_b = proto.delivery_snapshot();
        assert_eq!(snap_b.logical_requests_attempting_fallback, 1);
        assert_eq!(snap_b.usable_fallback_completions, 1);
    }

    #[test]
    fn c4_legacy_eight_field_origin_delivery_snapshot_round_trips_identically() {
        use crate::net::origins::OriginDeliverySnapshot;

        let revision = "a".repeat(64);
        for legacy in [
            serde_json::json!({
                "enabled": true,
                "policy_revision": revision,
                "configured_origins": 2,
                "preferred_index": 0,
                "last_switch_at": null,
                "preference_until": null,
                "last_switch_reason": null,
                "failover_count": 0
            }),
            serde_json::json!({
                "enabled": true,
                "policy_revision": revision,
                "configured_origins": 2,
                "preferred_index": 1,
                "last_switch_at": 1_700_000_100i64,
                "preference_until": 1_700_000_400i64,
                "last_switch_reason": "connect",
                "failover_count": 2
            }),
        ] {
            let snapshot: OriginDeliverySnapshot =
                serde_json::from_value(legacy.clone()).expect("legacy 8-field JSON must parse");
            assert_eq!(snapshot.last_failover_at, None);
            assert_eq!(snapshot.logical_requests_attempting_fallback, 0);
            assert_eq!(snapshot.usable_fallback_completions, 0);
            assert!(snapshot.origins.is_empty());

            let reserialized = serde_json::to_value(&snapshot).unwrap();
            assert_eq!(reserialized.as_object().unwrap().len(), 8);
            assert_eq!(reserialized, legacy);
        }
    }

    #[test]
    fn header_restrictions_slot_stays_fenced_fail_closed_on_drop_and_poison_until_ack() {
        use crate::net::origins::RetryAdmissionFence;
        use std::sync::Arc;

        let evidence = super::observed(
            Endpoint::Challenge,
            serde_json::json!({"error":"limited"}),
            429,
            Some(45),
        )
        .restrictions();
        assert!(!evidence.is_empty());

        let fence = Arc::new(RetryAdmissionFence::new());
        let prior = fence.capture_token();
        assert!(fence.secondary_attempt_allowed(prior));
        let slot = HeaderRestrictionsSlot::new();
        slot.record_with_fence(evidence.clone(), &fence, false);
        let fresh = fence.capture_token();
        assert!(!fence.secondary_attempt_allowed(fresh));
        assert!(!fence.secondary_attempt_allowed(prior));
        drop(slot);
        let after_drop = fence.capture_token();
        assert!(
            !fence.secondary_attempt_allowed(prior),
            "stale token must remain vetoed after slot drop"
        );
        assert!(
            !fence.secondary_attempt_allowed(after_drop),
            "dropping an unacknowledged slot must keep the fence fail-closed"
        );

        let poisoned = Arc::new(RetryAdmissionFence::new());
        let poisoned_slot = HeaderRestrictionsSlot::new();
        let before_poison = poisoned.capture_token();
        assert!(poisoned.secondary_attempt_allowed(before_poison));
        poisoned_slot.record_with_fence(evidence.clone(), &poisoned, false);
        poisoned_slot.poison_fence_on_ingest_failure();
        assert!(!poisoned.secondary_attempt_allowed(before_poison));
        let after_poison = poisoned.capture_token();
        assert!(!poisoned.secondary_attempt_allowed(after_poison));
        drop(poisoned_slot);
        assert!(!poisoned.secondary_attempt_allowed(poisoned.capture_token()));

        let clean = Arc::new(RetryAdmissionFence::new());
        let stale = clean.capture_token();
        assert!(clean.secondary_attempt_allowed(stale));
        let clean_slot = HeaderRestrictionsSlot::new();
        clean_slot.record_with_fence(evidence, &clean, false);
        assert!(!clean.secondary_attempt_allowed(stale));
        assert!(!clean_slot.take_evidence().is_empty());
        clean_slot.acknowledge_fence();
        assert!(!clean.secondary_attempt_allowed(stale));
        let restored = clean.capture_token();
        assert!(clean.secondary_attempt_allowed(restored));
    }

    #[tokio::test]
    async fn r1_02_neutral_body_read_failures_do_not_open_circuit_breakers() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{\"truncated\":",
                    )
                    .await;
                let _ = sock.shutdown().await;
            }
        });

        let mut cfg = Config::default();
        cfg.network.base_url = format!("http://{addr}");
        cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
        let proto = Protocol::new(&cfg).unwrap();
        let meta = RequestMeta {
            request_id: "req".into(),
            database_id: "db".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };
        for _ in 0..2 {
            let lease = proto
                .reserve_read_lease(Endpoint::Job)
                .expect("neutral body interruption must keep job lease open");
            let hosted = proto
                .get_with_slot(
                    Endpoint::Job,
                    Some("job-r1-02"),
                    ReadDeadline::seconds(5).unwrap(),
                    meta.clone(),
                    Some(HeaderRestrictionsSlot::new()),
                    Some(proto.capture_fence_token()),
                    None,
                    Some(lease),
                )
                .await
                .expect("truncated body returns assembled HostedResponse with read_failure");
            assert_eq!(
                hosted.response.read_failure,
                Some(crate::protocol::ReadFailure::BodyInterrupted),
                "expected BodyInterrupted read_failure on truncated body"
            );
            assert!(
                hosted.class_settlement.is_none(),
                "truncated body must not carry an unsettled 2xx class settlement"
            );
        }
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server must accept both HTTP requests without hanging")
            .unwrap();

        assert_eq!(proto.blocked_classes_mask(), 0);
        assert!(
            proto.reserve_read_lease(Endpoint::Job).is_some(),
            "R1-02: two post-send BodyInterrupted errors must NOT open breakers"
        );
    }

    #[tokio::test]
    async fn r1_02_neutral_body_timeout_and_too_large_do_not_open_circuit_breakers() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req).await;
                if idx == 0 {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n{}";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{\"partial\":";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    tokio::time::sleep(Duration::from_millis(1600)).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let mut cfg = Config::default();
        cfg.network.base_url = format!("http://{addr}");
        cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
        let proto = Protocol::new(&cfg).unwrap();
        let meta = RequestMeta {
            request_id: "req-r1-02-bt".into(),
            database_id: "db".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };

        let lease1 = proto.reserve_read_lease(Endpoint::Job).unwrap();
        let h1 = proto
            .get_with_slot(
                Endpoint::Job,
                Some("job-too-large"),
                ReadDeadline::seconds(5).unwrap(),
                meta.clone(),
                Some(HeaderRestrictionsSlot::new()),
                Some(proto.capture_fence_token()),
                None,
                Some(lease1),
            )
            .await
            .unwrap();
        assert_eq!(
            h1.response.read_failure,
            Some(crate::protocol::ReadFailure::ResponseTooLarge),
            "R1-02: oversized response must classify as ResponseTooLarge"
        );

        let lease2 = proto.reserve_read_lease(Endpoint::Job).unwrap();
        let h2 = proto
            .get_with_slot(
                Endpoint::Job,
                Some("job-body-timeout"),
                ReadDeadline::seconds(1).unwrap(),
                meta,
                Some(HeaderRestrictionsSlot::new()),
                Some(proto.capture_fence_token()),
                None,
                Some(lease2),
            )
            .await
            .unwrap();
        assert_eq!(
            h2.response.read_failure,
            Some(crate::protocol::ReadFailure::Timeout),
            "R1-02: stalled body past deadline must classify as post-send Timeout"
        );

        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
        assert_eq!(
            proto.blocked_classes_mask(),
            0,
            "R1-02: neutral ResponseTooLarge + BodyTimeout must NOT open breakers"
        );
        assert!(proto.reserve_read_lease(Endpoint::Job).is_some());
    }

    #[tokio::test]
    async fn f08_pre_response_stale_socket_stays_neutral_while_connect_outage_opens_breaker() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req).await;
            let body = r#"{"state":"queued"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
            drop(sock);
            for _ in 0..2 {
                if let Ok((mut s2, _)) = listener.accept().await {
                    let _ = tokio::io::AsyncReadExt::read(&mut s2, &mut req).await;
                    drop(s2);
                }
            }
        });

        let mut cfg = Config::default();
        cfg.network.base_url = format!("http://{addr}");
        cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
        let proto = Protocol::new(&cfg).unwrap();
        let meta = RequestMeta {
            request_id: "req-f08".into(),
            database_id: "db".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Judge),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };

        let l0 = proto.reserve_read_lease(Endpoint::Job).unwrap();
        let _ = proto
            .get_with_slot(
                Endpoint::Job,
                Some("job-prime"),
                ReadDeadline::seconds(5).unwrap(),
                meta.clone(),
                Some(HeaderRestrictionsSlot::new()),
                Some(proto.capture_fence_token()),
                None,
                Some(l0),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let gen_before_eof = proto.pressure_generation();
        let aimd_before_eof = proto.effective_aimd_limit();

        let l1 = proto.reserve_read_lease(Endpoint::Job).unwrap();
        let err = proto
            .get_with_slot(
                Endpoint::Job,
                Some("job-stale"),
                ReadDeadline::seconds(5).unwrap(),
                meta.clone(),
                Some(HeaderRestrictionsSlot::new()),
                Some(proto.capture_fence_token()),
                None,
                Some(l1),
            )
            .await;
        assert!(err.is_err(), "closed socket with zero bytes must fail read");
        assert_eq!(
            proto.blocked_classes_mask(),
            0,
            "F-08: stale/EOF pre-response socket failure must stay neutral"
        );
        assert_eq!(
            proto.pressure_generation(),
            gen_before_eof,
            "L-03: neutral pre-response socket EOF must not bump pressure or Suspect strike"
        );
        assert_eq!(
            proto.effective_aimd_limit(),
            aimd_before_eof,
            "L-03: neutral pre-response socket EOF must preserve AIMD limit"
        );
        let l2 = proto.reserve_read_lease(Endpoint::Job);
        assert!(
            l2.is_some(),
            "L-03: subsequent lease acquisition must remain immediately eligible after neutral EOF"
        );
        drop(l2);
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;

        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let mut cfg_dead = Config::default();
        cfg_dead.network.base_url = format!("http://{dead_addr}");
        cfg_dead.network.trusted_origins = vec![cfg_dead.network.base_url.clone()];
        let proto_dead = Protocol::new(&cfg_dead).unwrap();
        for _ in 0..2 {
            let l = proto_dead.reserve_read_lease(Endpoint::Job).unwrap();
            let _ = proto_dead
                .get_with_slot(
                    Endpoint::Job,
                    Some("job-refused"),
                    ReadDeadline::seconds(2).unwrap(),
                    meta.clone(),
                    Some(HeaderRestrictionsSlot::new()),
                    Some(proto_dead.capture_fence_token()),
                    None,
                    Some(l),
                )
                .await;
        }
        assert_ne!(
            proto_dead.blocked_classes_mask(),
            0,
            "F-08: two genuine pre-connect outages MUST open the breaker"
        );
    }

    #[tokio::test]
    async fn non_identity_content_encoding_fails_closed_preserving_retry_after_and_no_effect_retry()
    {
        use crate::protocol::{OriginPlan, ReadFailure};
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            for (status_line, extra_hdr) in [
                ("429 Too Many Requests", "Retry-After: 45\r\n"),
                ("200 OK", ""),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                receive_headers(&mut stream).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\n{extra_hdr}Content-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nxxxx"
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut cfg = Config::default();
        cfg.network.base_url = format!("http://{addr}");
        cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
        cfg.network.address = format!("poa1{}", "1".repeat(32));
        let proto = Protocol::with_credential_and_plan(
            &cfg,
            b"pk_test_encoding_key",
            OriginPlan::primary_only(cfg.network.origin().unwrap()),
        )
        .unwrap();
        let meta = RequestMeta {
            request_id: "enc-1".into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: Some("op-enc".into()),
            read_key: None,
            binding_revision: Some(1),
            dispatch_sequence: Some(1),
        };
        let get_resp = proto
            .get_with_slot(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                meta.clone(),
                Some(HeaderRestrictionsSlot::new()),
                Some(proto.capture_fence_token()),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(get_resp.response.status, 429);
        assert_eq!(get_resp.header_retry_after_seconds, Some(45));
        assert_eq!(
            get_resp.response.read_failure,
            Some(ReadFailure::UnsupportedContentEncoding)
        );
        assert_eq!(get_resp.response.body, serde_json::Value::Null);

        let payload = serde_json::json!({"answer": "Clock bridge answer text."});
        let post_resp = proto
            .prepare_submission(
                LaneId::Answer,
                &payload,
                EffectDeadline::seconds(3).unwrap(),
                meta,
            )
            .unwrap()
            .dispatch_unchecked_for_test()
            .await
            .unwrap();
        assert_eq!(post_resp.response.status, 200);
        assert_eq!(
            post_resp.response.read_failure,
            Some(ReadFailure::UnsupportedContentEncoding)
        );
        assert!(matches!(
            classify_source(LaneId::Answer, &post_resp.response, ResponseSource::Submit),
            Outcome::Unknown { .. }
        ));
        server.await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "compressed response must never trigger effect retry"
        );
    }
}

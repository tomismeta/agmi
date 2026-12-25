use super::*;

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn fixture_keypair(seed_byte: u8) -> (aws_lc_rs::signature::Ed25519KeyPair, [u8; 32]) {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_seed_unchecked(&[seed_byte; 32]).unwrap();
    let mut pk = [0u8; 32];
    pk.copy_from_slice(kp.public_key().as_ref());
    (kp, pk)
}

fn sign_sums(sums: &[u8], kp: &aws_lc_rs::signature::Ed25519KeyPair, pk: [u8; 32]) -> Vec<u8> {
    let id = encode_hex(&release_key_id(&pk));
    let sig = encode_hex(kp.sign(sums).as_ref());
    format!("agmi-ed25519-v1\n{id} {sig}\n").into_bytes()
}

struct DiscoveryFixture {
    context: LocalUpdateContext,
    responses: BTreeMap<String, Vec<u8>>,
    pubkey: [u8; 32],
    tag: String,
    manifest: String,
}

fn fixture() -> DiscoveryFixture {
    let published_version = Version::new(2, 0, 0);
    let current_version = Version::new(1, 0, 0);
    let tag = format!("v{published_version}");
    let target = "x86_64-unknown-linux-musl";
    let mut manifest = String::new();
    for key in IDENTITY_FIELDS {
        let value = match *key {
            "build_format" | "update_protocol" => "1".into(),
            "package_version" => published_version.to_string(),
            "commit" => "a".repeat(40),
            "source_dirty" => "clean".into(),
            "target" => target.into(),
            "profile" => "release".into(),
            "journal_schema" => crate::journal::CURRENT_JOURNAL_FORMAT.to_string(),
            "stop_timeout" => "infinity".into(),
            _ => "b".repeat(64),
        };
        manifest.push_str(&format!("{key}={value}\n"));
    }
    manifest.push_str(&format!("binary_sha256={}\n", "c".repeat(64)));
    let published = Identity::parse(&manifest, true).unwrap();
    let mut current = published.clone();
    current.version = current_version;
    current.commit = "d".repeat(40);
    current.digest = "e".repeat(64);
    let context = LocalUpdateContext {
        config_path: "/unused".into(),
        selected: json!({"ownership":"managed","root":"/release","release":"base"}),
        identity: Some(current),
    };
    let archive = format!("agmi-v{published_version}-{target}.tar.gz");
    let sources = format!("agmi-{published_version}-third-party-sources.tar.gz");
    let krate = format!("agmi-{published_version}.crate");
    let sums = format!(
        "{:x}  BUILD-INFO.txt\n{}  {archive}\n{}  {sources}\n{}  {krate}\n",
        Sha256::digest(manifest.as_bytes()),
        "f".repeat(64),
        "1".repeat(64),
        "2".repeat(64),
    );
    let (kp, pubkey) = fixture_keypair(0x5a);
    let sig = sign_sums(sums.as_bytes(), &kp, pubkey);
    let assets = [
        ("SHA256SUMS", sums.len()),
        ("SHA256SUMS.sig", sig.len()),
        ("BUILD-INFO.txt", manifest.len()),
        (archive.as_str(), 42),
        (sources.as_str(), 64),
        (krate.as_str(), 32),
    ]
    .map(|(name, size)| {
        json!({
            "name": name,
            "size": size,
            "state": "uploaded",
            "browser_download_url": format!("{DOWNLOAD}/{tag}/{name}")
        })
    });
    let mut responses = BTreeMap::new();
    responses.insert(
        format!("{API}/releases/latest"),
        serde_json::to_vec(&json!({
            "tag_name": tag,
            "draft": false,
            "prerelease": false,
            "published_at": "2026-01-01",
            "assets": assets
        }))
        .unwrap(),
    );
    responses.insert(format!("{DOWNLOAD}/{tag}/SHA256SUMS"), sums.into_bytes());
    responses.insert(format!("{DOWNLOAD}/{tag}/SHA256SUMS.sig"), sig);
    responses.insert(
        format!("{DOWNLOAD}/{tag}/BUILD-INFO.txt"),
        manifest.as_bytes().to_vec(),
    );
    let base = context.identity.as_ref().unwrap().commit.clone();
    responses.insert(
        format!("{API}/compare/{base}...{}", published.commit),
        serde_json::to_vec(&json!({
            "url": format!("{API}/compare/{base}...{}", published.commit),
            "base_commit": {"sha": base},
            "merge_base_commit": {"sha": base},
            "status": "ahead",
            "behind_by": 0,
            "ahead_by": 1
        }))
        .unwrap(),
    );
    DiscoveryFixture {
        context,
        responses,
        pubkey,
        tag,
        manifest,
    }
}

#[tokio::test]
async fn higher_version_still_requires_exact_ancestry() {
    let mut fx = fixture();
    crate::net::ensure_crypto_provider();
    let client = Client::new();
    TEST_RELEASE_KEYS
        .scope(
            vec![fx.pubkey],
            TEST_TRANSPORT.scope(fx.responses.clone(), async {
                let publication = super::super::discover_publication(&client, true)
                    .await
                    .unwrap();
                let current = fx.context.identity.as_ref().unwrap();
                assert_eq!(
                    policy::order(probe(current, &publication.published), None),
                    policy::Order::Compare
                );
                assert_eq!(
                    resolve_order(&client, current, &publication.published, true)
                        .await
                        .unwrap(),
                    policy::Order::Available
                );
            }),
        )
        .await;
    let compare = fx
        .responses
        .keys()
        .find(|k| k.contains("/compare/"))
        .unwrap()
        .clone();
    fx.responses.insert(compare.clone(), b"{}".to_vec());
    TEST_RELEASE_KEYS
        .scope(
            vec![fx.pubkey],
            TEST_TRANSPORT.scope(fx.responses.clone(), async {
                let publication = super::super::discover_publication(&client, true)
                    .await
                    .unwrap();
                let decided = resolve_order(
                    &client,
                    fx.context.identity.as_ref().unwrap(),
                    &publication.published,
                    true,
                )
                .await
                .unwrap();
                assert_eq!(decided, policy::Order::BadBinding);
                assert_eq!(
                    map_order(decided),
                    OrderOutcome::Refused("update_ordering_unverified")
                );
            }),
        )
        .await;
    let base = fx.context.identity.as_ref().unwrap().commit.clone();
    let head = "a".repeat(40);
    let duplicate_json = format!(
        "{{\"url\":\"{API}/compare/{base}...{head}\",\"status\":\"diverged\",\"status\":\"ahead\",\"base_commit\":{{\"sha\":\"{base}\"}},\"merge_base_commit\":{{\"sha\":\"{base}\"}},\"ahead_by\":1,\"behind_by\":0}}"
    );
    fx.responses.insert(compare, duplicate_json.into_bytes());
    TEST_RELEASE_KEYS
        .scope(
            vec![fx.pubkey],
            TEST_TRANSPORT.scope(fx.responses, async {
                let publication = super::super::discover_publication(&client, true)
                    .await
                    .unwrap();
                let err = resolve_order(
                    &client,
                    fx.context.identity.as_ref().unwrap(),
                    &publication.published,
                    true,
                )
                .await
                .unwrap_err();
                assert_eq!(reason(&err), "update_ordering_unverified");
            }),
        )
        .await;
}

#[tokio::test]
async fn checksum_failure_is_not_a_publication() {
    let mut fx = fixture();
    let replacement = vec![b'x'; fx.manifest.len()];
    fx.responses
        .insert(format!("{DOWNLOAD}/{}/BUILD-INFO.txt", fx.tag), replacement);
    TEST_RELEASE_KEYS
        .scope(
            vec![fx.pubkey],
            TEST_TRANSPORT.scope(fx.responses, async {
                crate::net::ensure_crypto_provider();
                let err = super::super::discover_publication(&Client::new(), true)
                    .await
                    .err()
                    .unwrap();
                assert_eq!(reason(&err), "update_digest_mismatch");
            }),
        )
        .await;
}

#[test]
fn fail_closed_advisory_actions_require_inspection_not_another_check() {
    let fx = fixture();
    assert_eq!(
        record_view(&fx.context, None, 200)["next_action"]["kind"],
        "check"
    );
    for floor in [None, Some(500)] {
        let cache = Record {
            format: 2,
            adoption: Some(test_adoption()),
            source: API.into(),
            started_at: 100,
            outcome: "in_progress".into(),
            reason: "check_in_progress".into(),
            retry_not_before: floor,
            ..Default::default()
        };
        let view = record_view(&fx.context, Some(&cache), 200);
        assert_eq!(view["next_action"]["kind"], "unavailable");
        assert_eq!(view["next_action"]["reason"], "previous_attempt_incomplete");
    }
    for why in [
        "previous_attempt_incomplete",
        "advisory_record_missing",
        "advisory_record_invalid",
        "advisory_storage_unavailable",
        "advisory_persistence_failed",
        "legacy_source_unavailable",
        "legacy_source_conflict",
    ] {
        let rep = report(&fx.context, None, false, why);
        assert_eq!(rep["release_advisory"]["availability"], "unknown");
        assert_eq!(
            rep["release_advisory"]["next_action"]["kind"],
            "unavailable"
        );
        assert_eq!(rep["release_advisory"]["next_action"]["reason"], why);
    }
    let busy = report(&fx.context, None, false, "check_in_progress");
    assert_eq!(busy["release_advisory"]["next_action"]["kind"], "check");
}

#[test]
fn clock_regression_preserves_valid_failure_floors_and_last_good_then_recovers() {
    let fx = fixture();
    TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || {
        let good = Good {
            checked_at: 100,
            context: fx.context.key(),
            availability: "available".into(),
            reason: "verified".into(),
            manifest: fx.manifest.clone(),
            tag: fx.tag.clone(),
            archive_sha256: "f".repeat(64),
        };
        for (finished, checked) in [(199, 199), (201, 199), (199, 201)] {
            let home = tempfile::tempdir().unwrap();
            let path = test_record_path(home.path());
            let _lease = acquire(&path).unwrap().unwrap();
            let mut record = read_record(&path).unwrap();
            record.context = fx.context.key();
            record.started_at = 200;
            record.outcome = "success".into();
            record.reason = "verified".into();
            record.attempt_id = "regressed".into();
            record.next_due_at = 1000;
            record.retry_not_before = Some(500);
            record.good = Some(good.clone());
            let mut observed = good.clone();
            observed.checked_at = checked;
            finish_attempt(&mut record, Some(observed), finished);
            persist(&path, &record).unwrap();
            let mut recovered = read_record(&path).unwrap();
            assert_eq!(recovered.finished_at, Some(finished));
            assert_eq!(recovered.reason, "clock_regressed");
            assert_eq!(recovered.outcome, "failure");
            assert_eq!(recovered.retry_not_before, Some(500));
            assert_eq!(recovered.good.as_ref().unwrap().checked_at, 100);
            assert_eq!(
                record_view(&fx.context, Some(&recovered), 300)["availability"],
                "unknown"
            );

            let before = fs::read(&path).unwrap();
            record.finished_at = Some(199);
            record.reason = "release_query_failed".into();
            assert!(persist(&path, &record).is_err());
            assert_eq!(fs::read(&path).unwrap(), before);

            recovered.started_at = 600;
            recovered.outcome = "success".into();
            recovered.reason = "verified".into();
            let mut observed = good.clone();
            observed.checked_at = 601;
            finish_attempt(&mut recovered, Some(observed), 602);
            persist(&path, &recovered).unwrap();
            let recovered = read_record(&path).unwrap();
            assert_eq!(recovered.retry_not_before, Some(500));
            assert_eq!(
                record_view(&fx.context, Some(&recovered), 602)["availability"],
                "available"
            );
        }
    });
}

#[test]
fn failed_attempt_future_clock_and_changed_base_do_not_offer_old_good() {
    let fx = fixture();
    TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || {
        let good = Good {
            checked_at: 100,
            context: fx.context.key(),
            availability: "available".into(),
            reason: "verified".into(),
            manifest: fx.manifest.clone(),
            tag: fx.tag.clone(),
            archive_sha256: "f".repeat(64),
        };
        let mut cache = Record {
            format: 2,
            adoption: Some(test_adoption()),
            source: API.into(),
            context: fx.context.key(),
            started_at: 99,
            finished_at: Some(100),
            attempt_id: "one".into(),
            outcome: "success".into(),
            reason: "verified".into(),
            next_due_at: 1000,
            retry_not_before: None,
            good: Some(good),
        };
        assert_eq!(
            record_view(&fx.context, Some(&cache), 200)["availability"],
            "available"
        );
        assert_eq!(
            record_view(&fx.context, Some(&cache), 99)["availability"],
            "unknown"
        );
        cache.outcome = "failure".into();
        let view = record_view(&fx.context, Some(&cache), 200);
        assert_eq!(view["availability"], "unknown");
        assert_eq!(view["freshness"], "stale");
        assert_eq!(view["last_good"]["checked_at"], 100);
        cache.outcome = "success".into();
        let mut other = fx.context.clone();
        other.identity.as_mut().unwrap().commit = "1".repeat(40);
        let hidden = record_view(&other, Some(&cache), 200);
        assert_eq!(hidden["availability"], "unknown");
        assert_eq!(hidden["freshness"], "unavailable");
        assert!(hidden["latest_version"].is_null());
        assert!(hidden["checked_at"].is_null());
        assert!(hidden["last_good"].is_null());
        other.identity =
            Some(Identity::parse(&cache.good.as_ref().unwrap().manifest, true).unwrap());
        assert_eq!(
            record_view(&other, Some(&cache), 200)["availability"],
            "current"
        );
    });
}

#[test]
fn canonical_check_reports_preserve_owner_specific_actions() {
    let mut fx = fixture();
    TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || {
        let stamp = now();
        let mut cache = Record {
            format: 2,
            adoption: Some(test_adoption()),
            source: API.into(),
            context: fx.context.key(),
            started_at: stamp,
            finished_at: Some(stamp),
            outcome: "success".into(),
            next_due_at: stamp + INTERVAL,
            good: Some(Good {
                checked_at: stamp,
                context: fx.context.key(),
                availability: "available".into(),
                reason: "verified".into(),
                manifest: fx.manifest.clone(),
                tag: fx.tag.clone(),
                archive_sha256: "f".repeat(64),
            }),
            ..Default::default()
        };
        let managed = report(&fx.context, Some(&cache), true, "verified");
        assert_eq!(managed["update"]["status"], "available");
        assert_eq!(
            managed["release_advisory"]["next_action"],
            json!({"kind":"update","argv":["agmi","update"]})
        );
        assert_eq!(
            managed["release_advisory"]["installability"],
            "not_assessed"
        );
        assert!(managed.get("installation").is_none());
        assert!(managed.get("readiness").is_none());
        fx.context.selected["ownership"] = json!("unmanaged");
        cache.context = fx.context.key();
        cache.good.as_mut().unwrap().context = fx.context.key();
        let unmanaged = report(&fx.context, Some(&cache), true, "verified");
        assert_eq!(unmanaged["update"]["status"], "available");
        assert_eq!(
            unmanaged["release_advisory"]["next_action"]["kind"],
            "use_install_owner"
        );
        let failed = report(
            &fx.context,
            Some(&cache),
            false,
            "advisory_persistence_failed",
        );
        assert_eq!(failed["release_advisory"]["availability"], "unknown");
        assert_eq!(
            failed["release_advisory"]["next_action"]["kind"],
            "unavailable"
        );
        let transient = report(&fx.context, Some(&cache), false, "release_query_failed");
        assert_eq!(
            transient["release_advisory"]["next_action"]["kind"],
            "use_install_owner"
        );
        fx.context.selected["ownership"] = json!("unavailable");
        let unavailable = report(&fx.context, None, false, "managed_installation_unverified");
        assert_eq!(
            unavailable["release_advisory"]["next_action"]["kind"],
            "unavailable"
        );
    });
}

#[tokio::test]
async fn explicit_busy_waits_for_new_completion_not_old_success() {
    let mut fx = fixture();
    fx.context.selected["ownership"] = json!("unmanaged");
    TEST_RELEASE_KEYS
        .scope(vec![fx.pubkey], async {
            let stamp = now();
            let good = Good {
                checked_at: stamp,
                context: fx.context.key(),
                availability: "available".into(),
                reason: "verified".into(),
                manifest: fx.manifest.clone(),
                tag: fx.tag.clone(),
                archive_sha256: "f".repeat(64),
            };
            let mut cache = Record {
                format: 2,
                adoption: Some(test_adoption()),
                source: API.into(),
                context: fx.context.key(),
                started_at: stamp,
                finished_at: Some(stamp),
                attempt_id: "old".into(),
                outcome: "success".into(),
                reason: "verified".into(),
                next_due_at: stamp + INTERVAL,
                retry_not_before: None,
                good: Some(good),
            };
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("agmi/update.json");
            let lease = acquire(&path).unwrap().unwrap();
            persist(&path, &cache).unwrap();
            let result = check_path(
                fx.context.clone(),
                CheckTrigger::Explicit,
                Instant::now() + Duration::from_millis(10),
                path.clone(),
            )
            .await;
            assert_eq!(result["success"], false);
            assert_eq!(result["update"]["reason"], "check_in_progress");
            cache.finished_at = None;
            cache.outcome = "in_progress".into();
            persist(&path, &cache).unwrap();
            let destination = path.clone();
            let completed = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                cache.finished_at = Some(now());
                cache.outcome = "success".into();
                persist(&destination, &cache).unwrap();
                drop(lease);
            });
            let result = check_path(
                fx.context,
                CheckTrigger::Explicit,
                Instant::now() + Duration::from_secs(1),
                path,
            )
            .await;
            completed.await.unwrap();
            assert_eq!(result["success"], true);
        })
        .await;
}

#[test]
fn wrong_pinset_with_matching_digest_hides_good_and_preserves_floors() {
    let fx = fixture();
    let (_, other_pk) = fixture_keypair(0x7b);
    let published_id = Identity::parse(&fx.manifest, true).unwrap();
    let mut matching_context = fx.context.clone();
    matching_context.identity = Some(published_id);
    let cache = TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || Record {
        format: 2,
        adoption: Some(test_adoption()),
        source: API.into(),
        context: fx.context.key(),
        started_at: 100,
        finished_at: Some(101),
        attempt_id: "pin-a".into(),
        outcome: "success".into(),
        reason: "verified".into(),
        next_due_at: 1000,
        retry_not_before: Some(800),
        good: Some(Good {
            checked_at: 100,
            context: fx.context.key(),
            availability: "available".into(),
            reason: "verified".into(),
            manifest: fx.manifest.clone(),
            tag: fx.tag.clone(),
            archive_sha256: "f".repeat(64),
        }),
    });

    for pins in [vec![other_pk], Vec::new()] {
        TEST_RELEASE_KEYS.sync_scope(pins, || {
            for ctx in [&fx.context, &matching_context] {
                let view = record_view(ctx, Some(&cache), 200);
                assert_eq!(view["availability"], "unknown");
                assert_eq!(view["freshness"], "unavailable");
                assert!(view["latest_version"].is_null());
                assert!(view["checked_at"].is_null());
                assert!(view["last_good"].is_null());
                assert_ne!(view["next_action"]["kind"], "update");
                assert_eq!(view["retry_not_before"], 800);
                assert_eq!(view["next_due_at"], 1000);
                assert_eq!(view["reason"], "source_retry_not_before");

                let expired = record_view(ctx, Some(&cache), 1600);
                assert_eq!(expired["availability"], "unknown");
                assert_eq!(expired["freshness"], "unavailable");
                assert!(expired["latest_version"].is_null());
                assert!(expired["checked_at"].is_null());
                assert!(expired["last_good"].is_null());
                assert_ne!(expired["next_action"]["kind"], "update");
                assert_eq!(expired["retry_not_before"], 800);
                assert_eq!(expired["next_due_at"], 1000);
                assert_eq!(expired["reason"], "no_compatible_evidence");
            }
        });
    }
}

#[test]
fn unsigned_legacy_advisory_roundtrip_hides_positive_status_and_preserves_floors() {
    let fx = fixture();
    let home = tempfile::tempdir().unwrap();
    let path = test_record_path(home.path());
    let unprefixed = fx.context.raw_key();
    let legacy_record = Record {
        format: 2,
        adoption: Some(test_adoption()),
        source: API.into(),
        context: unprefixed.clone(),
        started_at: 100,
        finished_at: Some(101),
        attempt_id: "prior-unsigned".into(),
        outcome: "success".into(),
        reason: "published_release_descends_current".into(),
        next_due_at: 2000,
        retry_not_before: Some(1500),
        good: Some(Good {
            checked_at: 100,
            context: unprefixed,
            availability: "available".into(),
            reason: "published_release_descends_current".into(),
            manifest: fx.manifest.clone(),
            tag: fx.tag.clone(),
            archive_sha256: "f".repeat(64),
        }),
    };
    let lease = acquire(&path).unwrap().unwrap();
    persist(&path, &legacy_record).unwrap();
    let reloaded = read_record(&path).unwrap();

    let mut matching_digest = fx.context.clone();
    matching_digest.identity = Some(Identity::parse(&fx.manifest, true).unwrap());
    TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || {
        for ctx in [&fx.context, &matching_digest] {
            let view = record_view(ctx, Some(&reloaded), 200);
            assert_eq!(view["availability"], "unknown");
            assert_eq!(view["freshness"], "unavailable");
            assert!(view["latest_version"].is_null());
            assert!(view["checked_at"].is_null());
            assert!(view["last_good"].is_null());
            assert_ne!(view["next_action"]["kind"], "update");
            assert_eq!(view["retry_not_before"], 1500);
            assert_eq!(view["next_due_at"], 2000);
            assert_eq!(view["reason"], "source_retry_not_before");

            let expired = record_view(ctx, Some(&reloaded), 1600);
            assert_eq!(expired["availability"], "unknown");
            assert_eq!(expired["freshness"], "unavailable");
            assert!(expired["latest_version"].is_null());
            assert!(expired["checked_at"].is_null());
            assert!(expired["last_good"].is_null());
            assert_ne!(expired["next_action"]["kind"], "update");
            assert_eq!(expired["retry_not_before"], 1500);
            assert_eq!(expired["next_due_at"], 2000);
            assert_eq!(expired["reason"], "no_compatible_evidence");
        }

        let failed_with_hidden_good = Record {
            outcome: "failure".into(),
            reason: "update_signature_missing".into(),
            retry_not_before: None,
            ..reloaded.clone()
        };
        let failed_view = record_view(&fx.context, Some(&failed_with_hidden_good), 1600);
        assert_eq!(failed_view["availability"], "unknown");
        assert_eq!(failed_view["freshness"], "unavailable");
        assert_eq!(failed_view["reason"], "update_signature_missing");

        let foreign_attempt_with_signed_good = Record {
            context: fx.context.raw_key(),
            good: Some(Good {
                checked_at: 100,
                context: fx.context.key(),
                availability: "available".into(),
                reason: "verified".into(),
                manifest: fx.manifest.clone(),
                tag: fx.tag.clone(),
                archive_sha256: "f".repeat(64),
            }),
            ..reloaded.clone()
        };
        let stale_view = record_view(&fx.context, Some(&foreign_attempt_with_signed_good), 200);
        assert_eq!(stale_view["freshness"], "stale");
        assert_eq!(stale_view["availability"], "unknown");
        assert_ne!(stale_view["next_action"]["kind"], "update");
        assert_eq!(stale_view["reason"], "source_retry_not_before");

        let expired_stale_view =
            record_view(&fx.context, Some(&foreign_attempt_with_signed_good), 1600);
        assert_eq!(expired_stale_view["freshness"], "stale");
        assert_eq!(expired_stale_view["availability"], "unknown");
        assert_eq!(expired_stale_view["reason"], "verified");
    });

    let incomplete = Record {
        outcome: "in_progress".into(),
        finished_at: None,
        retry_not_before: None,
        ..reloaded
    };
    persist(&path, &incomplete).unwrap();
    drop(lease);
    let incomplete_reloaded = read_record(&path).unwrap();
    TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || {
        let view = record_view(&fx.context, Some(&incomplete_reloaded), 200);
        assert_eq!(view["availability"], "unknown");
        assert_eq!(view["reason"], "previous_attempt_incomplete");
        assert_eq!(view["next_action"]["kind"], "unavailable");
    });
}

#[tokio::test]
async fn failed_signature_check_preserves_prior_good_and_maps_bounded_reasons() {
    for code in [
        "update_signature_missing",
        "update_signature_invalid",
        "update_trust_unavailable",
        "update_version_conflict",
    ] {
        assert_eq!(reason(&failure(code)), code);
    }

    let mut fx = fixture();
    fx.context.selected["ownership"] = json!("unmanaged");
    let dir = tempfile::tempdir().unwrap();
    let path = test_record_path(dir.path());
    let stamp = now() - 60;
    let signed_good = TEST_RELEASE_KEYS.sync_scope(vec![fx.pubkey], || Good {
        checked_at: stamp,
        context: fx.context.key(),
        availability: "available".into(),
        reason: "published_release_descends_current".into(),
        manifest: fx.manifest.clone(),
        tag: fx.tag.clone(),
        archive_sha256: "f".repeat(64),
    });
    let initial = Record {
        format: 2,
        adoption: Some(test_adoption()),
        source: API.into(),
        context: signed_good.context.clone(),
        started_at: stamp,
        finished_at: Some(stamp),
        attempt_id: "prior-signed".into(),
        outcome: "success".into(),
        reason: "published_release_descends_current".into(),
        next_due_at: stamp + INTERVAL,
        retry_not_before: None,
        good: Some(signed_good.clone()),
    };
    let lease = acquire(&path).unwrap().unwrap();
    persist(&path, &initial).unwrap();
    drop(lease);

    let mut meta: Value =
        serde_json::from_slice(&fx.responses[&format!("{API}/releases/latest")]).unwrap();
    meta["assets"]
        .as_array_mut()
        .unwrap()
        .retain(|asset| asset["name"] != "SHA256SUMS.sig");
    fx.responses.insert(
        format!("{API}/releases/latest"),
        serde_json::to_vec(&meta).unwrap(),
    );
    let result = TEST_RELEASE_KEYS
        .scope(
            vec![fx.pubkey],
            TEST_TRANSPORT.scope(
                fx.responses,
                check_path(
                    fx.context,
                    CheckTrigger::Explicit,
                    Instant::now() + Duration::from_secs(5),
                    path.clone(),
                ),
            ),
        )
        .await;
    assert_eq!(result["success"], false);
    assert_eq!(result["update"]["reason"], "update_signature_missing");
    assert_eq!(result["release_advisory"]["availability"], "unknown");
    assert_eq!(result["release_advisory"]["freshness"], "stale");
    assert_eq!(result["release_advisory"]["last_good"]["checked_at"], stamp);
    let saved = read_record(&path).unwrap();
    assert_eq!(saved.outcome, "failure");
    assert_eq!(saved.reason, "update_signature_missing");
    assert_eq!(saved.good.as_ref().unwrap().checked_at, stamp);
    assert_eq!(saved.good.as_ref().unwrap().context, signed_good.context);
}

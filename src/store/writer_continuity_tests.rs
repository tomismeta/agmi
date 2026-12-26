use super::*;

struct Fixture {
    config: Config,
    _directory: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let (directory, config) = tests::bound_fixture();
        Self {
            config,
            _directory: directory,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let writer = lock_path(&self.config, "writer").unwrap();
        let prefix = writer.file_stem().unwrap().to_string_lossy();
        if let Ok(entries) = fs::read_dir(writer.parent().unwrap()) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{prefix}."))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn replacement(config: &Config) {
    let path = lock_path(config, "writer").unwrap();
    let temporary = path.with_extension("replacement");
    let mut file = private_file(&temporary).unwrap();
    file.write_all(WRITER_MARKER).unwrap();
    file.sync_all().unwrap();
    fs::rename(temporary, path).unwrap();
}

#[test]
fn immutable_writer_anchor_refuses_missing_and_same_marker_replacement() {
    for replace in [false, true] {
        let fixture = Fixture::new();
        let config = &fixture.config;
        let (owner, mut store) = AccountLock::acquire(config).unwrap();
        let binding_path = lock_path(config, "binding").unwrap();
        let binding = fs::read(&binding_path).unwrap();
        let writer_path = lock_path(config, "writer").unwrap();
        let before = store.control().unwrap().generation;
        let control_token =
            lane_control_status(config, LaneId::Answer).unwrap()["desired"]["control_token"]
                .as_str()
                .unwrap()
                .to_owned();
        let gate = AccountAdmissionGuard::acquire(config).unwrap();
        if replace {
            replacement(config);
        } else {
            fs::remove_file(&writer_path).unwrap();
        }
        assert!(store.continuity().is_err());
        assert!(store.recover().is_err());
        assert!(store.set_paused(false, &gate).is_err());
        drop(gate);
        assert!(AccountLock::acquire(config).is_err());
        assert!(
            AccountAdmissionGuard::for_control(config)
                .and_then(|gate| AccountLock::control_store(config, &gate))
                .is_err()
        );
        assert!(AccountLock::adopt(config).is_err());
        assert!(AccountLock::stopped(config).is_err());
        assert!(lane_control_status(config, LaneId::Answer).is_err());
        assert!(
            set_lane_paused(
                config,
                LaneId::Answer,
                true,
                &control_token,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .is_err()
        );
        assert_eq!(store.control().unwrap().generation, before);
        assert_eq!(fs::read(binding_path).unwrap(), binding);
        assert_eq!(writer_path.exists(), replace);
        drop(store);
        drop(owner);
    }
}

#[test]
fn running_store_never_learns_a_rewritten_writer_anchor() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    let (_owner, mut store) = AccountLock::acquire(config).unwrap();
    let path = lock_path(config, "binding").unwrap();
    let mut binding = read_binding(config).unwrap().unwrap();
    binding.writer_inode.as_mut().unwrap().inode += 1;
    write_binding(&path, &binding).unwrap();
    let changed = fs::read(&path).unwrap();
    assert!(store.continuity().is_err());
    assert!(store.publish_dispatch_witness().is_err());
    assert_eq!(fs::read(path).unwrap(), changed);
}

#[test]
fn failed_pre_rename_witness_publish_preserves_in_memory_binding() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    let (_owner, mut store) = AccountLock::acquire(config).unwrap();
    let binding_path = lock_path(config, "binding").unwrap();
    let next_path = binding_path.with_extension("binding-next");
    let before = fs::read(&binding_path).unwrap();

    // Advance dispatch_sequence in SQLite, then block pre-rename creation of `binding-next`.
    store
        .db
        .execute(
            "UPDATE authority SET dispatch_sequence = dispatch_sequence + 1 WHERE singleton=1",
            [],
        )
        .unwrap();
    fs::create_dir(&next_path).unwrap();

    assert!(
        store.publish_dispatch_witness().is_err(),
        "pre-rename open of binding-next must fail when blocked by a directory"
    );
    assert_eq!(fs::read(&binding_path).unwrap(), before);
    // In-memory self.binding must still match the on-disk witness so continuity survives.
    store
        .continuity()
        .expect("failed pre-rename witness write must not poison in-memory binding");

    fs::remove_dir(&next_path).unwrap();
    store
        .publish_dispatch_witness()
        .expect("witness publish must succeed once pre-rename blocker clears");
    let updated = read_binding(config).unwrap().unwrap();
    assert_eq!(updated.dispatch_sequence, 1);
}

#[test]
fn explicit_first_anchor_preserves_original_values_and_requires_intact_marker() {
    for intact in [true, false] {
        let fixture = Fixture::new();
        let config = &fixture.config;
        drop(AccountLock::acquire(config).unwrap());
        let path = lock_path(config, "binding").unwrap();
        let mut legacy = read_binding(config).unwrap().unwrap();
        legacy.writer_inode = None;
        write_binding(&path, &legacy).unwrap();
        let serialized = serde_json::to_vec(&legacy).unwrap();
        assert!(
            !String::from_utf8(serialized.clone())
                .unwrap()
                .contains("writer_inode")
        );
        if !intact {
            let writer =
                lane_control::opened_file(&lock_path(config, "writer").unwrap(), true, false)
                    .unwrap();
            writer.set_len(0).unwrap();
        }
        assert!(AccountLock::acquire(config).is_err());
        assert!(
            AccountAdmissionGuard::for_control(config)
                .and_then(|gate| AccountLock::control_store(config, &gate))
                .is_err()
        );
        if intact {
            let metadata = Store::read_only(config).unwrap().unwrap();
            assert_eq!(
                metadata.writer_authority_status().unwrap()["state"],
                "writer_unanchored"
            );
            drop(metadata);
            drop(AccountLock::adopt(config).unwrap());
            let mut adopted = read_binding(config).unwrap().unwrap();
            assert!(adopted.writer_inode.take().is_some());
            assert_eq!(serde_json::to_vec(&adopted).unwrap(), serialized);
        } else {
            assert!(AccountLock::adopt(config).is_err());
            assert_eq!(fs::read(path).unwrap(), serialized);
        }
    }
}

#[test]
fn anchored_initialization_interruption_only_finishes_same_inode() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    drop(AccountLock::acquire(config).unwrap());
    let writer_path = lock_path(config, "writer").unwrap();
    let binding = read_binding(config).unwrap().unwrap();
    let writer = lane_control::opened_file(&writer_path, true, false).unwrap();
    writer.set_len(0).unwrap();
    drop(writer);
    assert!(AccountLock::acquire(config).is_err());
    assert!(
        AccountAdmissionGuard::for_control(config)
            .and_then(|gate| AccountLock::control_store(config, &gate))
            .is_err()
    );
    drop(AccountLock::adopt(config).unwrap());
    assert_eq!(
        read_binding(config).unwrap().unwrap().writer_inode,
        binding.writer_inode
    );
    assert_eq!(fs::read(writer_path).unwrap(), WRITER_MARKER);
}

#[test]
fn adoption_does_not_recreate_missing_required_gates() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    drop(AccountLock::acquire(config).unwrap());
    let mut binding = read_binding(config).unwrap().unwrap();
    binding.writer_inode = None;
    write_binding(&lock_path(config, "binding").unwrap(), &binding).unwrap();
    let gate = lock_path(config, &format!("lane-{}-answer", binding.database_id)).unwrap();
    fs::remove_file(&gate).unwrap();
    assert!(AccountLock::adopt(config).is_err());
    assert!(!gate.exists());
    assert!(
        read_binding(config)
            .unwrap()
            .unwrap()
            .writer_inode
            .is_none()
    );
}

#[test]
fn metadata_identity_mismatch_resolves_original_authority_without_writes() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    drop(AccountLock::acquire(config).unwrap());
    let binding = fs::read(lock_path(config, "binding").unwrap()).unwrap();
    let mut changed = config.clone();
    changed.network.chain.push_str("-changed");
    let store = Store::read_only(&changed).unwrap().unwrap();
    assert_eq!(
        store.writer_authority_status().unwrap()["state"],
        "anchored"
    );
    assert!(store.check_config_identity(&changed).is_err());
    assert_eq!(
        fs::read(lock_path(config, "binding").unwrap()).unwrap(),
        binding
    );
    for suffix in ["writer", "binding", "admission"] {
        assert!(!lock_path(&changed, suffix).unwrap().exists());
    }
}

#[test]
fn present_null_or_partial_writer_metadata_is_not_legacy_absence() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    drop(AccountLock::acquire(config).unwrap());
    let path = lock_path(config, "binding").unwrap();
    let valid: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for invalid in [
        Value::Null,
        json!({"device":1}),
        json!({"device":1,"inode":0}),
    ] {
        let mut binding = valid.clone();
        binding["writer_inode"] = invalid;
        write_binding_bytes(&path, &serde_json::to_vec(&binding).unwrap()).unwrap();
        assert!(AccountLock::acquire(config).is_err());
        assert!(AccountLock::adopt(config).is_err());
    }
}

#[cfg(unix)]
fn rewrite_stored_devices(
    config: &Config,
    writer_dev: u64,
    admission_dev: u64,
    lane_devs: [u64; 3],
) {
    let binding_path = lock_path(config, "binding").unwrap();
    let mut binding = read_binding(config).unwrap().unwrap();
    binding.writer_inode.as_mut().unwrap().device = writer_dev;
    binding.admission_inode.as_mut().unwrap().device = admission_dev;
    write_binding(&binding_path, &binding).unwrap();

    let db = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    for (lane, dev) in LaneId::ALL.into_iter().zip(lane_devs) {
        db.execute(
            "UPDATE lane_control SET gate_device=?1 WHERE lane=?2",
            params![i64::try_from(dev).unwrap(), lane.as_str()],
        )
        .unwrap();
    }
}

#[test]
fn linux_block_major_shift_predicate_enforces_nonzero_major_and_matching_minor() {
    // Simulated Linux virtio-blk reboot shift: 254:0 (65024) -> 253:0 (64768).
    assert_eq!(linux_dev_major(65024), 254);
    assert_eq!(linux_dev_minor(65024), 0);
    assert_eq!(linux_dev_major(64768), 253);
    assert_eq!(linux_dev_minor(64768), 0);
    assert!(linux_block_major_shift_devs(65024, 64768));
    assert!(linux_block_major_shift_devs(64768, 65024));

    // Non-zero minor preserved across major shift (e.g. 254:1 -> 253:1).
    assert!(linux_block_major_shift_devs(65025, 64769));
    // Identical device is not a shift.
    assert!(!linux_block_major_shift_devs(65024, 65024));
    // Minor mismatch (partition/volume change) rejected.
    assert!(!linux_block_major_shift_devs(65024, 64769));
    // Major 0 (anonymous fs: btrfs subvolume, overlayfs, tmpfs, NFS) rejected on either side.
    assert!(!linux_block_major_shift_devs(50, 64768 | 50));
    assert!(!linux_block_major_shift_devs(65024 | 50, 50));
    assert!(!linux_block_major_shift_devs(42, 43));

    #[cfg(target_os = "linux")]
    for dev in [0u64, 42, 2049, 64768, 65024, 65025, 0x0001_0020_0030_0405] {
        assert_eq!(
            linux_dev_major(dev),
            u64::from(libc::major(dev as libc::dev_t))
        );
        assert_eq!(
            linux_dev_minor(dev),
            u64::from(libc::minor(dev as libc::dev_t))
        );
    }

    #[cfg(not(target_os = "linux"))]
    assert!(
        !device_shift_permitted(65024, 64768),
        "non-Linux hosts must never allow device-number shifts"
    );
}

#[cfg(unix)]
#[test]
fn uniform_device_shift_allows_readonly_and_lane_control_then_refreshes_on_writer_acquire() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    drop(AccountLock::acquire(config).unwrap());

    let orig_binding = read_binding(config).unwrap().unwrap();
    let live_dev = orig_binding.writer_inode.unwrap().device;
    let fake_old_dev = live_dev ^ 0x0100;
    assert_ne!(fake_old_dev, live_dev);
    rewrite_stored_devices(config, fake_old_dev, fake_old_dev, [fake_old_dev; 3]);

    // Without an eligible shift, ordinary opens fail closed.
    #[cfg(not(target_os = "linux"))]
    {
        assert!(Store::read_only(config).is_err());
        assert!(AccountLock::acquire(config).is_err());
    }

    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);

        // Read-only opens, stopped checks, and lane control accept the uniform shift
        // WITHOUT mutating `.binding` or `lane_control.gate_device`.
        let ro = Store::read_only(config).unwrap().unwrap();
        assert_eq!(ro.writer_authority_status().unwrap()["state"], "anchored");
        drop(ro);

        let stopped_lock = AccountLock::stopped(config).unwrap();
        drop(stopped_lock);

        let status = lane_control_status(config, LaneId::Answer).unwrap();
        let token = status["desired"]["control_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let paused = set_lane_paused(
            config,
            LaneId::Answer,
            true,
            &token,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(paused["desired"]["paused"], true);
        let rev_after_pause = paused["desired"]["control_revision"].as_i64().unwrap();
        assert_eq!(rev_after_pause, 1);

        // Read-only and lane pause must NOT have mutated stored devices.
        assert_eq!(
            read_binding(config)
                .unwrap()
                .unwrap()
                .writer_inode
                .unwrap()
                .device,
            fake_old_dev
        );

        // Exclusive writer acquire refreshes BOTH `lane_control` and `.binding` to `live_dev`
        // without changing `paused` or `control_revision`, records an audit event, and passes strict post-checks.
        let (owner, store) = AccountLock::acquire(config).unwrap();
        store.continuity().unwrap();
        let snap = store.lane_control(LaneId::Answer).unwrap();
        assert!(snap.paused);
        assert_eq!(snap.control_revision, rev_after_pause);
        let refreshed_events: i64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM events WHERE code='authority_device_refreshed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(refreshed_events, 1);
        drop(store);
        drop(owner);
    }

    // Override dropped: strict exact-device checks now pass everywhere (N-1 rollback safe).
    let refreshed = read_binding(config).unwrap().unwrap();
    assert_eq!(refreshed.writer_inode, orig_binding.writer_inode);
    assert_eq!(refreshed.admission_inode, orig_binding.admission_inode);
    let ro = Store::read_only(config).unwrap().unwrap();
    assert_eq!(ro.writer_authority_status().unwrap()["state"], "anchored");
    drop(ro);
    drop(AccountLock::acquire(config).unwrap());
}

#[cfg(unix)]
#[test]
fn device_shift_recovers_half_written_crash_state_and_rejects_partial_or_inode_mismatches() {
    let fixture = Fixture::new();
    let config = &fixture.config;
    drop(AccountLock::acquire(config).unwrap());

    let orig_binding = read_binding(config).unwrap().unwrap();
    let live_dev = orig_binding.writer_inode.unwrap().device;
    let fake_old_dev = live_dev ^ 0x0100;

    // 1. Half-written crash state: SQLite `lane_control` already on `live_dev`, `.binding` still
    //    on `fake_old_dev` (simulated crash between Step 1 and Step 2). Must recover cleanly.
    rewrite_stored_devices(config, fake_old_dev, fake_old_dev, [live_dev; 3]);
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        assert!(Store::read_only(config).is_ok());
        drop(AccountLock::acquire(config).unwrap());
    }
    assert_eq!(
        read_binding(config)
            .unwrap()
            .unwrap()
            .writer_inode
            .unwrap()
            .device,
        live_dev
    );

    // 2. Reverse half-state (`.binding` on `live_dev`, `lane_control` on `fake_old_dev`) is
    //    not produced by a single-reboot refresh and MUST fail closed on ordinary startup.
    rewrite_stored_devices(config, live_dev, live_dev, [fake_old_dev; 3]);
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        assert!(Store::read_only(config).is_err());
        assert!(AccountLock::acquire(config).is_err());
    }

    // 3. Non-uniform `.binding` anchors (writer on old, admission on live) MUST fail closed.
    rewrite_stored_devices(config, fake_old_dev, live_dev, [fake_old_dev; 3]);
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        assert!(Store::read_only(config).is_err());
        assert!(AccountLock::acquire(config).is_err());
    }

    // 4. Non-uniform `lane_control` (2 lanes old, 1 lane live) MUST fail closed.
    rewrite_stored_devices(
        config,
        fake_old_dev,
        fake_old_dev,
        [fake_old_dev, fake_old_dev, live_dev],
    );
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        assert!(Store::read_only(config).is_err());
        assert!(AccountLock::acquire(config).is_err());
    }

    // 5. Uniform shift with ANY inode mismatch MUST fail closed.
    rewrite_stored_devices(config, fake_old_dev, fake_old_dev, [fake_old_dev; 3]);
    let mut bad_ino = read_binding(config).unwrap().unwrap();
    bad_ino.writer_inode.as_mut().unwrap().inode += 1;
    write_binding(&lock_path(config, "binding").unwrap(), &bad_ino).unwrap();
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        assert!(Store::read_only(config).is_err());
        assert!(AccountLock::acquire(config).is_err());
    }

    // 6. `AccountLock::adopt` on shifted state refreshes BOTH `lane_control` and `.binding`.
    rewrite_stored_devices(config, fake_old_dev, fake_old_dev, [fake_old_dev; 3]);
    {
        let mut restore = read_binding(config).unwrap().unwrap();
        restore.writer_inode.as_mut().unwrap().inode = orig_binding.writer_inode.unwrap().inode;
        write_binding(&lock_path(config, "binding").unwrap(), &restore).unwrap();
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        drop(AccountLock::adopt(config).unwrap());
    }
    assert_eq!(
        read_binding(config)
            .unwrap()
            .unwrap()
            .writer_inode
            .unwrap()
            .device,
        live_dev
    );
    drop(Store::read_only(config).unwrap().unwrap());

    // 7. Interrupted-initialization empty `.writer` marker + device shift:
    //    `AccountLock::adopt` must use the adoption-aware guard, repair the marker, and
    //    refresh both `lane_control` and `.binding` to `live_dev`.
    rewrite_stored_devices(config, fake_old_dev, fake_old_dev, [fake_old_dev; 3]);
    {
        let writer =
            lane_control::opened_file(&lock_path(config, "writer").unwrap(), true, false).unwrap();
        writer.set_len(0).unwrap();
    }
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        drop(AccountLock::adopt(config).unwrap());
    }
    assert_eq!(
        read_binding(config)
            .unwrap()
            .unwrap()
            .writer_inode
            .unwrap()
            .device,
        live_dev
    );
    assert_eq!(
        fs::read(lock_path(config, "writer").unwrap()).unwrap(),
        WRITER_MARKER
    );
    drop(Store::read_only(config).unwrap().unwrap());

    // 8. Format-4 `adopt_authority` after device shift: must refresh BOTH
    //    format-4's `lane_control.gate_device` and `.binding` so reopen and repeated adopt pass.
    {
        let db = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        db.execute("DROP TABLE answerloop_material", []).unwrap();
        db.execute("DROP TABLE answerloop_slot", []).unwrap();
        db.execute("DROP TABLE answerloop_run", []).unwrap();
        db.execute("UPDATE control SET version=4 WHERE singleton=1", [])
            .unwrap();
    }
    rewrite_stored_devices(config, fake_old_dev, fake_old_dev, [fake_old_dev; 3]);
    {
        let _shift = with_test_device_shift(fake_old_dev, live_dev);
        assert!(AccountLock::adopt_authority(config).unwrap().is_none());
        assert!(AccountLock::adopt_authority(config).unwrap().is_none());
    }
    assert_eq!(
        read_binding(config)
            .unwrap()
            .unwrap()
            .writer_inode
            .unwrap()
            .device,
        live_dev
    );
    let (_ro_v4, ver) = Store::read_only_for_adoption(config).unwrap().unwrap();
    assert_eq!(ver, 4);
}

#[test]
fn fresh_atomic_publication_initializes_custom_routes_and_recovers_crash_boundaries() {
    let mut fixture = Fixture::new();
    fixture.config.network.api.routes.insert(
        crate::endpoints::Endpoint::Challenge,
        "/custom-challenge".into(),
    );
    let config = &fixture.config;

    {
        let (_owner, store) = AccountLock::acquire(config).unwrap();
        assert_eq!(
            store.control().unwrap(),
            Control {
                paused: true,
                generation: 0,
            }
        );
        assert!(schema::query_indexes_present(&store.db).unwrap());
        assert!(store.routing_matches_config(config).unwrap());
        assert!(store.routing_profile().unwrap().is_some());
        let (db_id, seq) = store.database_identity().unwrap();
        assert_eq!(seq, 0);
        let binding = read_binding(config).unwrap().unwrap();
        assert_eq!(binding.database_id, db_id);
        assert_eq!(binding.dispatch_sequence, 0);
        assert!(binding.writer_inode.is_some());
        assert!(binding.admission_inode.is_some());
        assert_eq!(
            fs::read(lock_path(config, "writer").unwrap()).unwrap(),
            WRITER_MARKER
        );
        for entry in fs::read_dir(&config.state_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".agmi-init-"));
        }
    }

    let mut pre_publish_fixture = Fixture::new();
    pre_publish_fixture.config.network.api.routes.insert(
        crate::endpoints::Endpoint::Challenge,
        "/pre-publish-custom".into(),
    );
    let pre_config = &pre_publish_fixture.config;
    drop(AccountAdmissionGuard::for_initialization(pre_config, false).unwrap());
    drop(AccountLock::open_writer(pre_config, false).unwrap());
    assert!(!pre_config.state_dir.join("state.sqlite3").exists());
    {
        let (_owner, store) = AccountLock::acquire(pre_config).unwrap();
        assert_eq!(store.control().unwrap().generation, 0);
        assert!(store.control().unwrap().paused);
        assert!(store.routing_matches_config(pre_config).unwrap());
        assert!(schema::query_indexes_present(&store.db).unwrap());
    }

    let mut post_publish_fixture = Fixture::new();
    post_publish_fixture.config.network.api.routes.insert(
        crate::endpoints::Endpoint::Challenge,
        "/post-publish-custom".into(),
    );
    let post_config = &post_publish_fixture.config;
    drop(AccountAdmissionGuard::for_initialization(post_config, false).unwrap());
    drop(AccountLock::open_writer(post_config, false).unwrap());
    let (published_path, published_meta) =
        Store::publish_fresh_database(post_config, true).unwrap();
    assert_eq!(
        published_path,
        fs::canonicalize(&post_config.state_dir)
            .unwrap()
            .join("state.sqlite3")
    );
    for sidecar in [
        "state.sqlite3-wal",
        "state.sqlite3-shm",
        "state.sqlite3-journal",
    ] {
        assert!(!post_config.state_dir.join(sidecar).exists());
    }
    assert!(read_binding(post_config).unwrap().is_none());
    let ro = Store::read_only(post_config).unwrap().unwrap();
    let (published_id, published_seq) = ro.database_identity().unwrap();
    assert_eq!(published_seq, 0);
    assert_eq!(ro.control().unwrap().generation, 0);
    assert!(ro.routing_matches_config(post_config).unwrap());
    assert!(schema::query_indexes_present(&ro.db).unwrap());
    drop(ro);

    assert!(AccountLock::acquire(post_config).is_err());
    {
        let (_owner, adopted) = AccountLock::adopt(post_config).unwrap();
        let (adopted_id, adopted_seq) = adopted.database_identity().unwrap();
        assert_eq!(adopted_id, published_id);
        assert_eq!(adopted_seq, 0);
        assert_eq!(adopted.control().unwrap().generation, 0);
        assert!(adopted.routing_matches_config(post_config).unwrap());
        let adopted_meta = fs::symlink_metadata(&published_path).unwrap();
        assert!(same_journal_file(&published_meta, &adopted_meta));
        let binding = read_binding(post_config).unwrap().unwrap();
        assert_eq!(binding.database_id, published_id);
        assert!(binding.writer_inode.is_some());
        assert!(binding.admission_inode.is_some());
        assert_eq!(
            fs::read(lock_path(post_config, "writer").unwrap()).unwrap(),
            WRITER_MARKER
        );
    }
    drop(AccountLock::acquire(post_config).unwrap());
}

#[test]
fn fresh_publication_fails_closed_on_existing_corrupt_db_collision_or_stale_sidecar() {
    let corrupt_fixture = Fixture::new();
    let corrupt_config = &corrupt_fixture.config;
    private_dir(&corrupt_config.state_dir).unwrap();
    let db_path = corrupt_config.state_dir.join("state.sqlite3");
    let mut corrupt = private_file(&db_path).unwrap();
    corrupt.write_all(b"not-a-sqlite-db").unwrap();
    corrupt.sync_all().unwrap();
    drop(corrupt);
    assert!(AccountLock::acquire(corrupt_config).is_err());
    assert!(AccountLock::adopt(corrupt_config).is_err());
    assert!(Store::publish_fresh_database(corrupt_config, true).is_err());
    assert_eq!(fs::read(&db_path).unwrap(), b"not-a-sqlite-db");
    for entry in fs::read_dir(&corrupt_config.state_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".agmi-init-"));
    }

    let sidecar_fixture = Fixture::new();
    let sidecar_config = &sidecar_fixture.config;
    private_dir(&sidecar_config.state_dir).unwrap();
    let wal_path = sidecar_config.state_dir.join("state.sqlite3-wal");
    let mut wal = private_file(&wal_path).unwrap();
    wal.write_all(b"stale-wal").unwrap();
    wal.sync_all().unwrap();
    drop(wal);
    assert!(AccountLock::acquire(sidecar_config).is_err());
    assert!(!sidecar_config.state_dir.join("state.sqlite3").exists());
    for entry in fs::read_dir(&sidecar_config.state_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".agmi-init-"));
    }
}

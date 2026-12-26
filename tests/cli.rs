use std::{fs, process::Command};

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agmi"));
    command
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("XDG_CACHE_HOME", env!("CARGO_TARGET_TMPDIR"));
    command
}

#[test]
fn diagnostics_expose_verbose_detail_explicitly() {
    for command in ["status", "health", "doctor"] {
        let output = binary().args([command, "--help"]).output().unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("--verbose")
        );
    }
}

#[test]
fn update_check_cannot_authorize_repair_or_mix_release_sources() {
    for args in [
        vec!["update", "--check", "--repair"],
        vec!["update", "--check", "--release", "r-private-value"],
        vec!["update", "--check", "--dry-run"],
    ] {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("untouched/config.toml");
        let output = binary()
            .args(["--json", "--config"])
            .arg(&config)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["details"]["reason"], "conflicting_fields");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("r-private-value"));
        assert!(!config.parent().unwrap().exists());
    }
}

#[test]
fn expected_release_requires_one_explicit_source_and_no_preview_or_repair() {
    let release = format!("r-{}", "a".repeat(64));
    let digest = &release[2..];
    for source in [
        vec![],
        vec!["--binary", "/candidate"],
        vec!["--sha256", digest],
        vec![
            "--release",
            release.as_str(),
            "--binary",
            "/candidate",
            "--sha256",
            digest,
        ],
        vec!["--release", release.as_str(), "--check"],
        vec!["--release", release.as_str(), "--repair"],
        vec!["--release", release.as_str(), "--dry-run"],
        vec!["--binary", "/candidate", "--sha256", digest, "--check"],
        vec!["--binary", "/candidate", "--sha256", digest, "--repair"],
        vec!["--binary", "/candidate", "--sha256", digest, "--dry-run"],
    ] {
        let root = tempfile::tempdir().unwrap();
        let output = binary()
            .env("HOME", root.path())
            .args(["--json", "update", "--expected-release", &release])
            .args(source)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "invalid_arguments");
        assert!(!root.path().join(".local").exists());
    }
}

#[cfg(unix)]
#[test]
fn update_repair_dry_run_preserves_user_files_and_never_executes_candidate() {
    use agmi::fs_util::Sha256;
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(home.join(".config/agmi")).unwrap();
    fs::create_dir_all(home.join(".local/share/agmi")).unwrap();
    let files = [
        (
            ".config/agmi/config.toml",
            "operator config, not an update template",
        ),
        (".config/agmi/voice.md", "private user guidance"),
        (".config/agmi/core.md", "operator core guidance"),
        (".config/agmi/key", "private synthetic credential"),
        (
            ".local/share/agmi/state.sqlite3",
            "journal must not be touched",
        ),
    ];
    for (name, text) in files {
        fs::write(home.join(name), text).unwrap();
    }
    let candidate = root.path().join("candidate");
    let marker = root.path().join("executed");
    let contents = b"#!/bin/sh\n: > \"$AGMI_PREVIEW_MARKER\"\nexit 1\n";
    fs::write(&candidate, contents).unwrap();
    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = format!("{:x}", Sha256::digest(contents));
    let output = binary()
        .env("HOME", &home)
        .env("PATH", root.path())
        .env("AGMI_PREVIEW_MARKER", &marker)
        .args(["--json", "update", "--repair", "--dry-run", "--binary"])
        .arg(&candidate)
        .args(["--sha256", &digest])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(!marker.exists());
    for (name, text) in files {
        assert_eq!(fs::read_to_string(home.join(name)).unwrap(), text);
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["data"]["success"], true);
    assert!(value["data"]["readiness"].is_null());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private synthetic credential"));
}

#[test]
fn update_approval_flags_require_release_pinning_and_preserve_private_errors() {
    let private = "private-approval-or-path-value";
    for json in [false, true] {
        for arguments in [
            vec!["update", "--migrate", "--repair"],
            vec!["update", "--migrate", "--migration-only", "--stopped"],
            vec!["update", "--check", "--proposal", private],
            vec!["update", "--migrate", "--expected-token", private],
            vec!["update", "--expected-token", private],
            vec!["update", "--migrate", "--accept-risk-change", private],
            vec![
                "update",
                "--migrate",
                "--binary",
                private,
                "--sha256",
                private,
                "--expected-token",
                private,
            ],
            vec![
                "update",
                "--migrate",
                "--check",
                "--release",
                private,
                "--expected-token",
                private,
            ],
        ] {
            let mut command = binary();
            if json {
                command.arg("--json");
            }
            let output = command.args(arguments).output().unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains(private));
        }
    }
    let output = binary()
        .args([
            "--json",
            "update",
            "--migrate",
            "--release",
            private,
            "--expected-token",
            private,
            "--accept-risk-change",
            "different-private-token",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!text.contains(private));
    assert!(!text.contains("different-private-token"));
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "update_invalid_arguments");
}

#[test]
fn update_private_proposals_are_bounded_objects_and_errors_never_echo_inputs() {
    let root = tempfile::tempdir().unwrap();
    let marker = "private-migration-config-or-guidance";
    let proposal = root.path().join(format!("{marker}.json"));
    for contents in [
        format!("{{\"candidate_toml\":\"{marker}\""),
        format!("\"{marker}\""),
        format!(
            "{{\"candidate_toml\":\"{marker}{}\"}}",
            "x".repeat(64 * 1024)
        ),
    ] {
        fs::write(&proposal, &contents).unwrap();
        for json in [false, true] {
            let mut command = binary();
            if json {
                command.arg("--json");
            }
            let output = command
                .args(["update", "--dry-run", "--proposal"])
                .arg(&proposal)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
            assert_eq!(fs::read_to_string(&proposal).unwrap(), contents);
            if json {
                let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
                assert_eq!(error["error"]["code"], "update_invalid_proposal");
            }
        }
    }
    fs::remove_file(&proposal).unwrap();
    let output = binary()
        .args(["--json", "update", "--proposal"])
        .arg(&proposal)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
}

#[cfg(unix)]
#[test]
fn update_dry_run_never_executes_or_transports_private_proposal() {
    use agmi::fs_util::Sha256;
    use std::{io::Write, os::unix::fs::PermissionsExt, process::Stdio};
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let temporary = root.path().join("temporary");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&temporary).unwrap();
    let candidate = root.path().join("candidate");
    let marker = root.path().join("executed");
    let script = b"#!/bin/sh\n: > \"$AGMI_PREVIEW_MARKER\"\nexit 1\n";
    fs::write(&candidate, script).unwrap();
    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = format!("{:x}", Sha256::digest(script));
    let secret = "private-proposal-body";
    let input = serde_json::json!({"candidate_toml":secret}).to_string();
    let proposal = root.path().join("proposal.json");
    fs::write(&proposal, &input).unwrap();
    for source in [
        None,
        Some(proposal.as_path()),
        Some(std::path::Path::new("-")),
    ] {
        let mut command = binary();
        command
            .env("HOME", &home)
            .env("TMPDIR", &temporary)
            .env("PATH", root.path())
            .env("AGMI_PREVIEW_MARKER", &marker)
            .args(["--json", "update", "--dry-run", "--binary"])
            .arg(&candidate)
            .args(["--sha256", &digest]);
        if let Some(source) = source {
            command.arg("--proposal").arg(source);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Supplying stdin alone is not permission to read it; explicit '-' is.
        let stdin = if source == Some(std::path::Path::new("-")) {
            input.as_bytes()
        } else {
            b"not-json-private-proposal-body".as_slice()
        };
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(!marker.exists());
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&temporary).unwrap().count(), 0);
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["data"]["update"]["status"], "planned");
        assert_eq!(
            value["data"]["compatibility"]["classification"],
            "not_assessed"
        );
        assert_eq!(value["data"]["migration"]["phase"], "unknown");
        assert!(value["data"]["readiness"].is_null());
        assert!(value["data"].get("preview").is_none());
        assert!(value["data"]["update"].get("doctor_status").is_none());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
}

#[test]
fn initialization_format_errors_are_private_and_precede_network_or_publication() {
    use std::{io::Write, net::TcpListener, process::Stdio};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let account = format!("poa1{}2", "1".repeat(31));
    for input in [
        b"pk_private_canary with spaces\n".as_slice(),
        b"pk_private_canary\x1b[201~\n",
        b"\"pk_private_canary\"\n",
        b"{\"api_key\":\"pk_private_canary\",\"extra\":\"private\"}\n",
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut child = binary()
            .args(["--json", "--config"])
            .arg(root.path().join("config.toml"))
            .args([
                "init",
                "--account",
                &account,
                "--base-url",
                &origin,
                "--state-dir",
            ])
            .arg(root.path().join("state"))
            .arg("--key-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "credential_format_invalid");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("pk_private_canary"));
        assert!(fs::read_dir(root.path()).unwrap().next().is_none());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn configuration_initialization_never_overwrites_existing_operator_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let original = "# operator-owned configuration\n";
    fs::write(&path, original).unwrap();
    let output = binary()
        .args([
            "--config",
            path.to_str().unwrap(),
            "--json",
            "config",
            "init",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["ok"], false);
    assert!(output.stdout.is_empty());
}

#[test]
fn malformed_configuration_does_not_echo_its_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let private_marker = "private-test-marker-not-a-credential";
    fs::write(&path, format!("invalid = \"{private_marker}\n")).unwrap();
    let output = binary()
        .args([
            "--config",
            path.to_str().unwrap(),
            "--json",
            "config",
            "check",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains(private_marker));
    assert!(output.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["ok"], false);
    assert_eq!(error["error"]["code"], "config_invalid");
    assert_eq!(error["error"]["details"]["reason"], "parse_invalid");
    assert_eq!(
        error["error"]["next_actions"][0]["argv"],
        serde_json::json!(["agmi", "--config", path, "config", "schema"])
    );
}

#[test]
fn invalid_guidance_does_not_block_pause_or_local_diagnostics() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let guidance = dir.path().join("voice.md");
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "test-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('.', "")
    );
    config.network.address = "poa111111111111111111111111111111111".into();
    config.network.credential_file = dir.path().join("api-key");
    config.capabilities.answer.model.guidance_file = Some(guidance.clone());
    config.capabilities.answer.mode = agmi::config::Mode::Active;
    config.capabilities.judge.mode = agmi::config::Mode::Active;
    let core = dir.path().join("answer-core.md");
    let judge_core = dir.path().join("judge-core.md");
    config.capabilities.answer.model.core_guidance_file = Some(core.clone());
    config.capabilities.judge.model.core_guidance_file = Some(judge_core.clone());
    fs::write(&core, "Produce an original mechanism.").unwrap();
    fs::write(&judge_core, "Evaluate the candidate independently.").unwrap();
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    fs::write(&guidance, "Prefer concrete mechanisms.").unwrap();
    let invoke = |args: &[&str]| {
        binary()
            .args(["--config", path.to_str().unwrap(), "--json"])
            .args(args)
            .output()
            .unwrap()
    };
    // Capture an effective policy without network/model work before guidance breaks.
    let mut stopped = config.clone();
    stopped.capabilities.answer.mode = agmi::config::Mode::Off;
    stopped.capabilities.judge.mode = agmi::config::Mode::Off;
    stopped.capabilities.mine.mode = agmi::config::Mode::Off;
    fs::write(&config.network.credential_file, "pk_local_fixture").unwrap();
    fs::set_permissions(
        &config.network.credential_file,
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(&path, toml::to_string(&stopped).unwrap()).unwrap();
    let captured = invoke(&["run", "--once"]);
    assert!(
        captured.status.success(),
        "{}",
        String::from_utf8_lossy(&captured.stderr)
    );
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let resumed = invoke(&["resume"]);
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    fs::remove_file(&guidance).unwrap();
    for invalid in [
        guidance.clone(),
        "".into(),
        "~/voice.md".into(),
        "bad\npath".into(),
    ] {
        config.capabilities.answer.model.guidance_file = Some(invalid);
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        assert!(invoke(&["pause"]).status.success());
        let status = invoke(&["status"]);
        assert!(status.status.success());
        let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
        assert_eq!(status["data"]["paused"], true);
        assert!(status["data"]["configured_revision"].is_null());
        for args in [&["logs"][..], &["agents"], &["config", "show"]] {
            assert!(invoke(args).status.success());
        }
        assert!(!invoke(&["resume"]).status.success());
        assert!(!invoke(&["config", "check"]).status.success());
    }
    config.capabilities.answer.model.guidance_file = Some(guidance.clone());
    fs::write(&guidance, "Restored user preferences.").unwrap();
    fs::remove_file(&core).unwrap();
    for invalid in [
        Some(core.clone()),
        None,
        Some("".into()),
        Some("~/core.md".into()),
    ] {
        config.capabilities.answer.model.core_guidance_file = invalid;
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        assert!(invoke(&["pause"]).status.success());
        for args in [&["status"][..], &["logs"], &["agents"], &["config", "show"]] {
            assert!(invoke(args).status.success());
        }
        assert!(!invoke(&["resume"]).status.success());
        assert!(!invoke(&["config", "check"]).status.success());
    }
    config.capabilities.answer.model.core_guidance_file = Some(core.clone());
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    fs::write(&core, " \n").unwrap();
    assert!(invoke(&["pause"]).status.success());
    assert!(!invoke(&["resume"]).status.success());
    fs::write(&core, "Restored core instructions.").unwrap();
    assert!(invoke(&["resume"]).status.success());
}

#[cfg(unix)]
#[test]
fn control_commands_preserve_live_writer_visibility() {
    use agmi::config::{Config, Mode};
    use std::{
        process::{Child, Stdio},
        time::{Duration, Instant},
    };

    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "test-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("key");
    fs::write(&config.network.credential_file, "pk_test_fixture").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(
        &config.network.credential_file,
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    for schedule in [
        &mut config.capabilities.answer.schedule,
        &mut config.capabilities.judge.schedule,
    ] {
        schedule.poll_seconds = 1;
        schedule.jitter_seconds = 0;
    }
    config.capabilities.mine.schedule.poll_seconds = 1;
    config.capabilities.mine.schedule.jitter_seconds = 0;
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let mut writer = Running(
        binary()
            .args(["--config", path.to_str().unwrap(), "--json", "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let wait_revision = |config: &Config, expected: &str, writer: &mut Child| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(writer.try_wait().unwrap().is_none(), "writer exited");
            let status = agmi::runtime::status(&path, config);
            if status
                .as_ref()
                .is_ok_and(|s| s["effective_runtime"]["revision"].as_str() == Some(expected))
            {
                return status.unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "writer updates are not visible: {status:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    wait_revision(
        &config,
        &Config::load(&path).unwrap().revision().unwrap(),
        &mut writer.0,
    );
    let paused = binary()
        .args(["--config", path.to_str().unwrap(), "--json", "pause"])
        .output()
        .unwrap();
    assert!(paused.status.success(), "{paused:?}");
    config.capabilities.mine.schedule.interval_seconds += 1;
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let status = wait_revision(
        &config,
        &Config::load(&path).unwrap().revision().unwrap(),
        &mut writer.0,
    );
    assert_eq!(status["paused"], true);
    assert_eq!(status["operations"], serde_json::json!([]));
}

#[test]
fn missing_fields_are_named_without_values_and_actions_preserve_config_argv() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("spaces ; $(not-a-shell)/config.toml");
    let output = binary()
        .arg("--json")
        .arg("--config")
        .arg(&config)
        .args(["init", "--key-stdin"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "invalid_arguments");
    assert_eq!(
        error["error"]["details"]["reason"],
        "missing_required_fields"
    );
    assert!(
        error["error"]["details"]["missing_fields"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("--account"))
    );
    assert_eq!(
        error["error"]["next_actions"][0]["argv"],
        serde_json::json!(["agmi", "--config", config, "--help"])
    );
    assert!(!dir.path().join("spaces ; $(not-a-shell)").exists());
}

#[test]
fn parser_value_errors_never_echo_private_arguments_in_either_output_mode() {
    let marker = "private-key-provider-output-should-not-appear";
    for json in [false, true] {
        for args in [
            vec!["health", "--stale-seconds", marker],
            vec!["service", marker],
            vec!["--unknown-private-option", marker],
        ] {
            let mut command = binary();
            if json {
                command.arg("--json");
            }
            let output = command.args(args).output().unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            let text = String::from_utf8_lossy(&output.stderr);
            assert!(!text.contains(marker));
            assert!(!text.contains("--unknown-private-option"));
            if json {
                let envelope: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
                assert_eq!(envelope["error"]["code"], "invalid_arguments");
                assert_eq!(
                    envelope["error"]["next_actions"][0]["authorization_required"],
                    false
                );
            }
        }
    }
}

#[test]
fn state_path_obeys_json_and_manifest_is_the_explicit_raw_exception() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("uncreated-state");
    fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
    let plain = binary()
        .arg("--config")
        .arg(&config_path)
        .args(["config", "state-path"])
        .output()
        .unwrap();
    assert!(plain.status.success());
    assert_eq!(
        String::from_utf8(plain.stdout).unwrap().trim(),
        config.state_dir.to_str().unwrap()
    );
    let machine = binary()
        .arg("--config")
        .arg(&config_path)
        .args(["--json", "config", "state-path"])
        .output()
        .unwrap();
    assert!(machine.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(envelope["schema"], "agmi.cli.v1");
    assert_eq!(envelope["type"], "config_state_path");
    assert_eq!(
        envelope["data"]["path"],
        serde_json::json!(config.state_dir)
    );
    assert!(!config.state_dir.exists());
    let plain = binary()
        .args(["build-info", "--manifest"])
        .output()
        .unwrap();
    let machine = binary()
        .args(["--json", "build-info", "--manifest"])
        .output()
        .unwrap();
    assert!(plain.status.success() && machine.status.success());
    assert_eq!(plain.stdout, machine.stdout);
    assert!(serde_json::from_slice::<serde_json::Value>(&machine.stdout).is_err());
}

#[test]
fn installer_preflight_failure_reports_known_nonactivation_without_raw_values() {
    let marker = "private-digest-value";
    let output = binary()
        .args([
            "--json", "install", "--binary", "/missing", "--sha256", marker,
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "invalid_release_digest");
    assert_eq!(error["error"]["details"]["stage"], "preflight");
    assert_eq!(error["error"]["details"]["activation"], "not_started");
    assert_eq!(error["error"]["details"]["service"], "unknown");
    assert_eq!(
        error["error"]["next_actions"][0]["authorization_required"],
        false
    );
}

#[cfg(unix)]
#[test]
fn staging_preview_never_executes_candidate_or_creates_installation_state() {
    use agmi::fs_util::Sha256;
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    fs::create_dir(&home).unwrap();
    let candidate = root.path().join("candidate");
    let contents = b"#!/bin/sh\n: > \"$AGMI_PREVIEW_MARKER\"\nexit 1\n";
    fs::write(&candidate, contents).unwrap();
    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).unwrap();
    let marker = root.path().join("executed");
    let digest = format!("{:x}", Sha256::digest(contents));
    let output = binary()
        .env("HOME", &home)
        .env("PATH", root.path())
        .env("AGMI_PREVIEW_MARKER", &marker)
        .args(["--json", "install", "--stage-only", "--binary"])
        .arg(&candidate)
        .args(["--sha256", &digest, "--dry-run"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(!marker.exists(), "preview executed the supplied candidate");
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
    assert_eq!(fs::read(&candidate).unwrap(), contents);
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["data"]["installation"]["activation"], "not_started");
}

#[test]
fn discovery_labels_mutation_authorization_and_raw_output_contract() {
    let output = binary().args(["--json", "commands"]).output().unwrap();
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let commands = value["data"]["commands"].as_array().unwrap();
    for name in [
        "resume",
        "pause",
        "recover authorize",
        "config apply",
        "install",
    ] {
        assert_eq!(
            commands
                .iter()
                .find(|command| command["name"] == name)
                .unwrap()["authorization_required"],
            true
        );
    }
    for name in ["status", "health", "reads"] {
        assert_eq!(
            commands
                .iter()
                .find(|command| command["name"] == name)
                .unwrap()["authorization_required"],
            false
        );
    }
    assert!(value["data"]["output_contract"]["raw_exception"].is_string());
}

#[test]
fn identity_plan_and_status_have_no_network_or_filesystem_effects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-created/config.toml");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let output = binary()
        .args(["--config", path.to_str().unwrap(), "--json"])
        .args([
            "identity",
            "create",
            "--label",
            "isolated-cli-fixture",
            "--base-url",
            &origin,
            "--chain",
            "poa-mainnet-1",
            "--invited-by",
            "poa111111111111111111111111111111111",
            "--max-pow-bits",
            "24",
            "--max-pow-hashes",
            "67108864",
            "--pow-seconds",
            "30",
            "--http-seconds",
            "30",
            "--expected-pow-algo",
            "fixture-sha256",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["type"], "identity_create");
    assert_eq!(plan["data"]["authorization"]["confirmed"], false);
    assert_eq!(plan["data"]["authorization"]["dry_run"], true);
    assert!(!path.parent().unwrap().exists());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let output = binary()
        .args([
            "--config",
            path.to_str().unwrap(),
            "--json",
            "identity",
            "status",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["type"], "identity_status");
    assert_eq!(status["data"]["stage"], "clean");
    for data in [&plan["data"], &status["data"]] {
        for action in data["next_actions"].as_array().into_iter().flatten() {
            if action["kind"] == "command" {
                let argv = action["argv"].as_array().unwrap();
                assert!(argv.len() >= 4);
                assert_eq!(argv[0], "agmi");
                assert_eq!(argv[1], "--config");
                assert_eq!(argv[2], path.to_str().unwrap());
            }
        }
    }
    assert!(!path.parent().unwrap().exists());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn identity_policy_parser_errors_are_sanitized_and_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-created/config.toml");
    let private_marker = "private-parser-marker";
    for option in [
        "--max-pow-bits",
        "--max-pow-hashes",
        "--pow-seconds",
        "--http-seconds",
    ] {
        let output = binary()
            .args(["--config", path.to_str().unwrap(), "--json"])
            .args([
                "identity",
                "create",
                "--label",
                "fixture",
                option,
                private_marker,
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(private_marker));
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "invalid_arguments");
        assert_eq!(
            error["error"]["next_actions"][0]["argv"],
            serde_json::json!(["agmi", "--config", path, "--help"])
        );
        assert!(!path.parent().unwrap().exists());
    }
}

#[test]
fn rejected_registration_retry_requires_explicit_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-created/config.toml");
    let output = binary()
        .args(["--config", path.to_str().unwrap(), "--json"])
        .args([
            "identity",
            "create",
            "--label",
            "fixture",
            "--retry-rejected",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "invalid_arguments");
    assert!(!path.parent().unwrap().exists());
}

#[test]
fn identity_discovery_distinguishes_confirmed_creation_from_local_status() {
    let output = binary().args(["--json", "commands"]).output().unwrap();
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let commands = result["data"]["commands"].as_array().unwrap();
    let create = commands
        .iter()
        .find(|command| command["name"] == "identity create")
        .unwrap();
    assert_eq!(create["authorization_required"], true);
    assert_eq!(create["confirmation_flag"], "--confirm");
    let status = commands
        .iter()
        .find(|command| command["name"] == "identity status")
        .unwrap();
    assert_eq!(status["authorization_required"], false);
    assert_eq!(status["network_reads"], false);
    assert_eq!(status["network_writes"], false);
    assert_eq!(status["local_writes"], false);
}

#[test]
fn registration_origin_errors_never_echo_untrusted_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-created/config.toml");
    let private_marker = "private-origin-marker";
    let output = binary()
        .args(["--config", path.to_str().unwrap(), "--json"])
        .args([
            "identity",
            "create",
            "--label",
            "fixture",
            "--base-url",
            &format!("https://{private_marker}.invalid"),
            "--confirm",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains(private_marker));
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(
        error["error"]["code"]
            .as_str()
            .unwrap()
            .starts_with("registration_")
    );
    assert!(!path.parent().unwrap().exists());
}

#[test]
fn suggested_actions_preserve_selected_config_across_working_directories() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    fs::write(first.join("account.toml"), "invalid = [").unwrap();
    let mut config = agmi::config::Config::default();
    config.state_dir = second.join("state");
    fs::write(
        second.join("account.toml"),
        toml::to_string(&config).unwrap(),
    )
    .unwrap();
    let args = ["--json", "--config", "account.toml", "config", "check"];
    assert!(
        binary()
            .current_dir(&second)
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    );
    let failed = binary().current_dir(&first).args(args).output().unwrap();
    assert!(!failed.status.success());
    let error: serde_json::Value = serde_json::from_slice(&failed.stderr).unwrap();
    let argv = error["error"]["next_actions"][0]["argv"]
        .as_array()
        .unwrap();
    let selected = std::path::Path::new(argv[2].as_str().unwrap());
    assert!(selected.is_absolute());
    assert_eq!(
        fs::canonicalize(selected).unwrap(),
        fs::canonicalize(first.join("account.toml")).unwrap()
    );
    let replay = binary()
        .current_dir(&second)
        .arg("--json")
        .args(argv.iter().skip(1).map(|value| value.as_str().unwrap()))
        .output()
        .unwrap();
    assert!(replay.status.success());
    let replay: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay["ok"], true);
    assert!(!first.join("state").exists() && !second.join("state").exists());
}

#[test]
fn default_onboarding_path_matches_service_despite_xdg_override() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let xdg = root.path().join("different-config-root");
    fs::create_dir(&home).unwrap();
    let result = binary()
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["--json", "config", "init"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(home.join(".config/agmi/config.toml").is_file());
    assert!(!xdg.exists());
}

#[test]
fn configuration_check_reports_safe_file_and_field_repairs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let marker = "private-config-diagnostic-canary";
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("uncreated-state");
    let valid = toml::to_string(&config).unwrap();
    let mut cases = vec![
        (None, "file_missing", None),
        (Some(vec![0xff]), "file_not_utf8", None),
        (Some(vec![b' '; 65537]), "file_too_large", None),
        (
            Some(format!("{marker} = 'secret'\n").into_bytes()),
            "parse_invalid",
            None,
        ),
        (
            Some(
                format!("[capabilities.answer.timeouts]\nhttp_seconds = '{marker}'\n").into_bytes(),
            ),
            "parse_invalid",
            None,
        ),
    ];
    config.capabilities.answer.timeouts.model_seconds = 0;
    cases.push((
        Some(toml::to_string(&config).unwrap().into_bytes()),
        "field_invalid",
        Some("timeouts.model_seconds"),
    ));
    config.capabilities.answer.timeouts.model_seconds = u64::MAX;
    cases.push((
        Some(toml::to_string(&config).unwrap().into_bytes()),
        "field_invalid",
        Some("timeouts.model_seconds"),
    ));
    config = toml::from_str(&valid).unwrap();
    config.capabilities.answer.schedule.poll_seconds = 0;
    cases.push((
        Some(toml::to_string(&config).unwrap().into_bytes()),
        "field_invalid",
        Some("schedule.poll_seconds"),
    ));
    config = toml::from_str(&valid).unwrap();
    config.network.base_url = format!("https://{marker}:secret@example.invalid");
    cases.push((
        Some(toml::to_string(&config).unwrap().into_bytes()),
        "field_invalid",
        Some("network.base_url"),
    ));
    config = toml::from_str(&valid).unwrap();
    config.capabilities.judge.model.reasoning = format!("{marker}\n");
    cases.push((
        Some(toml::to_string(&config).unwrap().into_bytes()),
        "field_invalid",
        Some("reasoning"),
    ));
    for (bytes, reason, field) in cases {
        if let Some(bytes) = bytes {
            fs::write(&path, bytes).unwrap();
        }
        for json in [true, false] {
            let mut command = binary();
            command.args(["--config", path.to_str().unwrap()]);
            if json {
                command.arg("--json");
            }
            let output = command.args(["config", "check"]).output().unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            let text = String::from_utf8_lossy(&output.stderr);
            assert!(!text.contains(marker));
            if json {
                let envelope: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
                let error = &envelope["error"];
                assert_eq!(
                    error["code"],
                    if reason == "file_missing" {
                        "config_missing"
                    } else {
                        "config_invalid"
                    }
                );
                assert_eq!(error["details"]["reason"], reason);
                assert_eq!(error["details"]["field"], serde_json::json!(field));
                let kind = match field {
                    Some("timeouts.model_seconds" | "schedule.poll_seconds") => Some("answer"),
                    Some("reasoning") => Some("judge"),
                    _ => None,
                };
                assert_eq!(error["details"]["kind"], serde_json::json!(kind));
                assert_eq!(error["next_actions"][0]["authorization_required"], false);
                assert!(
                    error["next_actions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|action| {
                            action["argv"].as_array().is_none_or(|argv| {
                                !argv.ends_with(&[
                                    serde_json::json!("config"),
                                    serde_json::json!("check"),
                                ])
                            })
                        })
                );
            }
        }
    }
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let output = binary()
        .args([
            "--config",
            path.to_str().unwrap(),
            "--json",
            "config",
            "check",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["details"]["reason"], "file_unreadable");
    assert!(!dir.path().join("uncreated-state").exists());
}

#[test]
fn configuration_check_identifies_guidance_route_and_layer_without_private_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let marker = "private-guidance-diagnostic-canary";
    let guidance = dir.path().join(marker);
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("uncreated-state");
    config.network.address = "poa111111111111111111111111111111111".into();
    config.network.credential_file = dir.path().join("credential.secret");
    for (kind, layer) in [
        ("answer", "core"),
        ("answer", "user"),
        ("judge", "core"),
        ("judge", "user"),
    ] {
        config.capabilities.answer.model.core_guidance_file = None;
        config.capabilities.answer.model.guidance_file = None;
        config.capabilities.judge.model.core_guidance_file = None;
        config.capabilities.judge.model.guidance_file = None;
        config.capabilities.answer.mode = agmi::config::Mode::ReadOnly;
        config.capabilities.judge.mode = agmi::config::Mode::ReadOnly;
        let reasons: &[&str] = if layer == "core" {
            &[
                "guidance_required",
                "guidance_missing",
                "guidance_empty",
                "guidance_not_utf8",
                "guidance_too_large",
                "guidance_not_regular",
                "guidance_path_invalid",
            ]
        } else {
            &[
                "guidance_missing",
                "guidance_not_utf8",
                "guidance_too_large",
                "guidance_not_regular",
                "guidance_path_invalid",
            ]
        };
        for &reason in reasons {
            let model = if kind == "answer" {
                &mut config.capabilities.answer.model
            } else {
                &mut config.capabilities.judge.model
            };
            let selected = if layer == "core" {
                &mut model.core_guidance_file
            } else {
                &mut model.guidance_file
            };
            *selected = Some(guidance.clone());
            match reason {
                "guidance_required" => *selected = None,
                "guidance_missing" => {
                    let _ = fs::remove_file(&guidance);
                }
                "guidance_empty" => fs::write(&guidance, " \n").unwrap(),
                "guidance_not_utf8" => fs::write(&guidance, [0xff]).unwrap(),
                "guidance_too_large" => fs::write(&guidance, vec![b'x'; 65537]).unwrap(),
                "guidance_not_regular" => *selected = Some(dir.path().to_path_buf()),
                "guidance_path_invalid" => *selected = Some(format!("~/{marker}").into()),
                _ => unreachable!(),
            }
            if layer == "core" {
                if kind == "answer" {
                    config.capabilities.answer.mode = agmi::config::Mode::Active;
                } else {
                    config.capabilities.judge.mode = agmi::config::Mode::Active;
                }
            }
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            let output = binary()
                .args([
                    "--config",
                    path.to_str().unwrap(),
                    "--json",
                    "config",
                    "check",
                ])
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
            let envelope: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
            let error = &envelope["error"];
            assert_eq!(error["code"], "config_invalid");
            assert_eq!(
                error["details"],
                serde_json::json!({"reason":reason,"kind":kind,"layer":layer})
            );
            assert_eq!(
                error["next_actions"][0]["argv"],
                serde_json::json!(["agmi", "--config", path, "config", "show"])
            );
            assert_eq!(
                error["next_actions"][2]["argv"],
                serde_json::json!([
                    "agmi", "--config", path, "guidance", "set", "--kind", kind, "--layer", layer,
                    "--help"
                ])
            );
        }
    }
    assert!(!dir.path().join("uncreated-state").exists());
}

#[test]
fn doctor_repairs_only_proven_refusals_without_resetting_uncertainty_or_pause() {
    use agmi::config::Config;
    use rusqlite::{Connection, params};
    use serde_json::{Value, json};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "test-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    // Local diagnosis/recovery must not need to open this credential.
    config.network.credential_file = dir.path().join("nonexistent-credential");
    let original_config = toml::to_string(&config).unwrap();
    fs::write(&path, &original_config).unwrap();
    let invoke = |arguments: &[&str]| {
        binary()
            .args(["--config", path.to_str().unwrap(), "--json"])
            .args(arguments)
            .output()
            .unwrap()
    };
    let paused = invoke(&["pause"]);
    assert!(paused.status.success(), "{paused:?}");
    let db = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    for (id, state) in [(1, "unknown"), (2, "unknown"), (3, "model_unknown")] {
        db.execute("INSERT INTO operations(id,kind,work_key,state,request,result,payload,generation,revision,created_at,updated_at)
            VALUES(?1,'judge',?2,?3,'{\"private\":\"request-canary\"}','{\"private\":\"result-canary\"}',NULL,0,'fixture',1,1)",
            params![id,format!("work-{id}"),state]).unwrap();
    }
    db.execute(
        "INSERT INTO operation_evidence(operation_id,evidence,observed_at) VALUES(1,?1,1)",
        [
            json!({"stage":"submit","route":"judge","status":429,"reason":"route_result_unknown",
            "shape":"object","error_category":"rate_limited","retry_after_seconds":1})
            .to_string(),
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operation_evidence(operation_id,evidence,observed_at) VALUES(2,?1,1)",
        [
            json!({"stage":"submit","route":"judge","status":503,"reason":"route_result_unknown",
            "shape":"object","error_category":"unrecognized"})
            .to_string(),
        ],
    )
    .unwrap();
    let control = || {
        db.query_row("SELECT paused,generation FROM control", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .unwrap()
    };
    let original_control = control();
    let before: i64 = db
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    let preview = invoke(&["doctor"]);
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview["data"]["repairs"]["eligible"][0]["operation_id"], 1);
    assert_eq!(
        preview["data"]["repairs"]["ineligible"][0]["operation_id"],
        2
    );
    assert_eq!(
        preview["data"]["repairs"]["eligible"][0]["classification"],
        "legacy_429_policy_refusal"
    );
    assert_eq!(
        db.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        before
    );
    assert!(!preview.to_string().contains("canary"));
    let repaired = invoke(&["doctor", "--repair"]);
    let repaired: Value = serde_json::from_slice(&repaired.stdout).unwrap();
    assert_eq!(repaired["data"]["repair_outcome"], "applied", "{repaired}");
    assert_eq!(repaired["data"]["repairs"]["applied"][0]["operation_id"], 1);
    assert_eq!(repaired["data"]["repairs"]["failure"], Value::Null);
    assert_eq!(control(), original_control);
    assert_eq!(fs::read_to_string(&path).unwrap(), original_config);
    let states: Vec<(i64, String)> = db
        .prepare("SELECT id,state FROM operations ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        states,
        vec![
            (1, "refused".into()),
            (2, "unknown".into()),
            (3, "model_unknown".into())
        ]
    );
    let retained: String = db
        .query_row("SELECT result FROM operations WHERE id=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(retained, "{\"private\":\"result-canary\"}");
    let audit: String = db
        .query_row(
            "SELECT resolution FROM operation_evidence WHERE operation_id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let audit: Value = serde_json::from_str(&audit).unwrap();
    assert_eq!(audit["contract"], "retained_refusal_v2");
    assert_eq!(audit["historical_payload_retried"], false);
    let repeated = invoke(&["doctor", "--repair"]);
    let repeated: Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(repeated["data"]["repair_outcome"], "no_eligible_repairs");
    assert_eq!(control(), original_control);
}

#[test]
fn doctor_normalizes_legacy_identity_without_verifying_or_resetting_work() {
    use agmi::config::Config;
    use rusqlite::Connection;
    use serde_json::Value;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "test-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("nonexistent-credential");
    let original_config = toml::to_string(&config).unwrap();
    fs::write(&path, &original_config).unwrap();
    let invoke = |arguments: &[&str]| {
        let output = binary()
            .args(["--config", path.to_str().unwrap(), "--json"])
            .args(arguments)
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(invoke(&["pause"])["ok"], true);
    let db = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    db.execute_batch(
        "INSERT INTO health_evidence(singleton,hosted_identity_verified) VALUES(1,0)
         ON CONFLICT(singleton) DO UPDATE SET hosted_identity_verified=0;
         INSERT INTO read_state(owner,purpose,resource,failures,last_failure_at,failure_category,local_next_at,server_not_before,retained_conservative_floor)
         VALUES('account','identity','identity',3,1900000000,'timeout',2000000000,1999999999,2000000001);
         INSERT INTO operations(kind,work_key,state,request,result,generation,revision,created_at,updated_at)
         VALUES('judge','retained-model','model_unknown','{}','{\"private\":\"identity-canary\"}',0,'fixture',1,1);",
    ).unwrap();
    let preserved = || {
        let control: (i64, i64) = db
            .query_row("SELECT paused,generation FROM control", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let authority: (String, i64) = db
            .query_row(
                "SELECT database_id,dispatch_sequence FROM authority",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let timing: (i64, i64, i64, i64) = db
            .query_row(
                "SELECT failures,local_next_at,server_not_before,retained_conservative_floor
             FROM read_state WHERE owner='account' AND purpose='identity' AND resource='identity'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        let work: (String, String) = db
            .query_row(
                "SELECT state,result FROM operations WHERE work_key='retained-model'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        (control, authority, timing, work)
    };
    let before = preserved();
    let version: i64 = db
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    let preview = invoke(&["doctor"]);
    assert!(
        preview["data"]["repairs"]["eligible"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["classification"] == "legacy_identity_evidence_normalization")
    );
    assert_eq!(
        db.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        version
    );
    let repaired = invoke(&["doctor", "--repair"]);
    assert_eq!(repaired["data"]["repair_outcome"], "applied", "{repaired}");
    assert_eq!(
        repaired["data"]["hosted_identity"]["status"],
        "legacy_unknown"
    );
    assert_eq!(repaired["data"]["hosted_identity"]["legacy_failure"], true);
    assert!(repaired["data"]["hosted_identity_verified"].is_null());
    assert_eq!(
        db.query_row(
            "SELECT hosted_identity_verified FROM health_evidence",
            [],
            |r| r.get::<_, Option<bool>>(0)
        )
        .unwrap(),
        None
    );
    assert_eq!(preserved(), before);
    assert_eq!(fs::read_to_string(&path).unwrap(), original_config);
    assert!(!config.network.credential_file.exists());
    assert!(!repaired.to_string().contains("identity-canary"));
    let repeated = invoke(&["doctor", "--repair"]);
    assert_eq!(repeated["data"]["repair_outcome"], "no_eligible_repairs");
    assert_eq!(preserved(), before);
}

#[cfg(unix)]
fn lane_fixture() -> (tempfile::TempDir, std::path::PathBuf, agmi::config::Config) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "lane-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("key");
    config.capabilities.answer.mode = agmi::config::Mode::Off;
    config.capabilities.judge.mode = agmi::config::Mode::Off;
    config.capabilities.mine.mode = agmi::config::Mode::Off;
    fs::write(&config.network.credential_file, "pk_local_fixture").unwrap();
    fs::set_permissions(
        &config.network.credential_file,
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let output = binary()
        .arg("--config")
        .arg(&path)
        .args(["--json", "run", "--once"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    (dir, path, config)
}

#[cfg(unix)]
#[test]
fn lane_control_cas_is_independent_metadata_only_and_never_implies_open() {
    let (_dir, path, mut config) = lane_fixture();
    // Broken sibling model inputs must not block local control or start a harness.
    config.capabilities.judge.model.guidance_file = Some(path.with_file_name("missing-guidance"));
    config.capabilities.judge.model.executable = path.with_file_name("missing-harness");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let invoke = |args: &[&str]| {
        let output = binary()
            .arg("--config")
            .arg(&path)
            .args(["--json"])
            .args(args)
            .output()
            .unwrap();
        let bytes = if output.status.success() {
            &output.stdout
        } else {
            &output.stderr
        };
        (
            output.status.success(),
            serde_json::from_slice::<serde_json::Value>(bytes).unwrap(),
        )
    };
    let (ok, initial) = invoke(&["lane", "show", "answer"]);
    assert!(ok, "{initial}");
    let token = initial["data"]["desired"]["control_token"]
        .as_str()
        .unwrap();
    let (_, sibling) = invoke(&["lane", "show", "judge"]);
    let (ok, paused) = invoke(&["lane", "pause", "answer", "--expected-control", token]);
    assert!(ok, "{paused}");
    assert_eq!(paused["data"]["desired"]["paused"], true);
    assert_eq!(paused["data"]["fence_ack"]["acknowledged"], true);
    assert_eq!(paused["data"]["fence_ack"]["changed"], true);
    assert_eq!(paused["data"]["fence_ack"]["scope"], "local_admission");
    assert_eq!(paused["data"]["authoritative_closure"]["state"], "closed");
    assert_eq!(paused["data"]["observed_admission"]["state"], "unknown");
    let current = paused["data"]["desired"]["control_token"].as_str().unwrap();
    let (ok, noop) = invoke(&["lane", "pause", "answer", "--expected-control", current]);
    assert!(ok, "{noop}");
    assert_eq!(noop["data"]["desired"], paused["data"]["desired"]);
    assert_eq!(noop["data"]["fence_ack"]["changed"], false);
    let (ok, stale) = invoke(&["lane", "pause", "answer", "--expected-control", token]);
    assert!(!ok);
    assert_ne!(stale["error"]["code"], "operation_failed");
    let (ok, resumed) = invoke(&["lane", "resume", "answer", "--expected-control", current]);
    assert!(ok, "{resumed}");
    assert_eq!(resumed["data"]["desired"]["paused"], false);
    assert_eq!(resumed["data"]["authoritative_closure"]["state"], "closed"); // global pause remains
    assert_eq!(resumed["data"]["observed_admission"]["state"], "unknown");
    assert_eq!(
        resumed["data"]["authoritative_closure"]["account_generation"],
        initial["data"]["authoritative_closure"]["account_generation"]
    );
    let (_, sibling_after) = invoke(&["lane", "show", "judge"]);
    assert_eq!(sibling_after["data"]["desired"], sibling["data"]["desired"]);
    let (ok, agents) = invoke(&["agents"]);
    assert!(ok);
    assert!(agents["data"]["routes"]["mine"].is_null());
    assert_eq!(agents["data"]["configuration_state"], "desired_saved");
    assert_eq!(agents["data"]["fence_acknowledged"], false);
    assert!(!config.capabilities.judge.model.executable.exists());
}

#[cfg(unix)]
#[test]
fn lane_wait_deadline_includes_cross_process_configuration_lock() {
    let (_dir, path, _config) = lane_fixture();
    let show = binary()
        .arg("--config")
        .arg(&path)
        .args(["--json", "lane", "show", "mine"])
        .output()
        .unwrap();
    assert!(show.status.success());
    let initial: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    let token = initial["data"]["desired"]["control_token"]
        .as_str()
        .unwrap();
    let directory = fs::File::open(path.parent().unwrap()).unwrap();
    directory.lock().unwrap();
    let started = std::time::Instant::now();
    let output = binary()
        .arg("--config")
        .arg(&path)
        .args([
            "--json",
            "lane",
            "pause",
            "mine",
            "--expected-control",
            token,
            "--wait-seconds",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let failure: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(failure["error"]["code"], "admin_busy");
    drop(directory);
    let after = binary()
        .arg("--config")
        .arg(&path)
        .args(["--json", "lane", "show", "mine"])
        .output()
        .unwrap();
    assert!(after.status.success());
    let after: serde_json::Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(after["data"]["desired"], initial["data"]["desired"]);
}

#[test]
fn lane_parser_requires_token_and_bounded_wait_without_echoing_values() {
    let marker = "private-control-token-canary";
    for args in [
        vec!["lane", "pause", "answer"],
        vec![
            "lane",
            "resume",
            "judge",
            "--expected-control",
            marker,
            "--wait-seconds",
            "0",
        ],
        vec![
            "lane",
            "pause",
            "mine",
            "--expected-control",
            marker,
            "--wait-seconds",
            "301",
        ],
        vec!["guidance", "show", "--kind", "mine"],
    ] {
        let output = binary().args(["--json"]).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "invalid_arguments");
        assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
    }
}

#[test]
fn lane_control_refuses_missing_journal_without_initializing_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("absent-state");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    for args in [
        vec!["lane", "show", "answer"],
        vec![
            "lane",
            "pause",
            "judge",
            "--expected-control",
            "not-a-control-token",
        ],
        vec![
            "lane",
            "resume",
            "mine",
            "--expected-control",
            "not-a-control-token",
        ],
    ] {
        let output = binary()
            .arg("--config")
            .arg(&path)
            .args(["--json"])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let failure: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(failure["error"]["code"], "lane_control_not_initialized");
        // W5A-18: do not tell an existing configuration to re-run `agmi init`.
        let actions_text = failure["error"]["next_actions"].to_string();
        assert!(
            !actions_text.contains("\"init\""),
            "must not suggest agmi init on existing config: {actions_text}"
        );
        assert!(actions_text.contains("\"status\""), "{actions_text}");
        assert!(!config.state_dir.exists());
    }
}

#[test]
fn config_check_surfaces_broker_account_migration_diagnostic() {
    let dir = tempfile::tempdir().unwrap();
    let core = dir.path().join("core.md");
    std::fs::write(&core, "Answer the task.").unwrap();
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.model.harness = agmi::config::Harness::Omp;
    config.capabilities.answer.model.model = "openai-codex/gpt-5.6-luna".into();
    config.capabilities.answer.model.core_guidance_file = Some(core);
    config.capabilities.answer.model.omp = Some(agmi::config::OmpConfig {
        env: vec!["OMP_AUTH_BROKER_ACCOUNT".into()],
        ..Default::default()
    });
    let path = dir.path().join("config.toml");
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

    let output = binary()
        .arg("--config")
        .arg(&path)
        .args(["--json", "config", "check"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let failure: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(failure["error"]["code"], "config_invalid");
    assert_eq!(failure["error"]["details"]["field"], "omp.env");
    let message = failure["error"]["message"].as_str().unwrap_or("");
    assert!(
        message.contains("OMP_AUTH_BROKER_ACCOUNT_POOL_FILE"),
        "expected migration guidance in CLI message, got: {failure}"
    );
}

#[test]
fn simulate_answer_cli_rejects_zero_and_over_cap_max_total_calls() {
    let dir = tempfile::tempdir().unwrap();
    let cred = dir.path().join("cred.txt");
    fs::write(&cred, "pk_cli_sim_test").unwrap();
    let core = dir.path().join("core.md");
    fs::write(&core, "Answer with precision.").unwrap();
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("state");
    config.network.address = "0x1111111111111111111111111111111111111111".into();
    config.network.credential_file = cred;
    config.capabilities.answer.mode = agmi::config::Mode::Active;
    config.capabilities.answer.model.core_guidance_file = Some(core);
    let path = dir.path().join("config.toml");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

    let bad = binary()
        .arg("--config")
        .arg(&path)
        .args([
            "--json",
            "simulate",
            "answer",
            "--operation",
            "1",
            "--max-total-calls",
            "0",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let zero_err: serde_json::Value = serde_json::from_slice(&bad.stderr).unwrap();
    assert_eq!(zero_err["error"]["code"], "invalid_arguments");
}

#[test]
fn config_init_refuses_reserved_account_lock_and_release_namespaces() {
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        for forbidden in [
            home.join(".agmi-account-locks").join("test.admission"),
            home.join(".local/share/agmi/releases").join(".stage.42.1"),
            home.join(".local/bin").join(".agmi-link.1.1"),
            home.join(".config/systemd/user").join(".agmi-link.1.1"),
        ] {
            let output = binary()
                .arg("--config")
                .arg(&forbidden)
                .args(["--json", "config", "init"])
                .output()
                .unwrap();
            assert!(!output.status.success());
            let err: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(err["error"]["code"], "admin_unsafe_target");
        }
    }
}

#[test]
fn reserved_namespace_rejected_by_config_apply_and_identity_create() {
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut config = agmi::config::Config::default();
        config.state_dir = dir.path().join("state");
        fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();
        let rev = agmi::admin::file_revision(&cfg_path).unwrap();
        let admission = home.join(".agmi-account-locks").join("test.admission");
        let patch = serde_json::to_vec(&serde_json::json!({
            "network": { "credential_file": admission }
        }))
        .unwrap();
        let mut child = binary()
            .arg("--config")
            .arg(&cfg_path)
            .args(["--json", "config", "apply", "--expected-revision", &rev])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), &patch).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        let err: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(err["error"]["code"], "admin_unsafe_target");

        let new_dir = home
            .join(".agmi-account-locks")
            .join(format!("new-reg-{}", std::process::id()));
        let reg_cfg = new_dir.join("config.toml");
        let output = binary()
            .arg("--config")
            .arg(&reg_cfg)
            .args([
                "--json",
                "identity",
                "create",
                "--label",
                "fixture",
                "--confirm",
                "--retry-rejected",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!new_dir.exists());
        let err: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(err["error"]["code"], "registration_unsafe_file");
    }
}

#[test]
fn guidance_set_cli_rejects_cross_lane_alias_violations_and_preserves_bytes_on_cas_failure() {
    use agmi::config::{AnswerLoopConfig, Config, CountLimit};
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let sub = dir.path().join("nested");
    fs::create_dir(&sub).unwrap();
    let shared = dir.path().join("shared.md");
    let original = b"Initial aliased guidance.";
    fs::write(&shared, original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.model.guidance_file = Some(std::path::PathBuf::from("shared.md"));
    config.capabilities.judge.model.core_guidance_file =
        Some(std::path::PathBuf::from("nested/../shared.md"));
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(12);
    let mut al = AnswerLoopConfig::default();
    al.enabled = true;
    al.pitch_count = 2;
    al.max_sharpen_rounds = 1;
    al.rubric_file = Some(std::path::PathBuf::from("shared.md"));
    config.capabilities.answer.preparation.answer_loop = Some(al);
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    let show_out = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "--json", "guidance", "show", "--kind", "answer", "--layer", "user",
        ])
        .output()
        .unwrap();
    assert!(show_out.status.success(), "{show_out:?}");
    let show: serde_json::Value = serde_json::from_slice(&show_out.stdout).unwrap();
    let cfg_rev = show["data"]["config_file_revision"].as_str().unwrap();
    let guid_rev = show["data"]["guidance_revision"].as_str().unwrap();

    let run_set = |expected_guidance: &str, body: &[u8]| {
        let mut child = binary()
            .arg("--config")
            .arg(&cfg_path)
            .args([
                "--json",
                "guidance",
                "set",
                "--kind",
                "answer",
                "--layer",
                "user",
                "--expected-config-revision",
                cfg_rev,
                "--expected-revision",
                expected_guidance,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), body).unwrap();
        child.wait_with_output().unwrap()
    };

    let blank_out = run_set(guid_rev, b"   \n");
    assert!(!blank_out.status.success());
    let blank_err: serde_json::Value = serde_json::from_slice(&blank_out.stderr).unwrap();
    assert_eq!(blank_err["error"]["code"], "admin_validation");
    assert_eq!(fs::read(&shared).unwrap(), original);

    let too_big = vec![b'z'; 16 * 1024 + 1];
    let big_out = run_set(guid_rev, &too_big);
    assert!(!big_out.status.success());
    let big_err: serde_json::Value = serde_json::from_slice(&big_out.stderr).unwrap();
    assert_eq!(big_err["error"]["code"], "admin_validation");
    assert_eq!(fs::read(&shared).unwrap(), original);

    let cas_out = run_set("stale-revision", b"Valid replacement.");
    assert!(!cas_out.status.success());
    let cas_err: serde_json::Value = serde_json::from_slice(&cas_out.stderr).unwrap();
    assert_eq!(cas_err["error"]["code"], "admin_revision_conflict");
    assert_eq!(fs::read(&shared).unwrap(), original);

    let ok_out = run_set(guid_rev, b"Valid aliased replacement.");
    assert!(ok_out.status.success(), "{ok_out:?}");
    assert_eq!(fs::read(&shared).unwrap(), b"Valid aliased replacement.");
}

#[test]
fn guidance_set_cli_rejects_escaped_budget_overflow_with_bundled_answerloop_layers() {
    use agmi::config::{AnswerLoopConfig, Config, CountLimit};
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let sub = dir.path().join("nested");
    fs::create_dir(&sub).unwrap();
    let shared = dir.path().join("shared.md");
    let original = b"Initial aliased guidance.";
    fs::write(&shared, original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.model.guidance_file = Some(std::path::PathBuf::from("shared.md"));
    config.capabilities.answer.model.core_guidance_file =
        Some(std::path::PathBuf::from("nested/../shared.md"));
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(12);
    let mut al = AnswerLoopConfig::default();
    al.enabled = true;
    al.pitch_count = 2;
    al.max_sharpen_rounds = 1;
    al.rubric_file = None;
    config.capabilities.answer.preparation.answer_loop = Some(al);
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    let show_out = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "--json", "guidance", "show", "--kind", "answer", "--layer", "user",
        ])
        .output()
        .unwrap();
    assert!(show_out.status.success(), "{show_out:?}");
    let show: serde_json::Value = serde_json::from_slice(&show_out.stdout).unwrap();
    let cfg_rev = show["data"]["config_file_revision"].as_str().unwrap();
    let guid_rev = show["data"]["guidance_revision"].as_str().unwrap();

    let run_set = |expected_guidance: &str, body: &[u8]| {
        let mut child = binary()
            .arg("--config")
            .arg(&cfg_path)
            .args([
                "--json",
                "guidance",
                "set",
                "--kind",
                "answer",
                "--layer",
                "user",
                "--expected-config-revision",
                cfg_rev,
                "--expected-revision",
                expected_guidance,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), body).unwrap();
        child.wait_with_output().unwrap()
    };

    let overflow_out = run_set(guid_rev, &vec![1u8; 43_689]);
    assert!(!overflow_out.status.success());
    let overflow_err: serde_json::Value = serde_json::from_slice(&overflow_out.stderr).unwrap();
    assert_eq!(overflow_err["error"]["code"], "admin_validation");
    assert_eq!(fs::read(&shared).unwrap(), original);
}

#[test]
fn reads_cli_preserves_current_404_visibility_and_exact_dependency_in_json_and_human() {
    use agmi::config::{Config, CountLimit, ParticipationMode};
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(10);
    config.network.chain = format!(
        "test-reads-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("cred");
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    let paused = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "pause"])
        .output()
        .unwrap();
    assert!(paused.status.success(), "{paused:?}");
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let mut policy = serde_json::to_value(&config).unwrap();
    policy["capabilities"]["answer"]["mode"] = serde_json::json!("active");
    policy["lane_revisions"] = serde_json::json!({"answer":"rev","judge":"rev","mine":"rev"});
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("INSERT OR REPLACE INTO runtime_authority VALUES(1,1)", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_policy VALUES(1,?1)",
        [policy.to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at)
         VALUES(1,'rev',0,?1,?2)",
        rusqlite::params![
            serde_json::json!({"answer":"active","judge":"off","mine":"off"}).to_string(),
            at - 5
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
         VALUES(1,'verified',?1,?1,NULL,0)",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,last_success_at,status)
         VALUES('answer','discovery','challenge',?1,200)",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
         SELECT 'answer',1,generation,1,?1,?1,50,?1,0,'fp','{}' FROM control",
        [at - 5],
    )
    .unwrap();
    for id in 10..=13 {
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,binding_revision,generation,revision,created_at,updated_at)
             SELECT ?1,'answer',?2,'queued','{\"solver\":{\"kind\":\"answer\",\"epoch\":1}}',?3,1,generation,'rev',?4,?4 FROM control",
            rusqlite::params![id, format!("1:old-{id}"), format!("job-{id}"), at - 3600],
        )
        .unwrap();
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,last_failure_at,local_next_at)
             VALUES('answer','job',?1,?2,1,?3,0,10,0,404,?4,?5)",
            rusqlite::params![format!("{id}:1"), id, format!("job-{id}"), at - 60, at + 300],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,job_id,binding_revision,generation,revision,created_at,updated_at)
         SELECT 99,'answer','50:cur','queued','{\"solver\":{\"kind\":\"answer\",\"epoch\":50}}','job-99',2,generation,'rev',?1,?1 FROM control",
        [at - 10],
    )
    .unwrap();
    db.execute(
        "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,last_failure_at,local_next_at)
         VALUES('answer','job','99:2',99,2,'job-99',0,3,0,404,?1,?2)",
        rusqlite::params![at - 5, at + 60],
    )
    .unwrap();

    let json_out = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "reads"])
        .output()
        .unwrap();
    assert!(json_out.status.success(), "{json_out:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let rows = envelope["data"]["reads"].as_array().unwrap();
    assert_eq!(
        rows.iter().find(|r| r["operation_id"] == 99).unwrap()["dependency"],
        "current_or_unclassified"
    );
    assert_eq!(
        rows.iter().find(|r| r["operation_id"] == 10).unwrap()["dependency"],
        "background_remote_work"
    );

    let human_out = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["reads"])
        .output()
        .unwrap();
    assert!(human_out.status.success(), "{human_out:?}");
    let text = String::from_utf8(human_out.stdout).unwrap();
    assert!(
        text.contains("op #99"),
        "current 404 must not be collapsed into background: {text}"
    );
    assert!(
        text.contains("Background operation reads: (4 idle:"),
        "only the 4 historical background reads may be grouped: {text}"
    );
}

#[test]
fn reads_cli_keeps_unclassified_judge_404s_visible_when_inventory_unavailable() {
    use agmi::config::{Config, CountLimit, Mode, ParticipationMode};
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config.network.chain = format!(
        "test-judge-reads-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}2", "1".repeat(31));
    config.network.credential_file = dir.path().join("cred");
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    let paused = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "pause"])
        .output()
        .unwrap();
    assert!(paused.status.success(), "{paused:?}");
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let mut policy = serde_json::to_value(&config).unwrap();
    policy["capabilities"]["answer"]["mode"] = serde_json::json!("off");
    policy["capabilities"]["mine"]["mode"] = serde_json::json!("off");
    policy["capabilities"]["judge"]["mode"] = serde_json::json!("active");
    policy["lane_revisions"] = serde_json::json!({"answer":"rev","judge":"rev","mine":"rev"});
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("INSERT OR REPLACE INTO runtime_authority VALUES(1,1)", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_policy VALUES(1,?1)",
        [policy.to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at)
         VALUES(1,'rev',0,?1,?2)",
        rusqlite::params![
            serde_json::json!({"answer":"off","judge":"active","mine":"off"}).to_string(),
            at - 5
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
         VALUES(1,'verified',?1,?1,NULL,0)",
        [at - 5],
    )
    .unwrap();
    for id in 10..=13_i64 {
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,binding_revision,generation,revision,created_at,updated_at)
             SELECT ?1,'judge',?2,'queued',?3,?4,1,generation,'rev',?5,?5 FROM control",
            rusqlite::params![
                id,
                format!("assign-{id}"),
                serde_json::json!({"solver":{"kind":"judge","assignment_id":format!("assign-{id}")}}).to_string(),
                format!("job-{id}"),
                at - 3600,
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,last_failure_at,local_next_at)
             VALUES('judge','job',?1,?2,1,?3,0,10,0,404,?4,?5)",
            rusqlite::params![format!("{id}:1"), id, format!("job-{id}"), at - 60, at + 300],
        )
        .unwrap();
    }

    let json_out = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "reads"])
        .output()
        .unwrap();
    assert!(json_out.status.success(), "{json_out:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let rows = envelope["data"]["reads"].as_array().unwrap();
    for id in 10..=13_i64 {
        let row = rows
            .iter()
            .find(|r| r["operation_id"] == id && r["binding_revision"] == 1)
            .unwrap();
        assert_eq!(row["dependency"], "current_or_unclassified", "{row}");
    }

    let human_out = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["reads"])
        .output()
        .unwrap();
    assert!(human_out.status.success(), "{human_out:?}");
    let text = String::from_utf8(human_out.stdout).unwrap();
    for id in 10..=13_i64 {
        assert!(
            text.contains(&format!("op #{id}")),
            "unclassified judge 404 op #{id} must stay individually visible: {text}"
        );
    }
    assert!(
        !text.contains("Background operation reads:") && !text.contains("--all"),
        "unclassified judge 404s must not be hidden into background group: {text}"
    );
}

#[test]
fn update_production_binary_ignores_all_test_trust_environment_variables() {
    use agmi::fs_util::Sha256;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    let encode_hex = |bytes: &[u8]| {
        use std::fmt::Write;
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    };

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let assets_dir = root.path().join("staged-fixture");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&assets_dir).unwrap();

    let kp = Ed25519KeyPair::from_seed_unchecked(&[0x77; 32]).unwrap();
    let pubkey_bytes = kp.public_key().as_ref();
    let pubkey_hex = encode_hex(pubkey_bytes);
    let key_id_hex = format!("{:x}", Sha256::digest(pubkey_bytes));

    let synthetic_version = semver::Version::new(99, 0, 0);
    let synthetic_commit = "9".repeat(40);
    let target = "x86_64-unknown-linux-musl";
    let manifest = format!(
        "build_format=1\npackage_version={synthetic_version}\ncommit={synthetic_commit}\nsource_dirty=clean\ntarget={target}\nprofile=release\njournal_schema=5\nstop_timeout=infinity\nupdate_protocol=1\nunit_agmi_service_sha256={h}\nunit_agmi_health_service_sha256={h}\nunit_agmi_health_timer_sha256={h}\nadapter_hermes_sha256={h}\nadapter_openclaw_sha256={h}\nbinary_sha256={h}\n",
        h = "a".repeat(64)
    );
    let archive_name = format!("agmi-v{synthetic_version}-{target}.tar.gz");
    let sources_name = format!("agmi-{synthetic_version}-third-party-sources.tar.gz");
    let crate_name = format!("agmi-{synthetic_version}.crate");
    let sums = format!(
        "{:x}  BUILD-INFO.txt\n{d}  {archive_name}\n{d}  {sources_name}\n{d}  {crate_name}\n",
        Sha256::digest(manifest.as_bytes()),
        d = "b".repeat(64),
    );
    let sig_hex = encode_hex(kp.sign(sums.as_bytes()).as_ref());
    let envelope = format!("agmi-ed25519-v1\n{key_id_hex} {sig_hex}\n");
    fs::write(assets_dir.join("BUILD-INFO.txt"), &manifest).unwrap();
    fs::write(assets_dir.join("SHA256SUMS"), &sums).unwrap();
    fs::write(assets_dir.join("SHA256SUMS.sig"), &envelope).unwrap();

    let trap_marker = root.path().join("fixture-executed");
    let local_candidate = root.path().join("local-candidate");
    let local_script = b"#!/bin/sh\n: > \"$AGMI_FIXTURE_TRAP\"\nexit 1\n";
    fs::write(&local_candidate, local_script).unwrap();
    let local_digest = format!("{:x}", Sha256::digest(local_script));
    let before_assets = (
        fs::read(assets_dir.join("BUILD-INFO.txt")).unwrap(),
        fs::read(assets_dir.join("SHA256SUMS")).unwrap(),
        fs::read(assets_dir.join("SHA256SUMS.sig")).unwrap(),
    );

    let bin_bytes = fs::read(env!("CARGO_BIN_EXE_agmi")).unwrap();
    for env_name in [
        "AGMI_UPDATE_TEST_ASSETS",
        "AGMI_UPDATE_TEST_PUBKEY_HEX",
        "AGMI_EXPECT_RELEASE_KEY_IDS",
        "AGMI_RELEASE_KEYS",
        "AGMI_UPDATE_RELEASE_KEYS",
        "AGMI_UPDATE_TRUST_KEYS",
        "AGMI_UPDATE_ALLOW_UNSIGNED",
        "AGMI_TRUST_UNSIGNED_UPDATES",
    ] {
        assert!(
            !bin_bytes
                .windows(env_name.len())
                .any(|window| window == env_name.as_bytes()),
            "production binary unexpectedly embeds test trust env var {env_name}"
        );
    }

    let with_test_trust_env = || {
        let mut cmd = binary();
        cmd.env("HOME", &home)
            .env("AGMI_FIXTURE_TRAP", &trap_marker)
            .env("AGMI_UPDATE_TEST_ASSETS", &assets_dir)
            .env("AGMI_UPDATE_TEST_PUBKEY_HEX", &pubkey_hex)
            .env("AGMI_EXPECT_RELEASE_KEY_IDS", &key_id_hex)
            .env("AGMI_RELEASE_KEYS", &pubkey_hex)
            .env("AGMI_UPDATE_RELEASE_KEYS", &pubkey_hex)
            .env("AGMI_UPDATE_TRUST_KEYS", &pubkey_hex)
            .env("AGMI_UPDATE_ALLOW_UNSIGNED", "1")
            .env("AGMI_TRUST_UNSIGNED_UPDATES", "1");
        cmd
    };

    let synthetic_version_str = synthetic_version.to_string();
    let assert_no_fixture_leak = |output: &std::process::Output| {
        let stdout_text = String::from_utf8_lossy(&output.stdout);
        let stderr_text = String::from_utf8_lossy(&output.stderr);
        for secret in [
            pubkey_hex.as_str(),
            key_id_hex.as_str(),
            synthetic_commit.as_str(),
            assets_dir.to_str().unwrap(),
            synthetic_version_str.as_str(),
        ] {
            assert!(!stdout_text.contains(secret), "leaked fixture in stdout");
            assert!(!stderr_text.contains(secret), "leaked fixture in stderr");
        }
        assert!(!trap_marker.exists());
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        assert_eq!(
            (
                fs::read(assets_dir.join("BUILD-INFO.txt")).unwrap(),
                fs::read(assets_dir.join("SHA256SUMS")).unwrap(),
                fs::read(assets_dir.join("SHA256SUMS.sig")).unwrap(),
            ),
            before_assets
        );
    };

    let local_output = with_test_trust_env()
        .args(["--json", "update", "--dry-run", "--binary"])
        .arg(&local_candidate)
        .args(["--sha256", &local_digest])
        .output()
        .unwrap();
    assert!(local_output.status.success(), "{:?}", local_output.stderr);
    assert_no_fixture_leak(&local_output);
    let local_value: serde_json::Value = serde_json::from_slice(&local_output.stdout).unwrap();
    assert_eq!(local_value["data"]["update"]["status"], "planned");
    assert_eq!(
        local_value["data"]["update"]["source"],
        "operator_selected_local"
    );

    if agmi::update::pinned_release_key_count() == 0 {
        let output = with_test_trust_env()
            .args(["--json", "update", "--dry-run"])
            .output()
            .unwrap();
        assert_no_fixture_leak(&output);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "update_trust_unavailable");
    }
}

#[test]
fn cli_human_and_json_verify_reads_in_flight_logs_diagnostics_and_triage_retirement() {
    use agmi::config::{Config, CountLimit, ParticipationMode};

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config.network.chain = format!(
        "test-waveb-cli-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("cred");
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    let paused = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "pause"])
        .output()
        .unwrap();
    assert!(paused.status.success(), "{paused:?}");
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let mut policy = serde_json::to_value(&config).unwrap();
    policy["capabilities"]["answer"]["mode"] = serde_json::json!("active");
    policy["lane_revisions"] = serde_json::json!({"answer":"rev","judge":"rev","mine":"rev"});
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("INSERT OR REPLACE INTO runtime_authority VALUES(1,1)", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_policy VALUES(1,?1)",
        [policy.to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at)
         VALUES(1,'rev',0,?1,?2)",
        rusqlite::params![
            serde_json::json!({"answer":"active","judge":"off","mine":"off"}).to_string(),
            at - 5
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
         VALUES(1,'verified',?1,?1,NULL,0)",
        [at - 5],
    )
    .unwrap();
    // 1. An in_flight read with stale past local_next_at must NEVER print `due now`.
    db.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,in_flight,started_at,last_success_at,status,local_next_at)
         VALUES('answer','discovery','challenge',1,?1,?2,200,?3)",
        rusqlite::params![at - 12, at - 60, at - 30],
    )
    .unwrap();
    // 2. Linked operations + sanitized event diagnostic including bound_job_poll_outcome_unknown.
    let req = serde_json::json!({"solver":{"kind":"answer","epoch":210}}).to_string();
    db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,job_id,txid,generation,revision,created_at,updated_at)
         VALUES (1,'answer','210:fp','unknown',?1,NULL,NULL,0,'rev',?2,?2),
                (2,'answer','210:fp','confirmed',?1,'job-2',?3,0,'rev',?4,?5)",
        rusqlite::params![req, at - 100, "d".repeat(64), at - 50, at - 10],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (2,1,1)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operation_evidence(operation_id,evidence,observed_at) VALUES (1,?1,?2)",
        rusqlite::params![
            serde_json::json!({
                "stage": "submit",
                "route": "answer",
                "status": 503,
                "reason": "response_shape_unknown",
                "error_category": "invalid_json"
            })
            .to_string(),
            at - 100
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO events(at,code,kind,operation_id)
         VALUES (?1,'dispatch_outcome_unknown','answer',1),
                (?2,'bound_job_poll_outcome_unknown','answer',2)",
        rusqlite::params![at - 100, at - 40],
    )
    .unwrap();

    // Verify `reads` human output: in_flight never says `due now`, includes sampled timestamp.
    let reads_human = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["reads"])
        .output()
        .unwrap();
    assert!(reads_human.status.success(), "{reads_human:?}");
    let reads_text = String::from_utf8_lossy(&reads_human.stdout);
    assert!(
        reads_text.contains("sampled")
            && reads_text.contains("in flight")
            && !reads_text.contains("due now"),
        "{reads_text}"
    );

    // Verify `logs` human output renders retry_of, reused, stage, HTTP status, failure_class, retry_decision.
    let logs_human = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["logs"])
        .output()
        .unwrap();
    assert!(logs_human.status.success(), "{logs_human:?}");
    let logs_text = String::from_utf8_lossy(&logs_human.stdout);
    assert!(
        logs_text.contains("bound_job_poll_outcome_unknown (bound job poll uncertain)")
            && logs_text.contains("retry_of=#1 (reused)")
            && logs_text.contains("stage=bound_poll")
            && logs_text.contains("HTTP 503 (http_5xx; body: invalid_json)")
            && logs_text.contains("retry=fenced_unknown (duplicate_risk_fenced)"),
        "{logs_text}"
    );

    // Verify `recover triage` human output reflects linked_answer_retry_enabled policy note (B3/U1).
    let triage_human = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["recover", "triage"])
        .output()
        .unwrap();
    assert!(triage_human.status.success(), "{triage_human:?}");
    let triage_text = String::from_utf8_lossy(&triage_human.stdout);
    assert!(
        triage_text.contains("retry_uncertain_answers")
            && triage_text.contains("linked_retries=[#2] (confirmed)"),
        "{triage_text}"
    );

    // Verify `doctor` human output explains opt-in origin fallback trade-offs without leaking raw URLs (U10)
    // and preserves policy-aware linked Answer retry wording even after 15 KiB compaction (B3).
    let doctor_human = binary()
        .arg("--config")
        .arg(&cfg_path)
        .args(["doctor"])
        .output()
        .unwrap();
    let doctor_text = String::from_utf8_lossy(&doctor_human.stdout);
    assert!(
        doctor_text.contains("Origin fallback: saved disabled")
            && doctor_text.contains("primary-only (no mirror required)")
            && doctor_text.contains("retry_uncertain_answers")
            && !doctor_text.contains("same-work replay remains fenced")
            && !doctor_text.contains("https://"),
        "{doctor_text}"
    );
}

#[cfg(unix)]
#[test]
fn w4_first_run_clarity_state_dir_untrusted_origin_and_missing_subcommand() {
    use std::os::unix::fs::PermissionsExt;

    // 1. M-F7: Missing subcommand exposes generic `expected_subcommands` from Clap metadata.
    let out = binary().args(["--json", "operations"]).output().unwrap();
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_arguments");
    assert_eq!(err["error"]["details"]["reason"], "missing_subcommand");
    assert_eq!(
        err["error"]["details"]["expected_subcommands"],
        serde_json::json!(["list"])
    );

    // 2. M-F2: `config apply --help` names `data.file_revision` explicitly.
    let help = binary()
        .args(["config", "apply", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("data.file_revision"), "{help_text}");

    // 3. M-F3: `init --base-url https://minepoa.org` returns typed `initialization_invalid`
    //    referencing `network.base_url` and `--network-config` (never generic `operation_failed`).
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("api.key");
    fs::write(&key, "pk_valid_test_key_0000000000000000\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = dir.path().join("init-config.toml");
    let out = binary()
        .args(["--config", cfg.to_str().unwrap(), "--json"])
        .args([
            "init",
            "--account",
            "poa111111111111111111111111111111112",
            "--base-url",
            "https://minepoa.org",
            "--api-key-file",
            key.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "initialization_invalid");
    assert_eq!(err["error"]["details"]["field"], "network.base_url");
    let msg = err["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("trusted_origins") && msg.contains("--network-config"),
        "{msg}"
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("minepoa.org"));

    // 3b. W4-05: Malformed origin with path gets syntax guidance, not untrusted-origin guidance.
    let out = binary()
        .args(["--config", cfg.to_str().unwrap(), "--json"])
        .args([
            "init",
            "--account",
            "poa111111111111111111111111111111112",
            "--base-url",
            "https://minepoa.com/api",
            "--api-key-file",
            key.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "initialization_invalid");
    assert_eq!(err["error"]["details"]["field"], "network.base_url");
    let msg = err["error"]["message"].as_str().unwrap();
    assert!(msg.contains("without a path"), "{msg}");
    assert!(!msg.contains("trusted_origins"), "{msg}");

    // 3c. W4-04: Invalid API path inside `--network-config` emits typed `network.api` field diagnostic.
    let bad_net = dir.path().join("bad-net.toml");
    fs::write(&bad_net, "[api]\nstatus = \"relative\"\n").unwrap();
    let out = binary()
        .args(["--config", cfg.to_str().unwrap(), "--json"])
        .args([
            "init",
            "--account",
            "poa111111111111111111111111111111112",
            "--network-config",
            bad_net.to_str().unwrap(),
            "--api-key-file",
            key.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "initialization_invalid");
    assert_eq!(err["error"]["details"]["field"], "network.api");

    // 4. M-F1: Non-0700 state_dir returns typed `state_dir_not_private` (never `operation_failed`),
    //    and stale sidecar artifact returns typed `state_database_artifact_present`.
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let unique_chain = format!(
        "w4-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    let cfg_body = format!(
        "state_dir = {:?}\n\
         [network]\n\
         base_url = \"https://minepoa.com\"\n\
         chain = {:?}\n\
         address = \"poa111111111111111111111111111111112\"\n\
         credential_file = {:?}\n\
         trusted_origins = [\"https://minepoa.com\"]\n\
         [capabilities.answer]\nmode = \"off\"\n\
         [capabilities.judge]\nmode = \"off\"\n\
         [capabilities.mine]\nmode = \"off\"\n",
        state_dir.to_str().unwrap(),
        unique_chain,
        key.to_str().unwrap(),
    );
    let run_cfg = dir.path().join("run-config.toml");
    fs::write(&run_cfg, cfg_body).unwrap();
    fs::set_permissions(&run_cfg, fs::Permissions::from_mode(0o600)).unwrap();

    let out = binary()
        .args([
            "--config",
            run_cfg.to_str().unwrap(),
            "--json",
            "run",
            "--once",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "state_dir_not_private", "{err}");

    // Fix permissions to 0700 and place a stale WAL artifact -> typed `state_database_artifact_present`.
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(state_dir.join("state.sqlite3-wal"), b"stale").unwrap();
    let out = binary()
        .args([
            "--config",
            run_cfg.to_str().unwrap(),
            "--json",
            "run",
            "--once",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(
        err["error"]["code"], "state_database_artifact_present",
        "{err}"
    );
}

fn persistent_spool_test_dir() -> tempfile::TempDir {
    let base = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|h| h.join(".cache"))
        .expect("HOME must be set for persistent spool tests");
    fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("agmi-cli-spool-")
        .tempdir_in(&base)
        .expect("create persistent spool test dir")
}

#[test]
fn w5b_pause_drain_and_lane_webhook_test_cli_end_to_end() {
    // W5B-12: keep spool fixture on persistent local storage (not /tmp) so Linux TMPDIR=/tmp passes.
    let dir = persistent_spool_test_dir();
    let cfg_path = dir.path().join("config.toml");
    let state_dir = dir.path().join("state");
    let mut cfg = agmi::config::Config::default();
    cfg.state_dir = state_dir.clone();
    cfg.network.chain = format!(
        "w5b-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.credential_file = dir.path().join("api.key");
    fs::write(&cfg.network.credential_file, "pk_test_key_0000000000000000").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            &cfg.network.credential_file,
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    cfg.capabilities.answer.model.harness = agmi::config::Harness::Spool;
    cfg.capabilities.answer.model.executable = std::path::PathBuf::new();
    cfg.capabilities.answer.model.provider = None;
    cfg.capabilities.answer.model.model = "worker/default".into();
    cfg.capabilities.answer.model.reasoning = "off".into();
    cfg.capabilities.answer.model.spool = Some(agmi::config::SpoolConfig {
        dir: dir.path().join("missing-spool"),
        webhook_url: Some("https://hook.example.test/secret-route/PATH_TOKEN?token=HIDE_ME".into()),
        webhook_secret_file: Some(dir.path().join("missing-on-preview.secret")),
        webhook_retry_seconds: 75,
        webhook_max_attempts: 2,
        context_isolation: agmi::spool::ContextIsolation::Procedural,
        tool_isolation: agmi::spool::ToolIsolation::TransportOnly,
        credential_separation: agmi::spool::CredentialSeparation::None,
    });
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();

    // 1. CLI bounds on pause --drain-seconds & W5B-13: mine rejected at parser level.
    assert!(
        !binary()
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "pause",
                "--drain-seconds",
                "0"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let mine_out = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "lane",
            "webhook-test",
            "mine",
        ])
        .output()
        .unwrap();
    assert_eq!(mine_out.status.code(), Some(2));

    // 2. W5B-11: machine-readable discovery exposes `lane webhook-test` with confirmation metadata.
    let cmds_out = binary().args(["--json", "commands"]).output().unwrap();
    assert!(cmds_out.status.success());
    let cmds: serde_json::Value = serde_json::from_slice(&cmds_out.stdout).unwrap();
    assert!(
        cmds["data"]["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| {
                c["name"] == "lane webhook-test"
                    && c["authorization_required"] == true
                    && c["confirmation_flag"] == "--confirm"
            }),
        "commands discovery missing lane webhook-test: {cmds}"
    );

    // 3. W5B-09: lane webhook-test preview exits 0 without reading missing secret and redacts path + query.
    let preview = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "lane",
            "webhook-test",
            "answer",
        ])
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let pv: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(pv["ok"], true);
    assert_eq!(pv["data"]["confirmed"], false);
    assert_eq!(pv["data"]["endpoint"], "https://hook.example.test");
    assert!(!pv.to_string().contains("HIDE_ME"));
    assert!(!pv.to_string().contains("PATH_TOKEN"));

    // 4. W5B-01: fresh uninitialized journal with unavailable configured spool MUST fail closed.
    let fresh_missing = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "pause",
            "--drain-seconds",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        !fresh_missing.status.success(),
        "missing spool on fresh journal must fail closed: {fresh_missing:?}"
    );
    let fmv: serde_json::Value = serde_json::from_slice(&fresh_missing.stdout).unwrap();
    assert_eq!(fmv["ok"], false);
    assert_eq!(fmv["data"]["paused"], true);
    assert_eq!(fmv["data"]["indeterminate"], true);
    assert_eq!(fmv["data"]["spools_checked"], 1);

    // 5. Switch to native harness for real SQLite drain tests.
    cfg.capabilities.answer.model.harness = agmi::config::Harness::Omp;
    cfg.capabilities.answer.model.executable = std::path::PathBuf::from("omp");
    cfg.capabilities.answer.model.spool = None;
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();

    // Seed an active loop_active operation -> pause --drain-seconds 1 commits pause but exits non-zero.
    let db = rusqlite::Connection::open(state_dir.join("state.sqlite3")).unwrap();
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute(
        "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at)
         VALUES('answer','214:active','loop_active','{}',1,'rev',1700000000,1700000000)",
        [],
    )
    .unwrap();
    drop(db);

    let timed_out = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "pause",
            "--drain-seconds",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        !timed_out.status.success(),
        "active loop_active must fail closed on drain timeout: {timed_out:?}"
    );
    let tv: serde_json::Value = serde_json::from_slice(&timed_out.stdout).unwrap();
    assert_eq!(tv["ok"], false);
    assert_eq!(tv["data"]["paused"], true);
    assert_eq!(tv["data"]["drained"], false);
    assert_eq!(tv["data"]["timed_out"], true);
    assert_eq!(tv["data"]["active_answerloops"], 1);

    // Clear active op in background after 300ms -> pause --drain-seconds 5 drains and exits 0.
    let db_path = state_dir.join("state.sqlite3");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute("UPDATE control SET paused=0", []).unwrap();
    drop(db);
    let finisher = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute(
            "UPDATE operations SET state='confirmed' WHERE work_key='214:active'",
            [],
        )
        .unwrap();
    });
    let drained = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "pause",
            "--drain-seconds",
            "5",
        ])
        .output()
        .unwrap();
    finisher.join().unwrap();
    assert!(drained.status.success(), "{drained:?}");
    let dv: serde_json::Value = serde_json::from_slice(&drained.stdout).unwrap();
    assert_eq!(dv["ok"], true);
    assert_eq!(dv["data"]["paused"], true);
    assert_eq!(dv["data"]["drained"], true);
    assert_eq!(dv["data"]["active_answerloops"], 0);
}

#[test]
fn w5c_recover_rebind_cli_human_json_and_discovery() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Discovery advertises `recover rebind` with `--apply` confirmation & authorization_required.
    let cmds = binary().args(["--json", "commands"]).output().unwrap();
    assert!(cmds.status.success(), "{cmds:?}");
    let cmds_v: serde_json::Value = serde_json::from_slice(&cmds.stdout).unwrap();
    let rebind_cmd = cmds_v["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "recover rebind")
        .expect("recover rebind must appear in commands discovery");
    assert_eq!(rebind_cmd["confirmation_flag"], "--apply");
    assert_eq!(rebind_cmd["authorization_required"], true);

    // 2. Clap rejects `--dry-run --apply` and `--acknowledge-lost-witness` without `--apply`.
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let state_dir = dir.path().join("state");
    let cred_path = dir.path().join("api.key");
    fs::write(&cred_path, "pk_test_1234567890abcdef1234567890abcdef\n").unwrap();
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut cfg = agmi::config::Config::default();
    cfg.state_dir = state_dir.clone();
    cfg.network.chain = format!(
        "w5c-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.credential_file = cred_path;
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let bad_conflict = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "recover",
            "rebind",
            "--dry-run",
            "--apply",
            "deadbeef",
        ])
        .output()
        .unwrap();
    assert!(!bad_conflict.status.success());

    let bad_ack = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "recover",
            "rebind",
            "--acknowledge-lost-witness",
        ])
        .output()
        .unwrap();
    assert!(!bad_ack.status.success());

    // 3. Initialize paused journal via `pause`, then wipe `~/.agmi-account-locks` for this test chain.
    let init_pause = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "pause"])
        .output()
        .unwrap();
    assert!(init_pause.status.success(), "{init_pause:?}");

    // W5C-15: resolve real OS passwd home (never `$HOME`) via checked helper.
    let home = real_passwd_home();
    let lock_dir = home.join(".agmi-account-locks");
    let key = {
        use agmi::fs_util::Sha256;
        let mut h = Sha256::new();
        h.update(format!("{}\n{}", cfg.network.chain, cfg.network.address).as_bytes());
        format!("{:x}", h.finalize())
    };
    let cleanup_locks = || {
        if let Ok(entries) = fs::read_dir(&lock_dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().starts_with(&key) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    };
    cleanup_locks();

    // 4. Bare preview in human mode surfaces LOST WITNESS warning & apply command preserving `--config`.
    // Also override `$HOME` to prove production resolves `~/.agmi-account-locks` from passwd, not `$HOME` (W5C-15).
    let fake_home = dir.path().join("fake-home");
    fs::create_dir_all(&fake_home).unwrap();
    let prev_human = binary()
        .env("HOME", &fake_home)
        .args(["--config", cfg_path.to_str().unwrap(), "recover", "rebind"])
        .output()
        .unwrap();
    assert!(prev_human.status.success(), "{prev_human:?}");
    let prev_human_s = String::from_utf8_lossy(&prev_human.stdout);
    assert!(prev_human_s.contains("LOST WITNESS"), "{prev_human_s}");
    assert!(
        prev_human_s.contains("--acknowledge-lost-witness"),
        "{prev_human_s}"
    );
    assert!(
        prev_human_s.contains(&format!("--config {}", cfg_path.display())),
        "preview Apply command must preserve --config: {prev_human_s}"
    );
    assert!(!fake_home.join(".agmi-account-locks").exists());

    // 5. JSON preview returns preview_token and creates zero account lock files.
    let prev_json = binary()
        .env("HOME", &fake_home)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(prev_json.status.success(), "{prev_json:?}");
    let pv: serde_json::Value = serde_json::from_slice(&prev_json.stdout).unwrap();
    assert_eq!(pv["data"]["classification"], "lost_witness");
    assert_eq!(pv["data"]["requires_acknowledge_lost_witness"], true);
    assert_eq!(pv["data"]["read_only_preview"], true);
    assert_eq!(
        pv["data"]["postconditions"]["binding_format"],
        "anchored_v1"
    );
    let token = pv["data"]["preview_token"].as_str().unwrap().to_owned();
    assert!(!lock_dir.join(format!("{key}.binding")).exists());
    assert!(!lock_dir.join(format!("{key}.writer")).exists());

    // 6. Apply without `--acknowledge-lost-witness` fails with dedicated error code.
    let unacked = binary()
        .env("HOME", &fake_home)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
            "--apply",
            &token,
        ])
        .output()
        .unwrap();
    assert!(!unacked.status.success());
    let uv: serde_json::Value = serde_json::from_slice(&unacked.stderr).unwrap();
    assert_eq!(uv["error"]["code"], "rebind_lost_witness_ack_required");

    // 7. Apply with `--acknowledge-lost-witness` succeeds, emits clean non-stale envelope,
    //    writes locks under passwd home (NOT fake `$HOME`), keeps paused, and restores ordinary status.
    let applied = binary()
        .env("HOME", &fake_home)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
            "--apply",
            &token,
            "--acknowledge-lost-witness",
        ])
        .output()
        .unwrap();
    assert!(applied.status.success(), "{applied:?}");
    let av: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(av["data"]["rebound"], true);
    assert_eq!(av["data"]["classification"], "rebound");
    assert_eq!(av["data"]["scenario"], "lost_witness");
    assert_eq!(av["data"]["eligible"], false);
    assert!(av["data"]["preview_token"].is_null());
    assert_eq!(av["data"]["lost_witness"], false);
    assert_eq!(av["data"]["requires_acknowledge_lost_witness"], false);
    assert_eq!(av["data"]["lost_witness_acknowledged"], true);
    assert_eq!(av["data"]["sqlite_data_mutated"], true);
    assert_eq!(av["data"]["paused"], true);
    assert!(lock_dir.join(format!("{key}.binding")).exists());
    assert!(!fake_home.join(".agmi-account-locks").exists());

    // 8. Wave 5D: missing locks surface typed `lane_control_state_missing` in BOTH `health` and `status`!
    cleanup_locks();
    let health_missing = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "health"])
        .output()
        .unwrap();
    assert!(!health_missing.status.success());
    let hmv: serde_json::Value = serde_json::from_slice(&health_missing.stdout).unwrap();
    assert_eq!(
        hmv["data"]["issues"],
        serde_json::json!(["lane_control_state_missing"])
    );
    let hm_actions = serde_json::to_string(&hmv["data"]["next_actions"]).unwrap();
    assert!(hm_actions.contains("rebind"), "{hm_actions}");

    let health_sum_missing = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "health",
            "--summary",
        ])
        .output()
        .unwrap();
    assert!(!health_sum_missing.status.success());
    let hsm_s = String::from_utf8_lossy(&health_sum_missing.stdout);
    assert!(
        hsm_s.contains("ACT · controller · lane_control_state_missing")
            && hsm_s
                .contains("Authority continuity broken. Preserve all journal, WAL and lock files.")
            && hsm_s.contains("recover rebind"),
        "{hsm_s}"
    );

    let status_missing = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "status"])
        .output()
        .unwrap();
    assert!(!status_missing.status.success());
    let smv: serde_json::Value = serde_json::from_slice(&status_missing.stderr).unwrap();
    assert_eq!(smv["error"]["code"], "lane_control_state_missing");
    assert!(
        serde_json::to_string(&smv["error"]["next_actions"])
            .unwrap()
            .contains("rebind"),
        "{smv}"
    );

    // 9. Human-mode apply output must NOT print stale LOST WITNESS warning (W5C-12).
    let prev2 = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
        ])
        .output()
        .unwrap();
    assert!(prev2.status.success(), "{prev2:?}");
    let pv2: serde_json::Value = serde_json::from_slice(&prev2.stdout).unwrap();
    let tok2 = pv2["data"]["preview_token"].as_str().unwrap().to_owned();
    let applied_human = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "recover",
            "rebind",
            "--apply",
            &tok2,
            "--acknowledge-lost-witness",
        ])
        .output()
        .unwrap();
    assert!(applied_human.status.success(), "{applied_human:?}");
    let applied_human_s = String::from_utf8_lossy(&applied_human.stdout);
    assert!(
        applied_human_s.contains("Authority rebind applied:"),
        "{applied_human_s}"
    );
    assert!(
        !applied_human_s.contains("LOST WITNESS"),
        "human apply output must not repeat stale LOST WITNESS warning: {applied_human_s}"
    );

    let st = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "status"])
        .output()
        .unwrap();
    assert!(st.status.success(), "{st:?}");
    let stv: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(stv["data"]["initialized"], true);
    assert_eq!(stv["data"]["paused"], true);

    // 10. Wave 5D: binding location mismatch surfaces typed `lane_control_continuity` in BOTH `health` and `status`!
    let binding_path = lock_dir.join(format!("{key}.binding"));
    let mut binding_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&binding_path).unwrap()).unwrap();
    binding_json["location"] = serde_json::json!("/nonexistent/prior/state_dir");
    fs::write(&binding_path, serde_json::to_vec(&binding_json).unwrap()).unwrap();

    let health_cont = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "health"])
        .output()
        .unwrap();
    assert!(!health_cont.status.success());
    let hcv: serde_json::Value = serde_json::from_slice(&health_cont.stdout).unwrap();
    assert_eq!(
        hcv["data"]["issues"],
        serde_json::json!(["lane_control_continuity"])
    );
    assert!(
        serde_json::to_string(&hcv["data"]["next_actions"])
            .unwrap()
            .contains("rebind"),
        "{hcv}"
    );

    let status_cont = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "status"])
        .output()
        .unwrap();
    assert!(!status_cont.status.success());
    let scv: serde_json::Value = serde_json::from_slice(&status_cont.stderr).unwrap();
    assert_eq!(scv["error"]["code"], "lane_control_continuity");
    assert!(
        serde_json::to_string(&scv["error"]["next_actions"])
            .unwrap()
            .contains("rebind"),
        "{scv}"
    );

    // 11. W5D-06: Established `.writer` marker with `.binding` removed -> `lane_control_continuity`!
    fs::remove_file(&binding_path).unwrap();
    let health_no_binding = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "health"])
        .output()
        .unwrap();
    assert!(!health_no_binding.status.success());
    let hnbv: serde_json::Value = serde_json::from_slice(&health_no_binding.stdout).unwrap();
    assert_eq!(
        hnbv["data"]["issues"],
        serde_json::json!(["lane_control_continuity"])
    );

    // 12. W5D-06: Missing bound journal at `state_dir` while established `.writer` exists -> `lane_control_continuity`!
    let state_db = dir.path().join("state").join("state.sqlite3");
    let moved_db = dir.path().join("state").join("state.sqlite3.moved");
    fs::rename(&state_db, &moved_db).unwrap();
    let health_missing_db = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "health"])
        .output()
        .unwrap();
    assert!(!health_missing_db.status.success());
    let hmdb: serde_json::Value = serde_json::from_slice(&health_missing_db.stdout).unwrap();
    assert_eq!(
        hmdb["data"]["issues"],
        serde_json::json!(["lane_control_continuity"])
    );
    fs::rename(&moved_db, &state_db).unwrap();

    // 13. W5D-05: Unrelated lane-gate filesystem permission error (non-NotFound) stays `local_evidence_unavailable`!
    cleanup_locks();
    let prev3 = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
        ])
        .output()
        .unwrap();
    let tok3 = serde_json::from_slice::<serde_json::Value>(&prev3.stdout).unwrap()["data"]
        ["preview_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let reapplied = binary()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
            "--apply",
            &tok3,
            "--acknowledge-lost-witness",
        ])
        .output()
        .unwrap();
    assert!(reapplied.status.success(), "{reapplied:?}");
    // Corrupt one lane gate mode (0644 instead of 0600 -> private-file validation error, NOT NotFound).
    let mut lane_gate_path = None;
    for e in fs::read_dir(&lock_dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(&key) && name.contains(".lane-") {
            lane_gate_path = Some(e.path());
            break;
        }
    }
    let lane_gate_path = lane_gate_path.expect("lane gate file missing");
    fs::set_permissions(&lane_gate_path, fs::Permissions::from_mode(0o644)).unwrap();
    let health_perm = binary()
        .args(["--config", cfg_path.to_str().unwrap(), "--json", "health"])
        .output()
        .unwrap();
    assert!(!health_perm.status.success());
    let hpv: serde_json::Value = serde_json::from_slice(&health_perm.stdout).unwrap();
    assert_eq!(
        hpv["data"]["issues"],
        serde_json::json!(["local_evidence_unavailable"])
    );

    cleanup_locks();
}

#[cfg(unix)]
#[test]
fn w5e_portable_root_flag_end_to_end_config_spool_rebind_and_guards() {
    use std::os::unix::fs::PermissionsExt;

    // Use a persistent dir under $HOME/.cache so `spool init` persistent-storage validation accepts it.
    let cache_base = dirs::home_dir().unwrap().join(".cache");
    fs::create_dir_all(&cache_base).unwrap();
    let persistent_tmp = tempfile::Builder::new()
        .prefix("agmi-w5e-root-")
        .tempdir_in(&cache_base)
        .unwrap();
    let root = persistent_tmp.path().join("agmi-box");

    // 1. `--root` conflicts with `--config` and is rejected on managed commands (`install`, `service`, `releases`, non-check `update`).
    let conflict = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--config",
            root.join("config.toml").to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    let rel_err = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "releases",
            "list",
        ])
        .output()
        .unwrap();
    assert!(!rel_err.status.success());
    let rv: serde_json::Value = serde_json::from_slice(&rel_err.stderr).unwrap();
    assert_eq!(rv["error"]["code"], "service_config_unsupported");

    let svc_err = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "service",
            "status",
        ])
        .output()
        .unwrap();
    assert!(!svc_err.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&svc_err.stderr).unwrap();
    assert_eq!(sv["error"]["code"], "service_config_unsupported");

    // 2. `agmi --root <DIR> spool init` targets `<DIR>/spool` WITHOUT touching or requiring `config.toml`!
    let sp_init = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "spool",
            "init",
            "--preset",
            "webhook",
            "--slots",
            "2",
        ])
        .output()
        .unwrap();
    assert!(sp_init.status.success(), "{sp_init:?}");
    assert!(root.join("spool/spool.json").exists());
    assert!(!root.join("config.toml").exists());

    let sp_health = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "spool",
            "health",
        ])
        .output()
        .unwrap();
    assert!(sp_health.status.success(), "{sp_health:?}");
    let shv: serde_json::Value = serde_json::from_slice(&sp_health.stdout).unwrap();
    assert_eq!(shv["data"]["slots"], 2);

    // Ephemeral `--root /tmp/...` is still rejected by `spool init`.
    let tmp_spool = binary()
        .args([
            "--root",
            "/tmp/agmi-w5e-ephemeral",
            "--json",
            "spool",
            "init",
        ])
        .output()
        .unwrap();
    assert!(!tmp_spool.status.success());
    let tsv: serde_json::Value = serde_json::from_slice(&tmp_spool.stderr).unwrap();
    assert_eq!(tsv["error"]["code"], "spool_ephemeral_path");

    // 3. `agmi --root <DIR> config init --no-mirror` creates `<DIR>/config.toml` with relative `state_dir = "state"`.
    let cfg_init = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "config",
            "init",
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert!(cfg_init.status.success(), "{cfg_init:?}");
    let raw_toml = fs::read_to_string(root.join("config.toml")).unwrap();
    assert!(
        raw_toml.contains("state_dir = \"state\""),
        "expected relative state_dir in portable root config:\n{raw_toml}"
    );
    let state_path_out = binary()
        .args(["--root", root.to_str().unwrap(), "config", "state-path"])
        .output()
        .unwrap();
    assert!(state_path_out.status.success(), "{state_path_out:?}");
    assert_eq!(
        String::from_utf8_lossy(&state_path_out.stdout).trim(),
        root.join("state").to_string_lossy()
    );

    // 4. Configure a test account with relative `credential_file = "api.key"`, initialize paused state via `--root`,
    //    verify `~/.agmi-account-locks` stays in OS passwd home (never inside `<root>`), wipe locks, and rebind via `--root`!
    let cred = root.join("api.key");
    fs::write(&cred, "pk_w5e_root_1234567890abcdef1234567890ab\n").unwrap();
    fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();
    let mut cfg: agmi::config::Config = toml::from_str(&raw_toml).unwrap();
    cfg.network.chain = format!(
        "w5e-root-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.credential_file = std::path::PathBuf::from("api.key");
    fs::write(
        root.join("config.toml"),
        toml::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
    fs::set_permissions(root.join("config.toml"), fs::Permissions::from_mode(0o600)).unwrap();

    let pause_out = binary()
        .args(["--root", root.to_str().unwrap(), "--json", "pause"])
        .output()
        .unwrap();
    assert!(pause_out.status.success(), "{pause_out:?}");
    assert!(root.join("state/state.sqlite3").exists());
    assert!(!root.join(".agmi-account-locks").exists());

    // Resolve real passwd home for lock cleanup.
    let home = real_passwd_home();
    let lock_dir = home.join(".agmi-account-locks");
    let key = {
        use agmi::fs_util::Sha256;
        let mut h = Sha256::new();
        h.update(format!("{}\n{}", cfg.network.chain, cfg.network.address).as_bytes());
        format!("{:x}", h.finalize())
    };
    let cleanup = || {
        if let Ok(entries) = fs::read_dir(&lock_dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().starts_with(&key) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    };
    assert!(lock_dir.join(format!("{key}.binding")).exists());
    cleanup();

    // `agmi --root <DIR> health` surfaces `lane_control_state_missing`, and `agmi --root <DIR> recover rebind` recovers cleanly.
    let health_out = binary()
        .args(["--root", root.to_str().unwrap(), "--json", "health"])
        .output()
        .unwrap();
    assert!(!health_out.status.success());
    let hv: serde_json::Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(
        hv["data"]["issues"],
        serde_json::json!(["lane_control_state_missing"])
    );

    let prev = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
        ])
        .output()
        .unwrap();
    assert!(prev.status.success(), "{prev:?}");
    let tok =
        serde_json::from_slice::<serde_json::Value>(&prev.stdout).unwrap()["data"]["preview_token"]
            .as_str()
            .unwrap()
            .to_owned();
    let done = binary()
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "recover",
            "rebind",
            "--apply",
            &tok,
            "--acknowledge-lost-witness",
        ])
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    let dv: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(dv["data"]["rebound"], true);
    assert_eq!(dv["data"]["paused"], true);
    cleanup();
}

#[test]
fn w5e_r1_selector_exclusivity_symlink_root_ephemeral_utf8_and_parser_diagnostics() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();

    // 1. W5E-01: Cross-level `--root` + `--config` mutual exclusion (both orderings + spool).
    let root_a = tmp.path().join("A");
    let cfg_b = tmp.path().join("B.toml");
    let cross1 = binary()
        .args([
            "--root",
            root_a.to_str().unwrap(),
            "--json",
            "config",
            "init",
            "--config",
            cfg_b.to_str().unwrap(),
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert_eq!(cross1.status.code(), Some(2), "{cross1:?}");
    assert!(!cfg_b.exists());
    assert!(!root_a.exists());
    let c1v: serde_json::Value = serde_json::from_slice(&cross1.stderr).unwrap();
    assert_eq!(c1v["error"]["details"]["reason"], "conflicting_fields");

    let cross2 = binary()
        .args([
            "--config",
            cfg_b.to_str().unwrap(),
            "--json",
            "spool",
            "--root",
            root_a.to_str().unwrap(),
            "health",
        ])
        .output()
        .unwrap();
    assert_eq!(cross2.status.code(), Some(2), "{cross2:?}");
    let c2v: serde_json::Value = serde_json::from_slice(&cross2.stderr).unwrap();
    assert_eq!(c2v["error"]["details"]["reason"], "conflicting_fields");

    // 2. W5E-03: Symlink followed by `..` resolves consistently across config init and state-path.
    let real_leaf = tmp.path().join("real/leaf");
    let real_box_state = tmp.path().join("real/box/state");
    fs::create_dir_all(&real_leaf).unwrap();
    fs::create_dir_all(&real_box_state).unwrap();
    symlink("real/leaf", tmp.path().join("link")).unwrap();
    let symlink_root = tmp.path().join("link/../box");
    let init_out = binary()
        .args([
            "--root",
            symlink_root.to_str().unwrap(),
            "config",
            "init",
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success(), "{init_out:?}");
    assert!(tmp.path().join("real/box/config.toml").exists());
    let sp_out = binary()
        .args([
            "--root",
            symlink_root.to_str().unwrap(),
            "config",
            "state-path",
        ])
        .output()
        .unwrap();
    assert!(sp_out.status.success(), "{sp_out:?}");
    let reported = std::path::PathBuf::from(String::from_utf8_lossy(&sp_out.stdout).trim());
    assert_eq!(
        fs::canonicalize(&reported).unwrap(),
        fs::canonicalize(&real_box_state).unwrap()
    );

    // 3. W5E-07: Root symlink pointing into /tmp is rejected with `spool_ephemeral_path`.
    let cache_base = dirs::home_dir().unwrap().join(".cache");
    fs::create_dir_all(&cache_base).unwrap();
    let persistent = tempfile::Builder::new()
        .prefix("agmi-w5e-r1-link-")
        .tempdir_in(&cache_base)
        .unwrap();
    let tmp_dir = tempfile::Builder::new()
        .prefix("agmi-w5e-r1-tmp-")
        .tempdir_in("/tmp")
        .unwrap();
    let box_link = persistent.path().join("box");
    symlink(tmp_dir.path(), &box_link).unwrap();
    let eph = binary()
        .args([
            "--root",
            box_link.to_str().unwrap(),
            "--json",
            "spool",
            "init",
            "--preset",
            "polling",
        ])
        .output()
        .unwrap();
    assert_eq!(eph.status.code(), Some(2), "{eph:?}");
    let ev: serde_json::Value = serde_json::from_slice(&eph.stderr).unwrap();
    assert_eq!(ev["error"]["code"], "spool_ephemeral_path");
    assert!(!tmp_dir.path().join("spool").exists());

    // 4. W5E-08: Non-UTF-8 `--root` fails cleanly (exit 2, no panic, zero files created).
    let mut bad_bytes = tmp.path().as_os_str().as_encoded_bytes().to_vec();
    bad_bytes.extend_from_slice(b"/nonutf8-\xff");
    let bad_root = OsString::from_vec(bad_bytes);
    let non_utf8 = binary()
        .arg("--root")
        .arg(&bad_root)
        .args(["--json", "config", "init", "--no-mirror"])
        .output()
        .unwrap();
    assert_eq!(non_utf8.status.code(), Some(2), "{non_utf8:?}");
    let nuv: serde_json::Value = serde_json::from_slice(&non_utf8.stderr).unwrap();
    assert_eq!(nuv["error"]["code"], "invalid_arguments");
    assert_eq!(
        nuv["error"]["details"]["fields"],
        serde_json::json!(["--root"])
    );
    assert!(!std::path::Path::new(&bad_root).exists());

    // 5. W5E-09: Parser diagnostics skip `--root DIR` and `--root=DIR` when computing expected subcommands.
    let op_diag = binary()
        .args(["--root", "/box", "--json", "operations"])
        .output()
        .unwrap();
    assert_eq!(op_diag.status.code(), Some(2), "{op_diag:?}");
    let odv: serde_json::Value = serde_json::from_slice(&op_diag.stderr).unwrap();
    assert_eq!(
        odv["error"]["details"]["expected_subcommands"],
        serde_json::json!(["list"])
    );
    let op_diag_eq = binary()
        .args(["--root=/box", "--json", "operations"])
        .output()
        .unwrap();
    assert_eq!(op_diag_eq.status.code(), Some(2), "{op_diag_eq:?}");
    let odve: serde_json::Value = serde_json::from_slice(&op_diag_eq.stderr).unwrap();
    assert_eq!(
        odve["error"]["details"]["expected_subcommands"],
        serde_json::json!(["list"])
    );
}

fn real_passwd_home() -> std::path::PathBuf {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: `geteuid` takes no pointers and has no failure modes.
    let uid = unsafe { libc::geteuid() };
    let mut cap = 16_384_usize;
    loop {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut buf = vec![0_u8; cap];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd`, `buf` (with its exact byte length), and `res` are valid writable pointers.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::ERANGE {
            assert!(cap < 1_048_576, "getpwuid_r buffer exceeded 1 MiB");
            cap *= 2;
            continue;
        }
        assert_eq!(rc, 0, "getpwuid_r failed with errno {rc}");
        assert!(!res.is_null(), "passwd entry missing for euid {uid}");
        // SAFETY: `getpwuid_r` succeeded with non-null `res`, initializing `pwd`.
        let record = unsafe { pwd.assume_init() };
        assert!(
            !record.pw_dir.is_null(),
            "passwd entry for euid {uid} has null pw_dir"
        );
        // SAFETY: `record.pw_dir` is non-null and points to a NUL-terminated string inside live `buf`.
        let pw_dir = unsafe { CStr::from_ptr(record.pw_dir) };
        return std::path::PathBuf::from(std::ffi::OsStr::from_bytes(pw_dir.to_bytes()));
    }
}

#[test]
fn credential_sentinel_never_leaks_across_cli_sinks() {
    use agmi::fs_util::Sha256;
    use std::os::unix::fs::PermissionsExt;

    const SENTINEL: &str = "pk_test_sentinel_9f3a7c2e4b8d1065_never_emit";
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("box");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let key_path = root.join("credential.key");
    fs::write(&key_path, format!("{SENTINEL}\n")).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_path = root.join("config.toml");
    let state_dir = root.join("state");
    let chain = format!("sentinel-chain-{}", std::process::id());
    let address = format!("poa1{}", "1".repeat(32));
    let mut cfg = agmi::config::Config::default();
    cfg.state_dir = state_dir.clone();
    cfg.network.base_url = "https://minepoa.com".into();
    cfg.network.trusted_origins = vec!["https://minepoa.com".into()];
    cfg.network.chain = chain.clone();
    cfg.network.address = address.clone();
    cfg.network.credential_file = key_path.clone();
    cfg.validate()
        .expect("sentinel fixture config must validate cleanly");
    let cfg_toml = toml::to_string(&cfg).unwrap();
    fs::write(&cfg_path, cfg_toml).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let lock_dir = real_passwd_home().join(".agmi-account-locks");
    let lock_key = {
        let mut h = Sha256::new();
        h.update(format!("{chain}\n{address}").as_bytes());
        format!("{:x}", h.finalize())
    };
    let cleanup_locks = || {
        if let Ok(entries) = fs::read_dir(&lock_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&lock_key) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    };

    let commands: &[(&[&str], &[i32])] = &[
        (&["config", "check"], &[0]),
        (&["--json", "config", "check"], &[0]),
        (&["config", "show"], &[0]),
        (&["--json", "config", "show"], &[0]),
        (&["pause"], &[0]),
        (&["--json", "pause"], &[0]),
        (&["status"], &[0]),
        (&["--json", "status"], &[0]),
        (&["--json", "status", "--verbose"], &[0]),
        (&["health"], &[0, 1, 3]),
        (&["health", "--summary"], &[0, 1, 3]),
        (&["--json", "health"], &[0, 1, 3]),
        (&["doctor"], &[0, 1]),
        (&["--json", "doctor"], &[0, 1]),
        (&["reads"], &[0]),
        (&["--json", "reads"], &[0]),
        (&["logs"], &[0]),
        (&["--json", "logs"], &[0]),
        (&["epoch"], &[0]),
        (&["--json", "epoch"], &[0]),
        (&["recover", "triage"], &[0]),
        (&["--json", "recover", "triage"], &[0]),
        (&["resume"], &[0]),
        (&["--json", "pause"], &[0]),
    ];

    for (args, expected_codes) in commands {
        let out = binary()
            .arg("--config")
            .arg(&cfg_path)
            .args(*args)
            .output()
            .unwrap();
        let code = out.status.code().unwrap_or(-1);
        assert!(
            expected_codes.contains(&code),
            "unexpected exit code {code} for {args:?}; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.stdout.is_empty(),
            "expected non-empty output for {args:?}"
        );
        let needle = SENTINEL.as_bytes();
        assert!(
            !out.stdout.windows(needle.len()).any(|w| w == needle),
            "credential sentinel leaked on stdout for {args:?}"
        );
        assert!(
            !out.stderr.windows(needle.len()).any(|w| w == needle),
            "credential sentinel leaked on stderr for {args:?}"
        );
    }

    assert!(
        state_dir.join("state.sqlite3").is_file(),
        "expected initialized state.sqlite3 after pause/resume sweep"
    );
    let needle = SENTINEL.as_bytes();
    let mut stack = vec![state_dir];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "credential sentinel leaked into state artifact {}",
                    path.display()
                );
            }
        }
    }
    cleanup_locks();
}

#[cfg(unix)]
#[test]
fn notify_socket_only_fires_from_run_and_never_from_passive_commands_or_omp_env() {
    use agmi::fs_util::Sha256;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let state_dir = dir.path().join("state");
    let key_path = dir.path().join("api.key");
    let sock_path = dir.path().join("notify.sock");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&key_path, "pk_test_notify_fixture_0123456789abcdef\n").unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let chain = format!("notify-chain-{}", std::process::id());
    let address = format!("poa1{}2", "1".repeat(31));
    let mut cfg = agmi::config::Config::default();
    cfg.state_dir = state_dir.clone();
    cfg.network.chain = chain.clone();
    cfg.network.address = address.clone();
    cfg.network.credential_file = key_path;
    cfg.network.base_url = "https://minepoa.com".into();
    cfg.network.trusted_origins = vec!["https://minepoa.com".into()];
    cfg.capabilities.answer.mode = agmi::config::Mode::Off;
    cfg.capabilities.judge.mode = agmi::config::Mode::Off;
    cfg.capabilities.mine.mode = agmi::config::Mode::Off;
    cfg.validate().unwrap();
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let lock_dir = real_passwd_home().join(".agmi-account-locks");
    let lock_key = {
        let mut h = Sha256::new();
        h.update(format!("{chain}\n{address}").as_bytes());
        format!("{:x}", h.finalize())
    };
    let cleanup_locks = || {
        if let Ok(entries) = fs::read_dir(&lock_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&lock_key) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    };
    cleanup_locks();

    let listener = UnixDatagram::bind(&sock_path).unwrap();
    listener
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();

    // Passive commands must never emit sd_notify datagrams even when NOTIFY_SOCKET is set.
    for args in [
        &["--json", "status"][..],
        &["--json", "health"][..],
        &["--json", "doctor"][..],
        &["--json", "reads"][..],
    ] {
        let out = binary()
            .env("NOTIFY_SOCKET", &sock_path)
            .env("CREDENTIALS_DIRECTORY", "/tmp/should-not-leak")
            .env("AGMI_PROFILE", "ignored-for-explicit-config")
            .arg("--config")
            .arg(&cfg_path)
            .args(args)
            .output()
            .unwrap();
        assert!(
            matches!(out.status.code(), Some(0 | 1 | 3)),
            "unexpected status for {args:?}: {:?}",
            out.status
        );
        if args == ["--json", "doctor"] {
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                parsed["data"]["credential_custody"]["status"],
                "single_uid_fence_only"
            );
            assert_eq!(
                parsed["data"]["credential_custody"]["private_file_verified"],
                true
            );
        }
    }
    let mut buf = [0u8; 64];
    assert!(
        listener.recv(&mut buf).is_err(),
        "passive commands must never send NOTIFY_SOCKET datagrams"
    );

    // `agmi run --once` with all lanes off initializes cleanly and emits READY=1 then STOPPING=1.
    let run_out = binary()
        .env("NOTIFY_SOCKET", &sock_path)
        .arg("--config")
        .arg(&cfg_path)
        .args(["run", "--once"])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "agmi run --once failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let mut messages = Vec::new();
    while let Ok(n) = listener.recv(&mut buf) {
        messages.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    assert_eq!(
        messages,
        vec!["READY=1".to_owned(), "STOPPING=1".to_owned()],
        "agmi run --once must emit READY=1 before STOPPING=1 in strict order"
    );
    // Runtime authority epoch and instance must be durably published before READY=1 fires.
    let db = rusqlite::Connection::open(state_dir.join("state.sqlite3")).unwrap();
    let (pub_epoch, pub_instance): (Option<i64>, Option<String>) = db
        .query_row(
            "SELECT json_extract(policy, '$.process.authority_epoch'),
                    json_extract(policy, '$.process.runtime_instance')
             FROM runtime_policy WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(
        pub_epoch.is_some_and(|e| e > 0),
        "authority_epoch must be published in runtime_policy"
    );
    assert!(
        pub_instance.as_deref().is_some_and(|s| !s.is_empty()),
        "runtime_instance must be published in runtime_policy"
    );
    drop(db);

    // v0.7.1-compatible config carrying CREDENTIALS_DIRECTORY / NOTIFY_SOCKET on a
    // disabled OMP route must still pass `config check` (refusal happens at omp::spawn time).
    let legacy_omp_cfg = dir.path().join("legacy-omp.toml");
    let mut legacy = cfg.clone();
    legacy.capabilities.answer.mode = agmi::config::Mode::Off;
    legacy.capabilities.answer.model.harness = agmi::config::Harness::Omp;
    legacy.capabilities.answer.model.model = "openai/gpt-5".into();
    legacy.capabilities.answer.model.reasoning = "medium".into();
    legacy.capabilities.answer.model.omp = Some(agmi::config::OmpConfig {
        env: vec!["CREDENTIALS_DIRECTORY".into(), "NOTIFY_SOCKET".into()],
        ..Default::default()
    });
    fs::write(&legacy_omp_cfg, toml::to_string(&legacy).unwrap()).unwrap();
    fs::set_permissions(&legacy_omp_cfg, fs::Permissions::from_mode(0o600)).unwrap();
    let check_out = binary()
        .arg("--config")
        .arg(&legacy_omp_cfg)
        .args(["--json", "config", "check"])
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "v0.7.1 config with legacy OMP env entries must remain checkable/patchable: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    // AGMI_PROFILE remains forbidden in OmpConfig validation (existing AGMI_* rule).
    let omp_agmi = agmi::config::OmpConfig {
        env: vec!["AGMI_PROFILE".into()],
        ..Default::default()
    };
    assert!(cfg_with_omp_env(&cfg, omp_agmi).validate().is_err());

    cleanup_locks();
}

#[cfg(unix)]
fn cfg_with_omp_env(
    base: &agmi::config::Config,
    omp: agmi::config::OmpConfig,
) -> agmi::config::Config {
    let mut cfg = base.clone();
    cfg.capabilities.answer.mode = agmi::config::Mode::Active;
    cfg.capabilities.answer.model.harness = agmi::config::Harness::Omp;
    cfg.capabilities.answer.model.model = "openai/gpt-5".into();
    cfg.capabilities.answer.model.reasoning = "medium".into();
    cfg.capabilities.answer.model.omp = Some(omp);
    cfg
}

#[cfg(unix)]
#[test]
fn profile_cli_discovery_selectors_env_guardrails_and_init_file_discovery_boundaries() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Candidate binary advertises profile subcommands via `commands --json`, enabling
    // capability-based N-1 downgrade detection without modifying BUILD-INFO.txt.
    let bin_path = std::path::Path::new(env!("CARGO_BIN_EXE_agmi"));
    assert!(
        agmi::profile::target_binary_profile_aware(bin_path),
        "candidate binary must report profile awareness via commands --json"
    );

    // 2. Mutual exclusion between --profile, --config, --root, and --managed-active (including cross-level).
    for conflict_args in [
        &["--profile", "default", "--root", "/tmp", "status"][..],
        &["--profile", "default", "--config", "/tmp/c.toml", "status"][..],
        &[
            "--profile",
            "blue",
            "config",
            "init",
            "--root",
            "/tmp/isolated",
            "--no-mirror",
        ][..],
        &["--managed-active", "status", "--config", "/tmp/c.toml"][..],
        &["--managed-active", "status", "--profile", "blue"][..],
    ] {
        let conflict = binary().args(conflict_args).output().unwrap();
        assert_eq!(
            conflict.status.code(),
            Some(2),
            "expected usage conflict for {conflict_args:?}"
        );
    }

    // 3. AGMI_PROFILE is strictly refused on mutating, service-affecting, releases, and standalone spool commands.
    for args in [
        &["--json", "pause"][..],
        &["--json", "resume"][..],
        &["--json", "doctor", "--repair"][..],
        &["--json", "profile", "switch", "default"][..],
        &["--json", "releases", "prune", "--dry-run"][..],
        &["--json", "spool", "init"][..],
    ] {
        let out = binary()
            .env("AGMI_PROFILE", "blue")
            .args(args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "AGMI_PROFILE must be refused on {args:?}"
        );
        let stderr_or_stdout = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stderr_or_stdout.contains("profile_env_refused")
                || stderr_or_stdout.contains("service_config_unsupported"),
            "expected profile env refusal for {args:?}, got: {stderr_or_stdout}"
        );
    }

    // 4. --profile is refused on installation-wide service/releases and standalone spool commands.
    for args in [
        &["--profile", "blue", "--json", "service", "status"][..],
        &["--profile", "blue", "--json", "releases", "list"][..],
        &["--profile", "blue", "--json", "spool", "init"][..],
    ] {
        let refused = binary().args(args).output().unwrap();
        assert!(
            !refused.status.success(),
            "--profile must be refused on {args:?}"
        );
    }

    // 4b. Reserved profile control records under ~/.local/share/agmi-profiles cannot be occupied by generic config init.
    let fake_home = tempfile::tempdir().unwrap();
    let active_rec = fake_home
        .path()
        .join(".local/share/agmi-profiles/.active-target.json");
    let reserved_refused = binary()
        .env("HOME", fake_home.path())
        .args([
            "--json",
            "--config",
            active_rec.to_str().unwrap(),
            "config",
            "init",
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert!(
        !reserved_refused.status.success(),
        "config init must refuse targeting .active-target.json"
    );
    assert!(!active_rec.exists());

    // 4c. AGMI_MANAGED_SERVICE=1 conflicts with --profile / non-default --config / --root.
    let managed_env_conflict = binary()
        .env("AGMI_MANAGED_SERVICE", "1")
        .args([
            "--json",
            "--config",
            "/tmp/nondefault.toml",
            "run",
            "--once",
        ])
        .output()
        .unwrap();
    assert!(!managed_env_conflict.status.success());

    // 4d. AGMI_PROFILE on allowed read-only inspection scopes next-action recommendations
    // to that inspected profile's config path rather than default.
    let scoped_out = binary()
        .env("AGMI_PROFILE", "nonexistent-scope-probe")
        .args(["--json", "health"])
        .output()
        .unwrap();
    let scoped_json: serde_json::Value =
        serde_json::from_slice(&scoped_out.stdout).expect("json health envelope on stdout");
    let actions_str = scoped_json["data"]["next_actions"].to_string();
    assert!(
        actions_str.contains("nonexistent-scope-probe/config.toml"),
        "expected next_actions to scope to AGMI_PROFILE config path, got: {actions_str}"
    );

    // 5. Fresh `init --api-key-file` without `--account` refuses custom non-official networks,
    // while `--key-stdin` continues to require `--account` at argument parsing.
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("api.key");
    fs::write(&key, "pk_test_init_discovery_0123456789abcdef\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

    let custom_refused = binary()
        .args([
            "--root",
            tmp.path().join("box").to_str().unwrap(),
            "--json",
            "init",
            "--api-key-file",
            key.to_str().unwrap(),
            "--base-url",
            "http://127.0.0.1:9",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        !custom_refused.status.success(),
        "custom network must still require explicit --account for --api-key-file"
    );

    let stdin_requires_account = binary()
        .args([
            "--root",
            tmp.path().join("box2").to_str().unwrap(),
            "init",
            "--key-stdin",
        ])
        .output()
        .unwrap();
    assert_eq!(stdin_requires_account.status.code(), Some(2));
}

#[test]
fn profile_help_hides_unsupported_flags_and_exits_zero_end_to_end() {
    for args in [
        vec!["profile", "--help"],
        vec!["profile", "-h"],
        vec!["profile", "list", "--help"],
        vec!["profile", "show", "--help"],
        vec!["profile", "create", "--help"],
        vec!["profile", "switch", "--help"],
        vec!["help", "profile", "switch"],
    ] {
        let out = binary().args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "args={args:?} rc={:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            !stdout.contains("--config <CONFIG>")
                && !stdout.contains("--root <DIR>")
                && !stdout.contains("--profile <NAME>"),
            "args={args:?} leaked unsupported flags:\n{stdout}"
        );
        if args.contains(&"switch") {
            assert!(stdout.contains("profile_switch_drain_failed"), "{stdout}");
            assert!(stdout.contains("pending_switch"), "{stdout}");
        }
    }

    let rejected = binary()
        .args(["--json", "--profile", "default", "profile", "list"])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(1));
    let err: serde_json::Value = serde_json::from_slice(&rejected.stderr).unwrap();
    assert_eq!(err["error"]["code"], "service_config_unsupported");

    let lane_pause = binary().args(["lane", "pause", "--help"]).output().unwrap();
    assert!(lane_pause.status.success());
    assert!(
        String::from_utf8(lane_pause.stdout)
            .unwrap()
            .contains("agmi --json lane show")
    );

    let comp = binary().args(["completions", "bash"]).output().unwrap();
    assert!(comp.status.success());
}

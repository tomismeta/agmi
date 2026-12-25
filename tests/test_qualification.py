import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestRollbackDrillAdmission(unittest.TestCase):
    def setUp(self):
        self.mod = load_module("rollback_drill", "tools/rollback-drill.py")

    def make_fake_agmi(
        self,
        root: pathlib.Path,
        name: str,
        version: str,
        commit: str,
        target: str = "x86_64-unknown-linux-musl",
        profile: str = "release",
        dirty: str = "clean",
    ):
        script = root / name
        script.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "if sys.argv[1:3] == ['build-info', '--manifest']:\n"
            f"    print('package_version={version}')\n"
            f"    print('commit={commit}')\n"
            f"    print('target={target}')\n"
            f"    print('profile={profile}')\n"
            f"    print('source_dirty={dirty}')\n"
            "    print('journal_schema=5')\n"
            "    print('update_protocol=1')\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        os.chmod(script, 0o700)
        return script

    def test_rejects_identical_binary(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            b = self.make_fake_agmi(root, "agmi", "0.5.0", "1" * 40)
            sha = self.mod.sha256_file(str(b))
            with self.assertRaises(SystemExit) as ctx:
                self.mod.validate_binaries(str(b), sha, str(b), sha, False)
            self.assertIn("identical SHA-256", str(ctx.exception))

    def test_rejects_reversed_roles_in_explicit_mode(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cand = self.make_fake_agmi(root, "cand", "0.7.1", "b" * 40)
            prior = self.make_fake_agmi(
                root,
                "prior",
                self.mod.PRIOR["package_version"],
                self.mod.PRIOR["commit"],
            )
            csha = self.mod.sha256_file(str(cand))
            psha = self.mod.sha256_file(str(prior))
            with self.assertRaises(SystemExit) as ctx:
                self.mod.validate_binaries(str(cand), csha, str(prior), psha, False)
            self.assertIn(f"pinned prior {self.mod.PRIOR_TAG}", str(ctx.exception))

    def test_rejects_missing_prior_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            p = self.make_fake_agmi(root, "prior", self.mod.PRIOR["package_version"], self.mod.PRIOR["commit"])
            c = self.make_fake_agmi(root, "cand", "0.7.1", "b" * 40)
            old_env = os.environ.pop("AGMI_PRIOR_SHA256", None)
            try:
                with self.assertRaises(SystemExit) as ctx:
                    self.mod.validate_binaries(str(p), None, str(c), None, True)
                self.assertIn("--prior-sha256", str(ctx.exception))
            finally:
                if old_env is not None:
                    os.environ["AGMI_PRIOR_SHA256"] = old_env

    def test_rejects_same_version_and_commit_different_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            p = self.make_fake_agmi(root, "prior", self.mod.PRIOR["package_version"], self.mod.PRIOR["commit"])
            c = self.make_fake_agmi(root, "cand", self.mod.PRIOR["package_version"], self.mod.PRIOR["commit"])
            c.write_text(c.read_text() + "\n")
            os.chmod(c, 0o700)
            psha = self.mod.sha256_file(str(p))
            csha = self.mod.sha256_file(str(c))
            with self.assertRaises(SystemExit) as ctx:
                self.mod.validate_binaries(str(p), psha, str(c), csha, True)
            self.assertIn("identical version and commit", str(ctx.exception))

    def test_rejects_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            p = self.make_fake_agmi(root, "prior", self.mod.PRIOR["package_version"], self.mod.PRIOR["commit"])
            c = self.make_fake_agmi(root, "cand", "0.7.1", "b" * 40)
            with self.assertRaises(SystemExit) as ctx:
                self.mod.validate_binaries(str(p), "0" * 64, str(c), None, True)
            self.assertIn("SHA-256 mismatch", str(ctx.exception))

    def test_relative_candidate_executes_exact_hashed_file_not_path(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            stage = root / "stage"
            decoy_dir = root / "decoy"
            stage.mkdir()
            decoy_dir.mkdir()
            prior = self.make_fake_agmi(stage, "prior", self.mod.PRIOR["package_version"], self.mod.PRIOR["commit"])
            staged = self.make_fake_agmi(stage, "agmi", "0.7.1", "c" * 40)
            self.make_fake_agmi(decoy_dir, "agmi", "9.9.9", "d" * 40)
            psha = self.mod.sha256_file(str(prior))
            csha = self.mod.sha256_file(str(staged))
            env = dict(os.environ)
            env["PATH"] = f"{decoy_dir}:{env.get('PATH', '')}"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/rollback-drill.py"),
                    "--verify-only",
                    "--allow-rehearsal",
                    "--prior",
                    str(prior),
                    "--prior-sha256",
                    psha,
                    "--candidate",
                    "./agmi",
                    "--candidate-sha256",
                    csha,
                ],
                cwd=stage,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            info = json.loads(proc.stdout)
            self.assertEqual(info["cand_manifest"]["package_version"], "0.7.1")
            self.assertEqual(info["cand_manifest"]["commit"], "c" * 40)
            self.assertEqual(os.path.realpath(info["cand_path"]), os.path.realpath(str(staged)))

    def test_refuses_pythonoptimize(self):
        env = dict(os.environ)
        env["PYTHONOPTIMIZE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "tools/rollback-drill.py"), "--prior", "a", "--candidate", "b"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("PYTHONOPTIMIZE", proc.stderr)

    def test_labels_non_musl_debug_as_rehearsal_only_when_allowed(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            p = self.make_fake_agmi(
                root,
                "prior",
                self.mod.PRIOR["package_version"],
                self.mod.PRIOR["commit"],
                target="aarch64-apple-darwin",
                profile="debug",
            )
            c = self.make_fake_agmi(
                root,
                "cand",
                "0.7.1",
                "b" * 40,
                target="aarch64-apple-darwin",
                profile="debug",
            )
            psha = self.mod.sha256_file(str(p))
            csha = self.mod.sha256_file(str(c))
            with self.assertRaises(SystemExit):
                self.mod.validate_binaries(str(p), psha, str(c), csha, False)
            info = self.mod.validate_binaries(str(p), psha, str(c), csha, True)
            self.assertEqual(info["mode"], "rehearsal")


class TestLiveQualifyGates(unittest.TestCase):
    def setUp(self):
        self.mod = load_module("live_qualify", "tools/live-qualify.py")

    def test_route_telemetry_refuses_pooled_30_plus_30(self):
        routes = {
            "hermes:opencode-go/model-a@high": {"executed": 30, "invalid": 0, "unknown": 0},
            "hermes:opencode-go/model-b@high": {"executed": 30, "invalid": 0, "unknown": 0},
        }
        unattr = {"executed": 0, "invalid": 0, "unknown": 0}
        gate, req = self.mod.evaluate_route_telemetry(routes, unattr, 60)
        self.assertEqual(req, 60)
        self.assertEqual(gate, "insufficient_evidence")

    def test_route_telemetry_fails_on_unattributed_observations(self):
        routes = {"hermes:opencode-go/model-a@high": {"executed": 60, "invalid": 0, "unknown": 0}}
        unattr = {"executed": 1, "invalid": 0, "unknown": 0}
        gate, _ = self.mod.evaluate_route_telemetry(routes, unattr, 60)
        self.assertEqual(gate, "fail")

    def test_route_telemetry_passes_single_route_at_60_clean(self):
        routes = {"omp:opencode-go/qwen@high": {"executed": 60, "invalid": 0, "unknown": 0}}
        unattr = {"executed": 0, "invalid": 0, "unknown": 0}
        gate, _ = self.mod.evaluate_route_telemetry(routes, unattr, 60)
        self.assertEqual(gate, "pass")

    def test_rss_limit_rejects_nan_inf_negative_and_above_16(self):
        for bad in (float("nan"), float("inf"), float("-inf"), -1.0, 16.5):
            with self.assertRaises(ValueError):
                self.mod.validate_rss_limit(bad)
        self.assertEqual(self.mod.validate_rss_limit(16.0), 16.0)

    def test_daemon_validation_requires_positive_exe_and_invocation_identity(self):
        bad_before = {
            "pid": 100,
            "invocation_id": None,
            "start_monotonic": None,
            "n_restarts": 0,
            "rss_kib": 16000,
            "exe_matches_candidate": None,
        }
        failures = []
        self.assertFalse(self.mod.validate_daemon_sample(bad_before, "before", failures))
        self.assertTrue(any("executable match" in f for f in failures))
        self.assertTrue(any("invocation_id" in f for f in failures))

    def test_missing_daemon_after_fails_in_managed_mode_and_unassessed_in_unmanaged(self):
        before = {
            "pid": 100,
            "invocation_id": "abc",
            "start_monotonic": "10",
            "n_restarts": 0,
            "rss_kib": 16000,
            "exe_matches_candidate": True,
        }
        failures = []
        gate = self.mod.validate_daemon_brackets(before, None, 16.0, False, failures)
        self.assertEqual(gate, "fail")
        self.assertTrue(any("missing" in f for f in failures))

        unmanaged_failures = []
        ugate = self.mod.validate_daemon_brackets(before, None, 16.0, True, unmanaged_failures)
        self.assertEqual(ugate, "unassessed")
        self.assertEqual(unmanaged_failures, [])

    def test_private_report_rejects_symlink_and_loose_mode(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real = root / "report.json"
            real.write_text(json.dumps({"ok": True}))
            os.chmod(real, 0o644)
            with self.assertRaises(RuntimeError):
                self.mod.open_verified_private_report(str(real))

            os.chmod(real, 0o600)
            link = root / "link.json"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                self.mod.open_verified_private_report(str(link))

            data, _ = self.mod.open_verified_private_report(str(real))
            self.assertEqual(data, {"ok": True})

    def make_fake_qualify_binary(self, root: pathlib.Path, log_file: pathlib.Path, report1: pathlib.Path, confirm_payload: dict, confirm_rc: int):
        fake = root / "fake-agmi"
        fake.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            f"log = pathlib.Path({str(log_file)!r})\n"
            f"payload = json.loads({json.dumps(confirm_payload)!r})\n"
            f"rc = {confirm_rc}\n"
            "args = sys.argv[1:]\n"
            "with log.open('a') as f:\n"
            "    f.write(json.dumps(args) + '\\n')\n"
            "if args == ['--json', 'releases', 'list']:\n"
            "    print(json.dumps({'schema':'agmi.cli.v1','ok':True,'type':'releases_list','data':{'process_scan_verified':True}}))\n"
            "elif args == ['--json', 'releases', 'prune', '--dry-run']:\n"
            "    print(json.dumps({'schema':'agmi.cli.v1','ok':True,'type':'releases_prune','data':{}}))\n"
            "elif args == ['commands']:\n"
            "    print('commands ok')\n"
            "elif args == ['--json', 'commands']:\n"
            "    print(json.dumps({'schema':'agmi.cli.v1','ok':True,'type':'commands','data':{'commands':['status']}}))\n"
            "elif args == ['--json', 'epoch']:\n"
            "    print(json.dumps({'schema':'agmi.cli.v1','ok':True,'type':'epoch','data':{}}))\n"
            "elif args == ['config', 'state-path']:\n"
            f"    print({str(root)!r})\n"
            "elif 'simulate' in args and '--confirm' not in args:\n"
            "    op = int(args[args.index('--operation') + 1])\n"
            "    print(json.dumps({'schema':'agmi.cli.v1','ok':True,'type':'simulate_answer','data':{'operation_id':op,'epoch':100,'work_key':'100:abc','start_from':'fresh','historical_payload_status':'confirmed_submitted','planned_max_calls':6}}))\n"
            "elif 'simulate' in args and '--confirm' in args:\n"
            "    op = int(args[args.index('--operation') + 1])\n"
            "    cap = int(args[args.index('--max-total-calls') + 1])\n"
            "    out = dict(payload)\n"
            "    out['data'] = dict(payload['data'])\n"
            "    out['data']['operation_id'] = op\n"
            "    out['data']['approved_max_total_calls'] = cap\n"
            "    print(json.dumps(out))\n"
            "    sys.exit(rc)\n"
            "else:\n"
            "    sys.exit(2)\n"
        )
        os.chmod(fake, 0o700)
        return fake

    def test_unknown_slot_completed_envelope_halts_before_second_operation(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_file = root / "calls.jsonl"
            report1 = root / "r1.json"
            cmp_obj = {"basis": "skipped_after_unknown_slot", "preferred": "undecided"}
            report1.write_text(
                json.dumps(
                    {
                        "operation_id": 1,
                        "run_id": "sim-1",
                        "epoch": 100,
                        "work_key": "100:abc",
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "incumbent_kept_after_slot_unknown",
                        "calls_used": 2,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "completed",
                        "submits_to_minepoa": False,
                        "mutates_production_journal": False,
                        "simulated_local_comparison": cmp_obj,
                        "slots": [
                            {"slot_id": 1, "stage": "pitch", "execution": "completed", "outcome": "captured"},
                            {"slot_id": 2, "stage": "pitch", "execution": "unknown", "outcome": "unknown"},
                        ],
                    }
                )
            )
            os.chmod(report1, 0o600)
            fake = self.make_fake_qualify_binary(
                root,
                log_file,
                report1,
                {
                    "schema": "agmi.cli.v1",
                    "ok": True,
                    "type": "simulate_answer",
                    "data": {
                        "confirmed": True,
                        "operation_id": 1,
                        "run_id": "sim-1",
                        "epoch": 100,
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "incumbent_kept_after_slot_unknown",
                        "calls_used": 2,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "completed",
                        "failure_stage": None,
                        "report_published": True,
                        "report_path_verified": True,
                        "report_durability_confirmed": True,
                        "report_path": str(report1),
                        "simulated_local_comparison": cmp_obj,
                        "stage_routes": {},
                    },
                },
                0,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/live-qualify.py"),
                    "--agmi",
                    str(fake),
                    "--operations",
                    "1",
                    "2",
                    "--max-total-calls",
                    "12",
                    "--unmanaged",
                    "--confirm",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["qualification_status"], "smoke_only")
            self.assertEqual(len(payload["runs"]), 1)
            invocations = [json.loads(line) for line in log_file.read_text().splitlines()]
            confirm_calls = [c for c in invocations if "--confirm" in c]
            self.assertEqual(len(confirm_calls), 1)
            self.assertIn("--max-total-calls", confirm_calls[0])
            self.assertEqual(confirm_calls[0][confirm_calls[0].index("--max-total-calls") + 1], "6")

    def test_confirmed_refusal_halts_before_second_operation_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_file = root / "calls.jsonl"
            report1 = root / "r1.json"
            report1.write_text(
                json.dumps(
                    {
                        "operation_id": 1,
                        "run_id": "sim-1",
                        "epoch": 100,
                        "work_key": "100:abc",
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "aborted_error",
                        "calls_used": 1,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "execution_refused",
                        "submits_to_minepoa": False,
                        "mutates_production_journal": False,
                        "simulated_local_comparison": None,
                        "slots": [{"slot_id": 1, "stage": "pitch", "execution": "completed", "outcome": "captured"}],
                    }
                )
            )
            os.chmod(report1, 0o600)
            fake = self.make_fake_qualify_binary(
                root,
                log_file,
                report1,
                {
                    "schema": "agmi.cli.v1",
                    "ok": False,
                    "type": "simulate_answer",
                    "data": {
                        "confirmed": True,
                        "operation_id": 1,
                        "run_id": "sim-1",
                        "epoch": 100,
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "aborted_error",
                        "calls_used": 1,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "execution_refused",
                        "failure_stage": "select",
                        "report_published": True,
                        "report_path_verified": True,
                        "report_durability_confirmed": True,
                        "report_path": str(report1),
                        "simulated_local_comparison": None,
                        "stage_routes": {},
                    },
                },
                1,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/live-qualify.py"),
                    "--agmi",
                    str(fake),
                    "--operations",
                    "1",
                    "2",
                    "--max-total-calls",
                    "12",
                    "--unmanaged",
                    "--confirm",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["qualification_status"], "failed")
            self.assertEqual(len(payload["runs"]), 1)
            invocations = [json.loads(line) for line in log_file.read_text().splitlines()]
            self.assertEqual(len([c for c in invocations if "--confirm" in c]), 1)

    def test_route_key_for_select_handles_omp_winner_pair_and_rejects_partial_or_fabricated(self):
        # 1. Authentic OMP projection with null model + native_envelope upstream winner pair
        omp_entry = {
            "observed_route": {
                "provider": "openrouter",
                "model": None,
                "winner_provider": "anthropic",
                "winner_model": "claude-sonnet-4-5",
                "run_id": "inv-123",
                "reasoning_effort": "high",
                "sources": {
                    "provider": "adapter_contract",
                    "winner_provider": "native_envelope",
                    "winner_model": "native_envelope",
                    "reasoning_effort": "adapter_contract",
                    "run_id": "adapter_contract",
                },
            }
        }
        self.assertEqual(
            self.mod.route_key_for_select(omp_entry, {"harness": "omp", "model": "ignored-cfg"}),
            "omp:openrouter->anthropic/claude-sonnet-4-5@high",
        )

        # 2. OMP with same logical and upstream provider omits redundant arrow
        omp_same = {
            "observed_route": {
                "provider": "opencode-go",
                "model": None,
                "winner_provider": "opencode-go",
                "winner_model": "qwen3-coder",
                "reasoning_effort": "medium",
                "sources": {
                    "provider": "adapter_contract",
                    "winner_provider": "native_envelope",
                    "winner_model": "native_envelope",
                    "reasoning_effort": "adapter_contract",
                },
            }
        }
        self.assertEqual(
            self.mod.route_key_for_select(omp_same, {"harness": "omp", "model": "qwen3-coder"}),
            "omp:opencode-go/qwen3-coder@medium",
        )

        # 3. OMP without upstream winner pair (null model) stays unattributed — never fabricates from requested_route
        omp_no_upstream = {
            "observed_route": {
                "provider": "opencode-go",
                "model": None,
                "winner_provider": None,
                "winner_model": None,
                "reasoning_effort": "high",
                "sources": {
                    "provider": "adapter_contract",
                    "reasoning_effort": "adapter_contract",
                },
            }
        }
        self.assertIsNone(
            self.mod.route_key_for_select(omp_no_upstream, {"harness": "omp", "model": "qwen3-coder"})
        )

        # 4. Partial winner pair must never splice logical provider with winner_model
        partial_winner = {
            "observed_route": {
                "provider": "opencode-go",
                "model": None,
                "winner_provider": None,
                "winner_model": "qwen3-coder",
                "reasoning_effort": "high",
                "sources": {
                    "provider": "adapter_contract",
                    "winner_model": "native_envelope",
                    "reasoning_effort": "adapter_contract",
                },
            }
        }
        self.assertIsNone(self.mod.route_key_for_select(partial_winner, {"harness": "omp"}))

        # 5. Non-envelope source for winner_model or model is rejected
        forged_source = {
            "observed_route": {
                "provider": "openrouter",
                "model": None,
                "winner_provider": "anthropic",
                "winner_model": "claude-sonnet-4-5",
                "reasoning_effort": "high",
                "sources": {
                    "provider": "adapter_contract",
                    "winner_provider": "native_envelope",
                    "winner_model": "adapter_contract",
                    "reasoning_effort": "adapter_contract",
                },
            }
        }
        self.assertIsNone(self.mod.route_key_for_select(forged_source, {"harness": "omp"}))

        # 6. Hermes authentic native_envelope (provider, model) pair still works
        hermes_entry = {
            "observed_route": {
                "provider": "opencode-go",
                "model": "deepseek-v3",
                "winner_provider": None,
                "winner_model": None,
                "reasoning_effort": "high",
                "sources": {
                    "provider": "native_envelope",
                    "model": "native_envelope",
                    "reasoning_effort": "native_envelope",
                },
            }
        }
        self.assertEqual(
            self.mod.route_key_for_select(hermes_entry, {"harness": "hermes"}),
            "hermes:opencode-go/deepseek-v3@high",
        )

    def test_recompute_charged_calls_and_end_to_end_successful_omp_comparison(self):
        # Direct recomputation checks: completed, unknown, not_started, identical, skipped, missing-execution
        base_slots = [
            {"slot_id": 1, "stage": "pitch", "execution": "completed", "outcome": "captured"},
            {"slot_id": 2, "stage": "pitch", "execution": "completed", "outcome": "captured"},
            {"slot_id": 3, "stage": "select", "execution": "completed", "outcome": "valid"},
            {"slot_id": 4, "stage": "sharpen", "execution": "completed", "outcome": "captured"},
            {"slot_id": 5, "stage": "select", "execution": "completed", "outcome": "valid"},
        ]
        self.assertEqual(
            self.mod.recompute_charged_calls(
                {"slots": base_slots, "simulated_local_comparison": {"execution": "completed", "preferred": "simulated_winner"}}
            ),
            6,
        )
        self.assertEqual(
            self.mod.recompute_charged_calls(
                {"slots": base_slots, "simulated_local_comparison": {"execution": "unknown", "preferred": "undecided"}}
            ),
            6,
        )
        self.assertEqual(
            self.mod.recompute_charged_calls(
                {"slots": base_slots, "simulated_local_comparison": {"execution": "not_started", "preferred": "undecided"}}
            ),
            5,
        )
        self.assertEqual(
            self.mod.recompute_charged_calls(
                {"slots": base_slots, "simulated_local_comparison": {"basis": "identical_to_historical_baseline"}}
            ),
            5,
        )
        self.assertEqual(
            self.mod.recompute_charged_calls(
                {"slots": base_slots, "simulated_local_comparison": {"basis": "skipped_run_deadline_reached"}}
            ),
            5,
        )

        # End-to-end live-qualify.py run with successful OMP 6-call fresh simulation + comparison
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_file = root / "invocations.jsonl"
            report1 = root / "sim-omp.json"
            omp_obs = {
                "provider": "openrouter",
                "model": None,
                "winner_provider": "anthropic",
                "winner_model": "claude-sonnet-4-5",
                "run_id": "inv-omp-1",
                "reasoning_effort": "high",
                "sources": {
                    "provider": "adapter_contract",
                    "winner_provider": "native_envelope",
                    "winner_model": "native_envelope",
                    "reasoning_effort": "adapter_contract",
                    "run_id": "adapter_contract",
                },
            }
            cmp_payload = {
                "official_grade": False,
                "eligibility_assessed": True,
                "historical_payload_status": "confirmed_submitted",
                "presentation_order": "incumbent_first",
                "requested_route": {"harness": "omp", "provider": "openrouter", "model": "alias"},
                "observed_route": omp_obs,
                "preferred": "simulated_winner",
                "execution": "completed",
                "decision": "promote_challenger",
                "reason_code": "clearer_argument",
                "grade_a": 2,
                "grade_b": 3,
                "preserves_rules_a": True,
                "preserves_rules_b": True,
                "rationale": "private rationale omitted on stdout",
            }
            report1.write_text(
                json.dumps(
                    {
                        "operation_id": 1,
                        "run_id": "sim-omp-1",
                        "epoch": 100,
                        "work_key": "100:abc",
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "plan_completed",
                        "calls_used": 6,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "completed",
                        "submits_to_minepoa": False,
                        "mutates_production_journal": False,
                        "simulated_local_comparison": cmp_payload,
                        "slots": [
                            {"slot_id": 1, "stage": "pitch", "execution": "completed", "outcome": "captured"},
                            {"slot_id": 2, "stage": "pitch", "execution": "completed", "outcome": "captured"},
                            {
                                "slot_id": 3,
                                "stage": "select",
                                "execution": "completed",
                                "outcome": "valid",
                                "decision": "promote_challenger",
                                "reason_code": "clearer_argument",
                                "presentation_order": "incumbent_first",
                                "rubric_verdict": {"preserves_rules_a": True, "preserves_rules_b": True},
                                "requested_route": {"harness": "omp", "provider": "openrouter", "model": "alias"},
                                "observed_route": omp_obs,
                            },
                            {"slot_id": 4, "stage": "sharpen", "execution": "completed", "outcome": "captured"},
                            {
                                "slot_id": 5,
                                "stage": "select",
                                "execution": "completed",
                                "outcome": "valid",
                                "decision": "keep_incumbent",
                                "reason_code": "incumbent_kept_tie",
                                "presentation_order": "challenger_first",
                                "rubric_verdict": {"preserves_rules_a": True, "preserves_rules_b": True},
                                "requested_route": {"harness": "omp", "provider": "openrouter", "model": "alias"},
                                "observed_route": omp_obs,
                            },
                        ],
                    }
                )
            )
            os.chmod(report1, 0o600)
            stdout_cmp = {k: v for k, v in cmp_payload.items() if k != "rationale"}
            fake = self.make_fake_qualify_binary(
                root,
                log_file,
                report1,
                {
                    "schema": "agmi.cli.v1",
                    "ok": True,
                    "type": "simulate_answer",
                    "data": {
                        "confirmed": True,
                        "operation_id": 1,
                        "run_id": "sim-omp-1",
                        "epoch": 100,
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "plan_completed",
                        "calls_used": 6,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "completed",
                        "report_published": True,
                        "report_path_verified": True,
                        "report_durability_confirmed": True,
                        "report_path": str(report1),
                        "simulated_local_comparison": stdout_cmp,
                        "stage_routes": {"select": {"harness": "omp", "provider": "openrouter", "model": "alias"}},
                    },
                },
                0,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/live-qualify.py"),
                    "--agmi",
                    str(fake),
                    "--operations",
                    "1",
                    "--max-total-calls",
                    "6",
                    "--unmanaged",
                    "--confirm",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["hard_failures"], [])
            self.assertEqual(payload["qualification_status"], "smoke_only")
            self.assertEqual(payload["select_telemetry"]["rate_gate"], "insufficient_evidence")
            self.assertEqual(payload["select_telemetry"]["unattributed"]["executed"], 0)
            self.assertEqual(
                payload["select_telemetry"]["routes"]["omp:openrouter->anthropic/claude-sonnet-4-5@high"]["executed"],
                3,
            )

    def test_omp_unreported_model_counter_and_strict_smoke_handling(self):
        omp_unreported = {
            "observed_route": {
                "provider": "opencode-go",
                "model": None,
                "winner_provider": None,
                "winner_model": None,
                "reasoning_effort": "high",
                "sources": {
                    "provider": "adapter_contract",
                    "reasoning_effort": "adapter_contract",
                },
            }
        }
        self.assertIsNone(self.mod.route_key_for_select(omp_unreported, {"harness": "omp", "model": "qwen3-coder"}))
        self.assertTrue(self.mod.is_omp_unreported_model(omp_unreported, {"harness": "omp", "model": "qwen3-coder"}))

        # Reject non-OMP, forged/missing provider source, or partial winner/model fields.
        self.assertFalse(self.mod.is_omp_unreported_model(omp_unreported, {"harness": "hermes"}))
        self.assertFalse(
            self.mod.is_omp_unreported_model(
                {
                    "observed_route": {
                        "provider": "opencode-go",
                        "model": None,
                        "winner_provider": None,
                        "winner_model": "qwen3-coder",
                        "reasoning_effort": "high",
                        "sources": {"provider": "adapter_contract", "winner_model": "native_envelope"},
                    }
                },
                {"harness": "omp"},
            )
        )
        self.assertFalse(
            self.mod.is_omp_unreported_model(
                {
                    "observed_route": {
                        "provider": "opencode-go",
                        "model": "qwen3-coder",
                        "winner_provider": None,
                        "winner_model": None,
                        "reasoning_effort": "high",
                        "sources": {"provider": "adapter_contract", "model": "adapter_contract"},
                    }
                },
                {"harness": "omp"},
            )
        )
        self.assertFalse(
            self.mod.is_omp_unreported_model(
                {
                    "observed_route": {
                        "provider": "opencode-go",
                        "model": None,
                        "winner_provider": None,
                        "winner_model": None,
                        "sources": {"provider": "config_fallback"},
                    }
                },
                {"harness": "omp"},
            )
        )

        # Official statistical rate_gate remains strictly "fail" even when all 60 calls are omp_unreported_model.
        unattr_omp = {"executed": 60, "invalid": 0, "unknown": 0, "omp_unreported_model": 60}
        gate, req = self.mod.evaluate_route_telemetry({}, unattr_omp, 60)
        self.assertEqual(req, 60)
        self.assertEqual(gate, "fail")

        # Qualification outcome rules:
        # 1. With allow_smoke=True + daemon_gate="pass" + clean invalid/unknown/hard_failures + strictly omp_unreported_model -> smoke_only (exit 0)
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "pass", 0, 0, unattr_omp, True),
            ("smoke_only", 0),
        )
        # 2. Without allow_smoke -> still failed (exit 1)
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "pass", 0, 0, unattr_omp, False),
            ("failed", 1),
        )
        # 3. Any daemon failure/unassessed, hard failure, invalid/unknown, or non-omp_unreported unattributed call -> failed (exit 1)
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "fail", 0, 0, unattr_omp, True),
            ("failed", 1),
        )
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "unassessed", 0, 0, unattr_omp, True),
            ("failed", 1),
        )
        self.assertEqual(
            self.mod.classify_qualification_outcome(["err"], "fail", "pass", 0, 0, unattr_omp, True),
            ("failed", 1),
        )
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "pass", 1, 0, unattr_omp, True),
            ("failed", 1),
        )
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "pass", 0, 1, unattr_omp, True),
            ("failed", 1),
        )
        # Unknown non-Select (generation) slot must also exclude the OMP smoke exception (R1-03).
        self.assertEqual(
            self.mod.classify_qualification_outcome(
                [], "fail", "pass", 0, 0, unattr_omp, True, any_unknown_slot=True
            ),
            ("failed", 1),
        )
        mixed_unattr = {"executed": 3, "invalid": 0, "unknown": 0, "omp_unreported_model": 2}
        self.assertEqual(
            self.mod.classify_qualification_outcome([], "fail", "pass", 0, 0, mixed_unattr, True),
            ("failed", 1),
        )

        # End-to-end live-qualify.py run verifying omp_unreported_model counter is emitted and rate_gate stays "fail".
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_file = root / "invocations.jsonl"
            report1 = root / "sim-omp-unreported.json"
            obs = omp_unreported["observed_route"]
            cmp_payload = {
                "official_grade": False,
                "eligibility_assessed": True,
                "historical_payload_status": "confirmed_submitted",
                "presentation_order": "incumbent_first",
                "requested_route": {"harness": "omp", "model": "qwen3-coder"},
                "observed_route": obs,
                "preferred": "simulated_winner",
                "execution": "completed",
                "decision": "promote_challenger",
                "reason_code": "clearer_argument",
                "grade_a": 2,
                "grade_b": 3,
                "preserves_rules_a": True,
                "preserves_rules_b": True,
                "rationale": "private",
            }
            report1.write_text(
                json.dumps(
                    {
                        "operation_id": 1,
                        "run_id": "sim-omp-unrep",
                        "epoch": 100,
                        "work_key": "100:abc",
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "plan_completed",
                        "calls_used": 6,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "completed",
                        "submits_to_minepoa": False,
                        "mutates_production_journal": False,
                        "simulated_local_comparison": cmp_payload,
                        "slots": [
                            {"slot_id": 1, "stage": "pitch", "execution": "completed", "outcome": "captured"},
                            {"slot_id": 2, "stage": "pitch", "execution": "completed", "outcome": "captured"},
                            {
                                "slot_id": 3,
                                "stage": "select",
                                "execution": "completed",
                                "outcome": "captured",
                                "decision": "promote_challenger",
                                "reason_code": "clearer_argument",
                                "presentation_order": "incumbent_first",
                                "rubric_verdict": {"preserves_rules_a": True, "preserves_rules_b": True},
                                "requested_route": {"harness": "omp", "model": "qwen3-coder"},
                                "observed_route": obs,
                            },
                            {"slot_id": 4, "stage": "sharpen", "execution": "completed", "outcome": "captured"},
                            {
                                "slot_id": 5,
                                "stage": "select",
                                "execution": "completed",
                                "outcome": "captured",
                                "decision": "keep_incumbent",
                                "reason_code": "incumbent_kept_tie",
                                "presentation_order": "challenger_first",
                                "rubric_verdict": {"preserves_rules_a": True, "preserves_rules_b": True},
                                "requested_route": {"harness": "omp", "model": "qwen3-coder"},
                                "observed_route": obs,
                            },
                        ],
                    }
                )
            )
            os.chmod(report1, 0o600)
            stdout_cmp = {k: v for k, v in cmp_payload.items() if k != "rationale"}
            fake = self.make_fake_qualify_binary(
                root,
                log_file,
                report1,
                {
                    "schema": "agmi.cli.v1",
                    "ok": True,
                    "type": "simulate_answer",
                    "data": {
                        "confirmed": True,
                        "operation_id": 1,
                        "run_id": "sim-omp-unrep",
                        "epoch": 100,
                        "start_from": "fresh",
                        "historical_payload_status": "confirmed_submitted",
                        "stop_reason": "plan_completed",
                        "calls_used": 6,
                        "planned_max_calls": 6,
                        "approved_max_total_calls": 6,
                        "execution_disposition": "completed",
                        "report_published": True,
                        "report_path_verified": True,
                        "report_durability_confirmed": True,
                        "report_path": str(report1),
                        "simulated_local_comparison": stdout_cmp,
                        "stage_routes": {"select": {"harness": "omp", "model": "qwen3-coder"}},
                    },
                },
                0,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/live-qualify.py"),
                    "--agmi",
                    str(fake),
                    "--operations",
                    "1",
                    "--max-total-calls",
                    "6",
                    "--unmanaged",
                    "--confirm",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["hard_failures"], [])
            self.assertEqual(payload["qualification_status"], "failed")
            self.assertEqual(payload["select_telemetry"]["rate_gate"], "fail")
            self.assertEqual(payload["select_telemetry"]["unattributed"]["executed"], 3)
            self.assertEqual(payload["select_telemetry"]["unattributed"]["omp_unreported_model"], 3)

            # Unmanaged --allow-smoke with 2 ops must halt after op 1 without spending calls on op 2 (R1-04).
            log_file.write_text("")
            proc2 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/live-qualify.py"),
                    "--agmi",
                    str(fake),
                    "--operations",
                    "1",
                    "2",
                    "--max-total-calls",
                    "12",
                    "--unmanaged",
                    "--allow-smoke",
                    "--confirm",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc2.returncode, 1, proc2.stdout + proc2.stderr)
            payload2 = json.loads(proc2.stdout)
            self.assertEqual(payload2["qualification_status"], "failed")
            self.assertEqual(len(payload2["runs"]), 1)
            invocations = [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]
            confirm_invocations = [args for args in invocations if "--confirm" in args]
            self.assertEqual(len(confirm_invocations), 1)


class TestCheckExtractedCrate(unittest.TestCase):
    def setUp(self):
        self.ci_helpers = load_module("ci_helpers", "tools/ci-helpers.py")

    def run_helper(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "tools/ci-helpers.py"), "check-extracted-crate", *args],
            capture_output=True,
            text=True,
        )

    def test_valid_docs_and_released_changelog_pass(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "docs").mkdir()
            (root / "docs" / "OPERATIONS.md").write_text("See [README](../README.md).\n", encoding="utf-8")
            (root / "README.md").write_text(
                "See [Ops](docs/OPERATIONS.md) and [External](https://example.invalid/doc).\n",
                encoding="utf-8",
            )
            (root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.8.0\n\n- Notes.\n", encoding="utf-8")
            proc = self.run_helper(str(root), "--version", "0.8.0", "--require-released-changelog")
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_rejects_broken_relative_link_and_escape(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "crate"
            root.mkdir()
            (root / "README.md").write_text("Broken [missing](docs/RELEASING.md).\n", encoding="utf-8")
            proc = self.run_helper(str(root))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("missing in crate", proc.stderr)

            (root / "README.md").write_text("Escape [up](../outside.md).\n", encoding="utf-8")
            proc2 = self.run_helper(str(root))
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("escapes crate root", proc2.stderr)

            (root / "README.md").write_text(
                "[![Rust](https://example.invalid/rust.svg)](./rust-toolchain.toml)\n",
                encoding="utf-8",
            )
            proc3 = self.run_helper(str(root))
            self.assertNotEqual(proc3.returncode, 0)
            self.assertIn("missing in crate", proc3.stderr)

    def test_rejects_unreleased_or_mismatched_changelog_on_tag(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.8.0 (unreleased)\n", encoding="utf-8")
            proc = self.run_helper(str(root), "--version", "0.8.0", "--require-released-changelog")
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("unreleased", proc.stderr)

            (root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.7.1\n", encoding="utf-8")
            proc2 = self.run_helper(str(root), "--version", "0.8.0", "--require-released-changelog")
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("## 0.8.0", proc2.stderr)


class TestCiGateAndSbom(unittest.TestCase):
    def setUp(self):
        self.ci_helpers = load_module("ci_helpers", "tools/ci-helpers.py")

    def test_ci_gate_splits_non_pr_attestation_job_and_enforces_event_policy(self):
        wf = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        fast_jobs, full_jobs, full_non_pr_jobs = self.ci_helpers.load_ci_gate_tiers(wf)
        self.assertIn("qualify-release", full_jobs)
        self.assertEqual(full_non_pr_jobs, ("attest-release",))

        def run_gate(full_tier: str, event_name: str, overrides: dict[str, str]):
            needs = {}
            for j in fast_jobs:
                needs[j] = {"result": "success"}
            for j in (*full_jobs, *full_non_pr_jobs):
                needs[j] = {"result": "success" if full_tier == "true" else "skipped"}
            for k, v in overrides.items():
                needs[k] = {"result": v}
            env = dict(os.environ)
            env["FULL_TIER"] = full_tier
            env["EVENT_NAME"] = event_name
            env["NEEDS_JSON"] = json.dumps(needs)
            return subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "tools/ci-helpers.py"), "ci-gate"],
                env=env,
                capture_output=True,
                text=True,
            )

        # Push / workflow_dispatch full qualification requires attest-release=success
        self.assertEqual(run_gate("true", "push", {}).returncode, 0)
        self.assertNotEqual(run_gate("true", "push", {"attest-release": "skipped"}).returncode, 0)
        # PR full qualification requires attest-release=skipped (zero OIDC/attestation perms on PR)
        self.assertEqual(run_gate("true", "pull_request", {"attest-release": "skipped"}).returncode, 0)
        self.assertNotEqual(run_gate("true", "pull_request", {"attest-release": "success"}).returncode, 0)
        # Fast tier skips all full + full-non-PR jobs
        self.assertEqual(run_gate("false", "push", {}).returncode, 0)

    def test_sbom_namespace_binds_creation_timestamp(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            out1 = root / "sbom1.json"
            out2 = root / "sbom2.json"
            commit = "a" * 40
            for out, ts in ((out1, "2026-01-01T00:00:00Z"), (out2, "2026-01-02T00:00:00Z")):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(REPO_ROOT / "tools/ci-helpers.py"),
                        "generate-sbom",
                        "--cargo-toml",
                        str(REPO_ROOT / "Cargo.toml"),
                        "--cargo-lock",
                        str(REPO_ROOT / "Cargo.lock"),
                        "--target",
                        "x86_64-unknown-linux-musl",
                        "--commit",
                        commit,
                        "--created",
                        ts,
                        "--output",
                        str(out),
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            d1 = json.loads(out1.read_text(encoding="utf-8"))
            d2 = json.loads(out2.read_text(encoding="utf-8"))
            self.assertNotEqual(d1["documentNamespace"], d2["documentNamespace"])
            self.assertEqual(d1["creationInfo"]["created"], "2026-01-01T00:00:00Z")
            self.assertEqual(d2["creationInfo"]["created"], "2026-01-02T00:00:00Z")


if __name__ == "__main__":
    unittest.main()

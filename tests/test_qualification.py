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
            cand = self.make_fake_agmi(root, "cand", "0.5.0", "b" * 40)
            prior = self.make_fake_agmi(
                root,
                "prior",
                "0.4.4",
                self.mod.PRIOR_V044["commit"],
            )
            csha = self.mod.sha256_file(str(cand))
            psha = self.mod.sha256_file(str(prior))
            with self.assertRaises(SystemExit) as ctx:
                self.mod.validate_binaries(str(cand), csha, str(prior), psha, False)
            self.assertIn("pinned prior v0.4.4", str(ctx.exception))

    def test_rejects_missing_prior_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            p = self.make_fake_agmi(root, "prior", "0.4.4", self.mod.PRIOR_V044["commit"])
            c = self.make_fake_agmi(root, "cand", "0.5.0", "b" * 40)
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
            p = self.make_fake_agmi(root, "prior", "0.4.4", self.mod.PRIOR_V044["commit"])
            c = self.make_fake_agmi(root, "cand", "0.4.4", self.mod.PRIOR_V044["commit"])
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
            p = self.make_fake_agmi(root, "prior", "0.4.4", self.mod.PRIOR_V044["commit"])
            c = self.make_fake_agmi(root, "cand", "0.5.0", "b" * 40)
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
            prior = self.make_fake_agmi(stage, "prior", "0.4.4", self.mod.PRIOR_V044["commit"])
            staged = self.make_fake_agmi(stage, "agmi", "0.5.0", "c" * 40)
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
            self.assertEqual(info["cand_manifest"]["package_version"], "0.5.0")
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
                "0.4.4",
                self.mod.PRIOR_V044["commit"],
                target="aarch64-apple-darwin",
                profile="debug",
            )
            c = self.make_fake_agmi(
                root,
                "cand",
                "0.5.0",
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


if __name__ == "__main__":
    unittest.main()

import argparse
import json
import os
import pathlib
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ACCOUNT = "poa1" + "1" * 32
SECRET = "pk_transport_fixture_canary_secret"


def default_binary():
    env_bin = os.environ.get("AGMI_BIN")
    if env_bin:
        return env_bin
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    if target_dir:
        candidate = os.path.join(target_dir, "debug", "agmi")
        if os.path.isfile(candidate):
            return candidate
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    return str(repo_root / "target" / "debug" / "agmi")


def run_openssl(args):
    proc = subprocess.run(
        ["openssl", *args],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl failed: {args}: {proc.stderr.decode(errors='replace')}")


def generate_certs(directory):
    ca_key = os.path.join(directory, "ca.key")
    ca_pem = os.path.join(directory, "ca.pem")
    srv_key = os.path.join(directory, "srv.key")
    srv_csr = os.path.join(directory, "srv.csr")
    srv_pem = os.path.join(directory, "srv.pem")
    ext_ok = os.path.join(directory, "ext_ok.cnf")
    wrong_key = os.path.join(directory, "wrong.key")
    wrong_csr = os.path.join(directory, "wrong.csr")
    wrong_pem = os.path.join(directory, "wrong.pem")
    ext_wrong = os.path.join(directory, "ext_wrong.cnf")

    with open(ext_ok, "w", encoding="utf-8") as handle:
        handle.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    with open(ext_wrong, "w", encoding="utf-8") as handle:
        handle.write("subjectAltName=DNS:wrong.example.invalid\n")

    run_openssl([
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", ca_key, "-out", ca_pem, "-days", "1", "-subj", "/CN=agmi-fixture-ca",
    ])
    run_openssl([
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", srv_key, "-out", srv_csr, "-subj", "/CN=localhost",
    ])
    run_openssl([
        "x509", "-req", "-in", srv_csr, "-CA", ca_pem, "-CAkey", ca_key,
        "-CAcreateserial", "-out", srv_pem, "-days", "1", "-extfile", ext_ok,
    ])
    run_openssl([
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", wrong_key, "-out", wrong_csr, "-subj", "/CN=wrong.example.invalid",
    ])
    run_openssl([
        "x509", "-req", "-in", wrong_csr, "-CA", ca_pem, "-CAkey", ca_key,
        "-CAcreateserial", "-out", wrong_pem, "-days", "1", "-extfile", ext_wrong,
    ])
    return ca_pem, srv_pem, srv_key, wrong_pem, wrong_key


def read_http_request(conn):
    conn.settimeout(5.0)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > 65536:
            break
    return data


def start_trap_listener():
    hits = []
    stop = threading.Event()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.settimeout(0.1)
    port = sock.getsockname()[1]

    def serve():
        while not stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            hits.append(addr)
            try:
                conn.close()
            except OSError:
                pass
        sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, hits, stop, thread


def hostile_proxy_env(trap_port, extra=None):
    proxy_url = f"http://127.0.0.1:{trap_port}"
    env = dict(os.environ)
    for key in [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    ]:
        env[key] = proxy_url
    env.pop("NO_PROXY", None)
    env.pop("no_proxy", None)
    if extra:
        env.update(extra)
    return env


def assert_no_secret_leak(proc, label):
    stdout_text = proc.stdout.decode("utf-8", errors="replace")
    stderr_text = proc.stderr.decode("utf-8", errors="replace")
    assert SECRET not in stdout_text, f"{label}: secret leaked on stdout"
    assert SECRET not in stderr_text, f"{label}: secret leaked on stderr"


def unique_chain(tag):
    return f"fixture-{tag}-{os.getpid()}-{secrets.token_hex(6)}"


def write_network_toml(path, origin, chain):
    body = (
        f'base_url = "{origin}"\n'
        f'chain = "{chain}"\n'
        f'trusted_origins = ["{origin}"]\n'
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, 0o600)


def test_hostile_proxy_ignored(binary, workdir):
    chain = unique_chain("proxy")
    trap_port, trap_hits, trap_stop, trap_thread = start_trap_listener()
    hosted_hits = []
    hosted_stop = threading.Event()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    sock.settimeout(0.1)
    port = sock.getsockname()[1]

    def serve():
        while not hosted_stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            req = read_http_request(conn)
            hosted_hits.append(req)
            payload = json.dumps({"ok": True, "address": ACCOUNT, "chain_id": chain}).encode()
            reply = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
                + payload
            )
            conn.sendall(reply)
            conn.close()
        sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        cfg_dir = os.path.join(workdir, "proxy-case")
        os.makedirs(cfg_dir, mode=0o700)
        cfg = os.path.join(cfg_dir, "config.toml")
        state = os.path.join(cfg_dir, "state")
        proc = subprocess.run(
            [
                binary, "--json", "--config", cfg, "init",
                "--account", ACCOUNT,
                "--chain", chain,
                "--base-url", f"http://127.0.0.1:{port}",
                "--state-dir", state,
                "--key-stdin",
            ],
            input=(SECRET + "\n").encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=hostile_proxy_env(trap_port),
            timeout=20,
            check=False,
        )
        assert_no_secret_leak(proc, "hostile_proxy")
        assert proc.returncode == 0, proc.stderr.decode(errors="replace")
        assert len(trap_hits) == 0, f"proxy was contacted: {trap_hits}"
        assert len(hosted_hits) >= 1, "hosted server received no direct request"
    finally:
        hosted_stop.set()
        trap_stop.set()
        thread.join(timeout=3)
        trap_thread.join(timeout=3)


def test_tls_refusals(binary, workdir, ca_pem, srv_pem, srv_key, wrong_pem, wrong_key):
    trap_port, trap_hits, trap_stop, trap_thread = start_trap_listener()
    try:
        for name, cert_pem, key_pem in [
            ("untrusted-ca", srv_pem, srv_key),
            ("wrong-hostname", wrong_pem, wrong_key),
        ]:
            http_hits = []
            stop = threading.Event()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sock.settimeout(0.1)
            port = sock.getsockname()[1]

            def serve(srv_sock=sock, tls_ctx=ctx, hits=http_hits, ev=stop):
                while not ev.is_set():
                    try:
                        raw_conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        raw_conn.settimeout(3.0)
                        with tls_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                            data = tls_conn.recv(4096)
                            if data:
                                hits.append(data)
                    except (ssl.SSLError, OSError):
                        pass
                    finally:
                        try:
                            raw_conn.close()
                        except OSError:
                            pass
                srv_sock.close()

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                chain = unique_chain(name)
                case_dir = os.path.join(workdir, name)
                os.makedirs(case_dir, mode=0o700)
                origin = f"https://127.0.0.1:{port}"
                net_toml = os.path.join(case_dir, "network.toml")
                write_network_toml(net_toml, origin, chain)
                cfg = os.path.join(case_dir, "config.toml")
                state = os.path.join(case_dir, "state")
                env = hostile_proxy_env(
                    trap_port,
                    {
                        "SSL_CERT_FILE": ca_pem,
                        "CURL_CA_BUNDLE": ca_pem,
                        "REQUESTS_CA_BUNDLE": ca_pem,
                    },
                )
                proc = subprocess.run(
                    [
                        binary, "--json", "--config", cfg, "init",
                        "--network-config", net_toml,
                        "--account", ACCOUNT,
                        "--chain", chain,
                        "--base-url", origin,
                        "--state-dir", state,
                        "--key-stdin",
                    ],
                    input=(SECRET + "\n").encode(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    timeout=20,
                    check=False,
                )
                assert_no_secret_leak(proc, name)
                assert proc.returncode != 0, f"{name}: must refuse TLS connection"
                assert len(http_hits) == 0, f"{name}: HTTP payload sent over rejected TLS"
                assert len(trap_hits) == 0, f"{name}: proxy contacted"
            finally:
                stop.set()
                thread.join(timeout=3)

        downgrade_hits = []
        stop = threading.Event()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.1)
        port = sock.getsockname()[1]

        def serve_tls11():
            server_hello = bytes([
                0x16, 0x03, 0x02, 0x00, 0x2A,
                0x02, 0x00, 0x00, 0x26,
                0x03, 0x02,
                *range(32),
                0x00,
                0x00, 0x2F,
                0x00,
            ])
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(3.0)
                    client_hello = conn.recv(2048)
                    if client_hello:
                        downgrade_hits.append(client_hello)
                        conn.sendall(server_hello)
                        try:
                            after = conn.recv(1024)
                            if after and SECRET.encode() in after:
                                raise AssertionError("secret leaked after TLS 1.1 downgrade")
                        except OSError:
                            pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
            sock.close()

        thread = threading.Thread(target=serve_tls11, daemon=True)
        thread.start()
        try:
            chain = unique_chain("tls11")
            case_dir = os.path.join(workdir, "tls11-downgrade")
            os.makedirs(case_dir, mode=0o700)
            origin = f"https://127.0.0.1:{port}"
            net_toml = os.path.join(case_dir, "network.toml")
            write_network_toml(net_toml, origin, chain)
            cfg = os.path.join(case_dir, "config.toml")
            state = os.path.join(case_dir, "state")
            proc = subprocess.run(
                [
                    binary, "--json", "--config", cfg, "init",
                    "--network-config", net_toml,
                    "--account", ACCOUNT,
                    "--chain", chain,
                    "--base-url", origin,
                    "--state-dir", state,
                    "--key-stdin",
                ],
                input=(SECRET + "\n").encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=hostile_proxy_env(trap_port),
                timeout=20,
                check=False,
            )
            assert_no_secret_leak(proc, "tls11-downgrade")
            assert proc.returncode != 0, "TLS 1.1 downgrade must be refused"
            assert len(downgrade_hits) >= 1, "ClientHello was not observed"
            assert len(trap_hits) == 0, "proxy contacted during TLS 1.1 test"
        finally:
            stop.set()
            thread.join(timeout=3)
    finally:
        trap_stop.set()
        trap_thread.join(timeout=3)


def test_redirect_refusal_and_zero_credential_leak(binary, workdir):
    sink_port, sink_hits, sink_stop, sink_thread = start_trap_listener()
    try:
        for idx, location in enumerate([
            f"http://127.0.0.1:{sink_port}/steal",
            "https://evil.example/steal",
            "/chain/poa-mainnet-1/api/hosted/me",
        ]):
            hits = []
            stop = threading.Event()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sock.settimeout(0.1)
            port = sock.getsockname()[1]

            def serve(srv_sock=sock, loc=location, reqs=hits, ev=stop):
                while not ev.is_set():
                    try:
                        conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    reqs.append(read_http_request(conn))
                    reply = (
                        b"HTTP/1.1 302 Found\r\n"
                        + f"Location: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
                    )
                    conn.sendall(reply)
                    conn.close()
                srv_sock.close()

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                chain = unique_chain(f"redir{idx}")
                case_dir = os.path.join(workdir, f"redirect-{idx}")
                os.makedirs(case_dir, mode=0o700)
                cfg = os.path.join(case_dir, "config.toml")
                state = os.path.join(case_dir, "state")
                proc = subprocess.run(
                    [
                        binary, "--json", "--config", cfg, "init",
                        "--account", ACCOUNT,
                        "--chain", chain,
                        "--base-url", f"http://127.0.0.1:{port}",
                        "--state-dir", state,
                        "--key-stdin",
                    ],
                    input=(SECRET + "\n").encode(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=20,
                    check=False,
                )
                assert_no_secret_leak(proc, f"redirect-{idx}")
                assert proc.returncode != 0, f"redirect-{idx}: redirect must be refused"
                assert len(hits) == 1, f"redirect-{idx}: expected 1 request, got {len(hits)}"
                assert len(sink_hits) == 0, f"redirect-{idx}: redirect sink was hit"
            finally:
                stop.set()
                thread.join(timeout=3)
    finally:
        sink_stop.set()
        sink_thread.join(timeout=3)


def test_stale_socket_no_replay_on_mine_get(binary, workdir):
    chain = unique_chain("mine")
    mine_hits = []
    stop = threading.Event()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.settimeout(0.1)
    port = sock.getsockname()[1]

    def handle_conn(conn):
        conn.settimeout(5.0)
        try:
            while not stop.is_set():
                req = read_http_request(conn)
                if not req:
                    break
                first_line = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                if "/api/hosted/mine" in first_line:
                    mine_hits.append(first_line)
                    break
                if "/api/hosted/me" in first_line:
                    payload = json.dumps({"ok": True, "address": ACCOUNT, "chain_id": chain}).encode()
                elif "/api/hosted/challenge" in first_line:
                    payload = json.dumps({
                        "epoch": 42,
                        "words": ["alpha", "beta", "gamma"],
                        "answered": True,
                        "min_chars": 120,
                        "max_chars": 600,
                    }).encode()
                else:
                    payload = json.dumps({"ok": True}).encode()
                reply = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\nConnection: keep-alive\r\n\r\n".encode()
                    + payload
                )
                conn.sendall(reply)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve():
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
        sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        case_dir = os.path.join(workdir, "mine-stale-socket")
        os.makedirs(case_dir, mode=0o700)
        cfg = os.path.join(case_dir, "config.toml")
        state = os.path.join(case_dir, "state")
        init_proc = subprocess.run(
            [
                binary, "--json", "--config", cfg, "init",
                "--account", ACCOUNT,
                "--chain", chain,
                "--base-url", f"http://127.0.0.1:{port}",
                "--state-dir", state,
                "--key-stdin",
            ],
            input=(SECRET + "\n").encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        assert_no_secret_leak(init_proc, "mine-init")
        assert init_proc.returncode == 0, init_proc.stderr.decode(errors="replace")

        show_proc = subprocess.run(
            [binary, "--json", "--config", cfg, "config", "show"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        assert show_proc.returncode == 0, show_proc.stderr.decode(errors="replace")
        show_data = json.loads(show_proc.stdout.decode())["data"]
        revision = show_data.get("file_revision") or show_data["revision"]

        patch_payload = json.dumps({
            "capabilities": {
                "answer": {"mode": "off"},
                "judge": {"mode": "off"},
                "mine": {
                    "mode": "active",
                    "schedule": {"each_epoch": True},
                },
            }
        }).encode()
        patch_proc = subprocess.run(
            [
                binary, "--json", "--config", cfg, "config", "apply",
                "--expected-revision", revision,
            ],
            input=patch_payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        assert patch_proc.returncode == 0, patch_proc.stderr.decode(errors="replace")

        resume_proc = subprocess.run(
            [binary, "--json", "--config", cfg, "resume"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        assert resume_proc.returncode == 0, resume_proc.stderr.decode(errors="replace")

        run_proc = subprocess.run(
            [binary, "--json", "--config", cfg, "run", "--once"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        assert_no_secret_leak(run_proc, "mine-run-once")
        assert len(mine_hits) == 1, f"expected exactly 1 Mine GET (no replay), got {len(mine_hits)}"

        db_path = os.path.join(state, "state.sqlite3")
        with sqlite3.connect(db_path) as conn:
            rows = conn.execute("SELECT kind, state FROM operations WHERE kind='mine'").fetchall()
        assert rows == [("mine", "unknown")], f"unexpected mine operation state: {rows}"
    finally:
        stop.set()
        thread.join(timeout=3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary_pos", nargs="?")
    parser.add_argument("--binary", dest="binary_opt")
    args = parser.parse_args()
    binary = args.binary_opt or args.binary_pos or default_binary()
    if not os.path.isfile(binary):
        raise SystemExit(f"agmi binary not found at {binary}")

    with tempfile.TemporaryDirectory(prefix="agmi-transport-fixture-") as raw_workdir:
        workdir = os.path.realpath(raw_workdir)
        os.chmod(workdir, 0o700)
        ca_pem, srv_pem, srv_key, wrong_pem, wrong_key = generate_certs(workdir)
        test_hostile_proxy_ignored(binary, workdir)
        test_tls_refusals(binary, workdir, ca_pem, srv_pem, srv_key, wrong_pem, wrong_key)
        test_redirect_refusal_and_zero_credential_leak(binary, workdir)
        test_stale_socket_no_replay_on_mine_get(binary, workdir)

    print("transport_fixture: all boundary checks passed")


if __name__ == "__main__":
    main()

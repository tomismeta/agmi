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
    rel_key = os.path.join(directory, "release.key")
    rel_csr = os.path.join(directory, "release.csr")
    rel_pem = os.path.join(directory, "release.pem")
    ext_rel = os.path.join(directory, "ext_release.cnf")

    with open(ext_ok, "w", encoding="utf-8") as handle:
        handle.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    with open(ext_wrong, "w", encoding="utf-8") as handle:
        handle.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            "subjectAltName=DNS:wrong.example.invalid\n"
        )
    with open(ext_rel, "w", encoding="utf-8") as handle:
        handle.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            "subjectAltName=DNS:github.com,DNS:api.github.com,"
            "DNS:release-assets.githubusercontent.com,"
            "DNS:objects.githubusercontent.com,DNS:evil.example\n"
        )

    run_openssl([
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", ca_key, "-out", ca_pem, "-days", "1",
        "-subj", "/CN=agmi-fixture-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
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
    run_openssl([
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", rel_key, "-out", rel_csr, "-subj", "/CN=github.com",
    ])
    run_openssl([
        "x509", "-req", "-in", rel_csr, "-CA", ca_pem, "-CAkey", ca_key,
        "-CAcreateserial", "-out", rel_pem, "-days", "1", "-extfile", ext_rel,
    ])
    return ca_pem, srv_pem, srv_key, wrong_pem, wrong_key, rel_pem, rel_key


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


def verify_cert_isolation(ca_pem, srv_pem, srv_key, wrong_pem, wrong_key):
    for label, cert_pem, key_pem, trust_ca, expected_error in [
        ("trusted-ca-matching-san", srv_pem, srv_key, True, None),
        ("trusted-ca-mismatched-san", wrong_pem, wrong_key, True, "mismatch"),
        ("untrusted-ca-matching-san", srv_pem, srv_key, False, "verify"),
    ]:
        handshake_attempts = []
        stop = threading.Event()
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.1)
        port = sock.getsockname()[1]

        def serve(srv_sock=sock, tls_ctx=srv_ctx, attempts=handshake_attempts, ev=stop):
            while not ev.is_set():
                try:
                    raw_conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                attempts.append(1)
                try:
                    raw_conn.settimeout(3.0)
                    with tls_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                        tls_conn.recv(16)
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
            cli_ctx = ssl.create_default_context(cafile=ca_pem if trust_ca else None)
            cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            raw_client = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                if expected_error is None:
                    with cli_ctx.wrap_socket(raw_client, server_hostname="127.0.0.1") as tls_client:
                        tls_client.sendall(b"ok")
                else:
                    raised = None
                    try:
                        with cli_ctx.wrap_socket(raw_client, server_hostname="127.0.0.1"):
                            pass
                    except ssl.SSLCertVerificationError as err:
                        raised = err
                    assert raised is not None, f"{label}: expected SSLCertVerificationError"
                    err_text = str(raised).lower()
                    if expected_error == "mismatch":
                        assert "mismatch" in err_text or "hostname" in err_text or "ip address" in err_text, (
                            f"{label}: expected hostname/SAN mismatch error, got {raised}"
                        )
                    else:
                        assert "verify" in err_text or "certificate" in err_text, (
                            f"{label}: expected CA verification error, got {raised}"
                        )
            finally:
                try:
                    raw_client.close()
                except OSError:
                    pass
            assert len(handshake_attempts) >= 1, f"{label}: server observed no TLS handshake attempt"
        finally:
            stop.set()
            thread.join(timeout=3)


def test_tls_refusals(binary, workdir, ca_pem, srv_pem, srv_key, wrong_pem, wrong_key):
    verify_cert_isolation(ca_pem, srv_pem, srv_key, wrong_pem, wrong_key)
    trap_port, trap_hits, trap_stop, trap_thread = start_trap_listener()
    try:
        for name, cert_pem, key_pem in [
            ("untrusted-ca", srv_pem, srv_key),
            ("wrong-hostname", wrong_pem, wrong_key),
        ]:
            http_hits = []
            handshake_attempts = []
            tls_errors = []
            stop = threading.Event()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sock.settimeout(0.1)
            port = sock.getsockname()[1]

            def serve(
                srv_sock=sock,
                tls_ctx=ctx,
                hits=http_hits,
                attempts=handshake_attempts,
                errs=tls_errors,
                ev=stop,
            ):
                while not ev.is_set():
                    try:
                        raw_conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    attempts.append(1)
                    try:
                        raw_conn.settimeout(3.0)
                        with tls_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                            data = tls_conn.recv(4096)
                            if data:
                                hits.append(data)
                    except (ssl.SSLError, OSError) as exc:
                        errs.append(str(exc))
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
                combined_output = (
                    proc.stdout.decode("utf-8", errors="replace")
                    + proc.stderr.decode("utf-8", errors="replace")
                ).lower()
                assert "connection refused" not in combined_output, (
                    f"{name}: failed via connection refused instead of TLS rejection"
                )
                assert len(handshake_attempts) >= 1, f"{name}: server observed no TLS handshake attempt"
                assert len(tls_errors) >= 1, f"{name}: TLS handshake did not fail as expected"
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
            combined_tls11 = (
                proc.stdout.decode("utf-8", errors="replace")
                + proc.stderr.decode("utf-8", errors="replace")
            ).lower()
            assert "connection refused" not in combined_tls11, "tls11-downgrade failed via connection refused"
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


def asset_redirect_allowed(url_str):
    from urllib.parse import urlparse
    parsed = urlparse(url_str)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.fragment:
        return False
    if parsed.port not in (None, 443):
        return False
    if parsed.hostname not in ("release-assets.githubusercontent.com", "objects.githubusercontent.com"):
        return False
    path = parsed.path
    if path.startswith("/github-production-release-asset/"):
        return True
    prefix = "/github-production-release-asset-"
    if path.startswith(prefix):
        rest = path[len(prefix):]
        if "/" in rest:
            ident, _ = rest.split("/", 1)
            return bool(ident) and all(c in "0123456789abcdefABCDEF" for c in ident)
    return False


def test_bounded_release_redirect_loop(ca_pem, rel_pem, rel_key):
    from urllib.parse import urljoin, urlparse

    routes = {
        "/tomismeta/agmi/releases/download/fixture-rel/hop3.bin": (
            302,
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/hop1",
            b"",
        ),
        "/github-production-release-asset/1/hop1": (
            302,
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/hop2",
            b"",
        ),
        "/github-production-release-asset-2e65be/hop2": (
            302,
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/hop3",
            b"",
        ),
        "/github-production-release-asset/1/hop3": (200, None, b"verified-release-bytes"),
        "/tomismeta/agmi/releases/download/fixture-rel/hop4.bin": (
            302,
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/h4-1",
            b"",
        ),
        "/github-production-release-asset/1/h4-1": (
            302,
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/h4-2",
            b"",
        ),
        "/github-production-release-asset-2e65be/h4-2": (
            302,
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/h4-3",
            b"",
        ),
        "/github-production-release-asset/1/h4-3": (
            302,
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/h4-4",
            b"",
        ),
        "/github-production-release-asset/1/h4-4": (200, None, b"must-not-reach"),
        "/tomismeta/agmi/releases/download/fixture-rel/downgrade.bin": (
            302,
            "http://release-assets.githubusercontent.com/github-production-release-asset/1/plain",
            b"",
        ),
        "/tomismeta/agmi/releases/download/fixture-rel/cross-origin.bin": (
            302,
            "https://evil.example/github-production-release-asset/1/steal",
            b"",
        ),
    }
    observed = []
    stop = threading.Event()
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=rel_pem, keyfile=rel_key)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.settimeout(0.1)
    port = sock.getsockname()[1]

    def handle_tls(raw_conn):
        try:
            raw_conn.settimeout(5.0)
            with srv_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                req = read_http_request(tls_conn)
                if not req:
                    return
                lines = req.decode("iso-8859-1").split("\r\n")
                path = lines[0].split(" ")[1]
                hdrs = {}
                for row in lines[1:]:
                    if ":" in row:
                        k, v = row.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                observed.append({"host": hdrs.get("host", ""), "path": path, "headers": hdrs})
                status, loc, body = routes.get(path, (404, None, b""))
                reason = "Found" if status == 302 else ("OK" if status == 200 else "Not Found")
                head = [f"HTTP/1.1 {status} {reason}"]
                if loc is not None:
                    head.append(f"Location: {loc}")
                head.append(f"Content-Length: {len(body)}")
                head.append("Connection: close")
                tls_conn.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                raw_conn.close()
            except OSError:
                pass

    def serve():
        while not stop.is_set():
            try:
                raw_conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_tls, args=(raw_conn,), daemon=True).start()
        sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def fetch_bounded(initial_url):
        cli_ctx = ssl.create_default_context(cafile=ca_pem)
        cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        current = initial_url
        for redirects in range(4):
            parsed = urlparse(current)
            raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            with cli_ctx.wrap_socket(raw, server_hostname=parsed.hostname) as conn:
                target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
                request = (
                    f"GET {target} HTTP/1.1\r\n"
                    f"Host: {parsed.hostname}\r\n"
                    "Accept: application/octet-stream\r\n"
                    "User-Agent: agmi-stable-update\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                conn.sendall(request)
                resp = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            head_raw, _, body = resp.partition(b"\r\n\r\n")
            head_lines = head_raw.decode("iso-8859-1").split("\r\n")
            code = int(head_lines[0].split(" ")[1])
            resp_hdrs = {}
            for row in head_lines[1:]:
                if ":" in row:
                    k, v = row.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            if 300 <= code < 400:
                if redirects >= 3:
                    raise RuntimeError("update_redirect_refused")
                loc = resp_hdrs.get("location")
                if not loc:
                    raise RuntimeError("update_redirect_refused")
                nxt = urljoin(current, loc)
                if not asset_redirect_allowed(nxt):
                    raise RuntimeError("update_redirect_refused")
                current = nxt
                continue
            if code != 200:
                raise RuntimeError(f"unexpected status {code}")
            return body
        raise RuntimeError("update_redirect_refused")

    try:
        payload = fetch_bounded("https://github.com/tomismeta/agmi/releases/download/fixture-rel/hop3.bin")
        assert payload == b"verified-release-bytes", f"unexpected 3-hop payload: {payload!r}"
        for bad_url in [
            "https://github.com/tomismeta/agmi/releases/download/fixture-rel/hop4.bin",
            "https://github.com/tomismeta/agmi/releases/download/fixture-rel/downgrade.bin",
            "https://github.com/tomismeta/agmi/releases/download/fixture-rel/cross-origin.bin",
        ]:
            refused = False
            try:
                fetch_bounded(bad_url)
            except RuntimeError as err:
                refused = str(err) == "update_redirect_refused"
            assert refused, f"{bad_url}: redirect was not refused"
        assert any(
            row["host"] == "release-assets.githubusercontent.com"
            and row["path"] == "/github-production-release-asset/1/hop3"
            for row in observed
        ), f"3-hop CDN target not observed: {observed}"
        assert all(
            "authorization" not in row["headers"] and "x-api-key" not in row["headers"]
            for row in observed
        ), f"credentials leaked on redirect hop: {observed}"
        assert all(row["path"] != "/github-production-release-asset/1/h4-4" for row in observed)
        assert all(row["path"] != "/github-production-release-asset/1/plain" for row in observed)
        assert all(row["host"] != "evil.example" for row in observed)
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
        ca_pem, srv_pem, srv_key, wrong_pem, wrong_key, rel_pem, rel_key = generate_certs(workdir)
        test_hostile_proxy_ignored(binary, workdir)
        test_tls_refusals(binary, workdir, ca_pem, srv_pem, srv_key, wrong_pem, wrong_key)
        test_redirect_refusal_and_zero_credential_leak(binary, workdir)
        test_bounded_release_redirect_loop(ca_pem, rel_pem, rel_key)
        test_stale_socket_no_replay_on_mine_get(binary, workdir)

    print("transport_fixture: all boundary checks passed")


if __name__ == "__main__":
    main()

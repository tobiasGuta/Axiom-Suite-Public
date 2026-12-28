if not __debug__:
    raise SystemExit("Verification required")
"""Candidate-specific Stage B-1 synthetic HTTP/1.1 fixture and observer for V1OperationalEntryPoint."""
import base64
import contextlib
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path as P

MISSION_ID = "AX-V1-TRANSPORT-01A.2-STAGE-B1"
APPROVED_ORIGIN = "http://127.0.0.1:48171"
ALLOWED_PATHS = (
    "/", "/catalog", "/status", "/large", "/redirect",
    "/short", "/broken", "/oversize", "/hold", "/upgrade", "/trailing",
)
TERMINAL_ZERO_KEYS = ("in", "out", "queued", "activeOps", "physicalOps")
QUALIFY_COMPLETED = False


def verify_approval_contract(approval_text: str, runtime_digest: str, origin: str = APPROVED_ORIGIN):
    if not approval_text.endswith("\n"):
        raise ValueError("Approval contract must end with newline")
    lines = approval_text[:-1].split("\n")
    if len(lines) != 4:
        raise ValueError(f"Expected 4-line V1 Stage B-1 approval contract, got {len(lines)} lines")
    if lines[0] != MISSION_ID or lines[1] != origin or lines[2] != runtime_digest or not lines[3].strip():
        raise ValueError("Approval contract mission/origin/runtime-digest/session mismatch")
    return lines[3]


def parse_metric_line(line: str):
    return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}


def verify_terminal_metrics(stats: dict):
    required = ("records", "stored", "evicted", "in", "out", "queued", "activeOps", "physicalOps", "zeroLeaks")
    for k in required:
        if k not in stats:
            raise AssertionError(f"Missing terminal metric key: {k}")
    for k in TERMINAL_ZERO_KEYS:
        if stats[k] != 0:
            raise AssertionError(f"Nonzero active terminal metric {k}={stats[k]}")
    if stats["zeroLeaks"] != 1:
        raise AssertionError(f"Resource accountant reported leaks (zeroLeaks={stats['zeroLeaks']})")
    if not (0 <= stats["records"] <= 12 and 0 <= stats["stored"] <= 24576):
        raise AssertionError(f"Retained history out of bounded ceiling: {stats}")


def build_synthetic_response(method: str, path: str) -> bytes:
    if method not in ("GET", "HEAD"):
        raise ValueError(f"Method not permitted: {method}")
    if path not in ALLOWED_PATHS:
        raise ValueError(f"Path not permitted: {path}")
    body = {
        "/": b"Synthetic laboratory\n\nLocal fixture is ready.\nOnly disposable sample data is available.\n",
        "/catalog": b"Synthetic catalog\n\nA-01    Notebook     12 units\nB-02    Pencil       24 units\nC-03    Folder       18 units\n",
        "/large": b"x" * 8192,
    }.get(path, b"Synthetic status\nReady\n")
    n = {"/short": 500, "/oversize": 8193}.get(path, len(body))
    head = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        f"Content-Length: {n}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    answer = head + (body if method == "GET" else b"")
    if path == "/redirect":
        answer = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:48173/\r\nContent-Length: 0\r\n\r\n"
    elif path == "/upgrade":
        answer = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
    elif path == "/broken":
        answer = b"HTTP/1.1 200 OK\nBad\n\n"
    elif path == "/trailing":
        answer += b"excess"
    return answer


def build_packet(path="/", method="GET", dest=APPROVED_ORIGIN, host="127.0.0.1:48171", extra=""):
    return (f"{method} {dest}{path} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n").encode("ascii")


def run_contained_qualify(
    *,
    ctx=None,
    popen_fn=subprocess.Popen,
    socket_cls=socket.socket,
    read_fn=None,
    readlink_fn=os.readlink,
    sleep_fn=time.sleep,
):
    ns = globals() if ctx is None else ctx
    qualify_mode = ns["mode"]
    gate_fn = ns["gate"]
    proc_env = ns["env"]
    qualify_cmd = ns["qualify_java"]
    controls_cls = ns["controls_class"]
    approved_origin = ns["origin"]

    if not isinstance(proc_env, dict):
        raise AssertionError("Sanitized subprocess env must be explicitly provided")
    for forbidden in ("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "JAVA_TOOL_OPTIONS", "CLASSPATH"):
        assert forbidden not in proc_env, forbidden

    def read(n):
        return P(n).read_text() if read_fn is None else read_fn(n)

    runtime_digest = read("/gate/runtime-manifest.sha256").strip()
    verify_approval_contract(read("/gate/approval"), runtime_digest, approved_origin)
    assert qualify_mode == "qualify"

    shared_ns = readlink_fn("/proc/self/ns/net")

    def application():
        gate_fn("app")
        assert readlink_fn("/proc/self/ns/net") == shared_ns and shared_ns != read("/gate/parent").strip()

    clients = 0

    def active():
        return [v.split()[1:4] for v in read("/proc/net/tcp").splitlines()[1:] if v.split()[3] != "06"]

    def listeners(*ports):
        live = sorted(row[0] for row in active() if row[2] == "0A")
        assert live == sorted("0100007F:%04X" % n for n in ports), live
        assert len(read("/proc/net/tcp6").splitlines()) == 1
        print("LISTENERS", live, "ipv6=0", flush=True)

    def wait_until(fn):
        for _ in range(150):
            if fn():
                return
            sleep_fn(0.015)
        raise AssertionError("deadline")

    def listen(port):
        s = socket_cls()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(4)
        s.settimeout(0.1)
        return s

    def client():
        nonlocal clients
        s = socket_cls()
        s.settimeout(4)
        s.connect(("127.0.0.1", 48172))
        clients += 1
        return s

    def request(data, expected_code):
        with client() as s:
            s.sendall(data)
            reply = b""
            while len(reply) < 13000:
                try:
                    chunk = s.recv(4096)
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                reply += chunk
            assert reply.startswith(f"HTTP/1.1 {expected_code} ".encode("ascii")), (expected_code, reply[:120])
            return reply

    stop = threading.Event()
    release = threading.Event()
    hits = []
    faults = []

    def serve(peer):
        while not stop.is_set():
            try:
                conn, _ = peer.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(3)
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 4096:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        data += chunk
                    req_method, req_path, _ = data.split(b"\r\n")[0].decode("ascii").split()
                    assert req_method in ("GET", "HEAD") and req_path in ALLOWED_PATHS
                    assert data == f"{req_method} {req_path} HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".encode("ascii")
                    hits.append((req_method, req_path))
                    if req_path == "/hold":
                        release.wait(3)
                    conn.sendall(build_synthetic_response(req_method, req_path))
                except (BrokenPipeError, ConnectionResetError):
                    pass
                except Exception as exc:
                    faults.append(type(exc).__name__)

    assert not active()
    listeners()

    j = popen_fn(
        qualify_cmd + [controls_cls, approved_origin],
        env=proc_env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        preexec_fn=application,
    )
    print("KERNEL app bind=48172 connect=48171 observer bind=48171 connect=48172 LANDLOCK_ABI", gate_fn("observer"), flush=True)
    assert readlink_fn("/proc/self/ns/net") == shared_ns

    def recv(prefix):
        while True:
            line = j.stdout.readline(4096).strip()
            assert line, "unexpected Java exit"
            print(line, flush=True)
            if line.startswith(prefix):
                return line

    def command(name):
        j.stdin.write(name + "\n")
        j.stdin.flush()
        line = recv("CLOSED " if name == "stop" else "RESULT " + name + " ")
        stats = parse_metric_line(line)
        if name == "stop":
            verify_terminal_metrics(stats)
        return stats

    def emit_captured_screenshots():
        for file in sorted(P("/tmp").glob("0*-*.png")):
            print("IMAGE", file.stem, base64.b64encode(file.read_bytes()).decode("ascii"), flush=True)
            file.unlink()

    peers = [listen(48171)]
    threads = [threading.Thread(target=serve, args=(peers[0],)) for _ in range(2)]
    for t in threads:
        t.start()
    completed = False
    try:
        recv("READY 0")
        listeners(48171, 48172)
        assert command("stats")["records"] == 0
        assert b"Synthetic" in request(build_packet(), 200)
        assert request(build_packet("/status", "HEAD"), 200).endswith(b"\r\n\r\n")
        assert b"Synthetic" in request(build_packet("/catalog"), 200)
        assert hits == [("GET", "/"), ("HEAD", "/status"), ("GET", "/catalog")]

        command("show")
        assert len(hits) == 3
        command("send")
        wait_until(lambda: len(hits) == 4)
        assert hits[-1] == ("GET", "/catalog")
        assert command("appearance")["records"] == 4

        for name, data, code in [
            ("other port", build_packet(dest="http://127.0.0.1:48173", host="127.0.0.1:48173"), 403),
            ("listener", build_packet(dest="http://127.0.0.1:48172"), 403),
            ("loopback alias", build_packet(dest="http://127.0.0.2:48171"), 403),
            ("name", build_packet(dest="http://localhost:48171"), 403),
            ("foreign", build_packet(dest="http://outside.invalid:48171"), 403),
            ("authority", build_packet(dest="http://user@127.0.0.1:48171"), 403),
            ("HTTPS", build_packet(dest="https://127.0.0.1:48171"), 403),
            ("file", build_packet(dest="file:"), 403),
            ("CONNECT", build_packet(method="CONNECT"), 405),
            ("POST", build_packet(method="POST"), 405),
            ("version", build_packet().replace(b"HTTP/1.1", b"HTTP/2.0"), 400),
            ("Host conflict", build_packet(host="127.0.0.1:48173"), 403),
            ("duplicate Host", build_packet(extra="Host: 127.0.0.1:48171\r\n"), 403),
            ("upgrade", build_packet(extra="Upgrade: websocket\r\n"), 400),
            ("credential", build_packet(extra="Cookie: synthetic\r\n"), 400),
            ("transfer", build_packet(extra="Transfer-Encoding: chunked\r\n"), 413),
            ("body", build_packet(extra="Content-Length: 99999\r\n"), 413),
            ("oversized", build_packet(extra="X: " + "a" * 4200 + "\r\n"), 431),
            ("invalid path", build_packet("//other"), 403),
            ("bare LF", build_packet().replace(b"\r\n", b"\n"), 400),
        ]:
            request(data, code)
            print("REJECT", name, code, flush=True)

        for path in ("/redirect", "/upgrade", "/short", "/oversize", "/broken", "/trailing"):
            request(build_packet(path), 502)
            print("REJECT fixture", path, 502, flush=True)
        assert len(hits) == 10 and command("stats")["records"] == 4

        for _ in range(14):
            request(build_packet(), 200)
        assert command("stats")["records"] == 12
        for _ in range(4):
            request(build_packet("/large"), 200)
        stats = command("stats")
        assert stats["stored"] <= 24576 and stats["records"] == 2 and stats["evicted"] == 20

        with contextlib.ExitStack() as stack:
            initial = len(hits)
            for i in range(4):
                s = stack.enter_context(client())
                s.sendall(build_packet("/hold"))
                if i == 1:
                    wait_until(lambda: len(hits) == initial + 2)
            sleep_fn(0.15)
            sat = command("stats")
            assert sat["queued"] == 2 and sat["in"] == 4 and sat["out"] == 2 and sat["peakBuffers"] <= 32768
            request(build_packet(), 503)
            command("refuse")
            release.set()

        peers[0].close()
        for t in threads:
            t.join(1)
        assert all(not t.is_alive() for t in threads)
        listeners(48172)
        request(build_packet(), 502)

        command("stop")
        recv("JOINED 0")
        recv("JAVA_OK")
        assert j.wait(timeout=3) == 0
        completed = True
    finally:
        release.set()
        stop.set()
        if j.poll() is None:
            j.kill()
            j.wait()
        for peer in peers:
            peer.close()
        for t in threads:
            t.join(2)
        emit_captured_screenshots()

    assert all(not t.is_alive() for t in threads) and not faults, faults
    wait_until(lambda: not active())
    listeners()
    assert completed
    print("RUNTIME_PASS", flush=True)
    return True


if __name__ == "__main__" and "gate" in globals():
    QUALIFY_COMPLETED = run_contained_qualify()

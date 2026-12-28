if not __debug__:
    raise SystemExit("Verification required")
"""Candidate-specific Stage B-2 synthetic HTTPS fixture and observer for V1OperationalEntryPoint."""
import base64
import contextlib
import hashlib
import os
import re
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path as P

MISSION_ID = "AX-V1-TRANSPORT-STAGE-B2"
APPROVED_ORIGIN = "https://127.0.0.1:48171"
ALLOWED_PATHS = (
    "/", "/catalog", "/status", "/large", "/redirect",
    "/short", "/broken", "/oversize", "/hold", "/upgrade", "/trailing",
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TERMINAL_ZERO_KEYS = ("in", "out", "queued", "activeOps", "physicalOps", "tlsHs")
QUALIFY_COMPLETED = False


def verify_b2_approval_contract(
    approval_text: str,
    runtime_digest: str,
    fixture_ca_sha256: str,
    origin: str = APPROVED_ORIGIN,
):
    if not approval_text.endswith("\n"):
        raise ValueError("Approval contract must end with newline")
    lines = approval_text[:-1].split("\n")
    if len(lines) != 5:
        raise ValueError(f"Expected 5-line V1 Stage B-2 approval contract, got {len(lines)} lines")
    if (
        lines[0] != MISSION_ID
        or lines[1] != origin
        or lines[2] != runtime_digest
        or not lines[3].strip()
        or not SHA256_RE.match(lines[4])
        or lines[4] != fixture_ca_sha256
    ):
        raise ValueError("Stage B-2 approval contract mission/origin/runtime-digest/session/CA-pin mismatch")
    return lines[3], lines[4]


def parse_metric_line(line: str):
    fields = line.split(" ")
    if fields[0] == "CLOSED":
        fields = fields[1:]
    else:
        _check(fields[0] == "RESULT" and len(fields) > 2, "invalid result frame")
        fields = fields[2:]
    stats = {}
    for field in fields:
        match = re.fullmatch(r"([a-zA-Z]+)=(0|[1-9][0-9]{0,9})", field)
        _check(match is not None, "malformed metric")
        key, value = match.groups()
        _check(key not in stats, "duplicate metric")
        stats[key] = int(value)
    return stats


def _read_controller_frame(stream, expected):
    line = stream.readline(4096)
    _check(line, "unexpected Java exit")
    _check(line.endswith("\n") and len(line) <= 4096 and line.isascii(), "invalid controller line")
    frame = line[:-1]
    if expected == "CLOSED " or expected.startswith("RESULT "):
        _check(frame.startswith(expected), "controller result order")
    else:
        _check(frame == expected, "controller marker order")
    return frame


def verify_terminal_metrics(stats: dict):
    required = (
        "records", "stored", "evicted", "in", "out", "queued",
        "activeOps", "physicalOps", "tlsHs", "caDisposed", "zeroLeaks",
    )
    for k in required:
        if k not in stats:
            raise AssertionError(f"Missing terminal metric key: {k}")
    _check(all(type(value) is int and value >= 0 for value in (stats[k] for k in required)),
           "invalid terminal counter")
    _check(stats.get("discarded", 0) == 0 and 0 <= stats.get("peakBuffers", 0) <= 32768,
           "terminal discard or peak")
    for k in TERMINAL_ZERO_KEYS:
        if stats[k] != 0:
            raise AssertionError(f"Nonzero active terminal metric {k}={stats[k]}")
    if stats["caDisposed"] != 1:
        raise AssertionError(f"Disposable CA not verified disposed (caDisposed={stats['caDisposed']})")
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
        answer = b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:48173/\r\nContent-Length: 0\r\n\r\n"
    elif path == "/upgrade":
        answer = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
    elif path == "/broken":
        answer = b"HTTP/1.1 200 OK\nBad\n\n"
    elif path == "/trailing":
        answer += b"excess"
    return answer


def build_connect_packet(authority="127.0.0.1:48171", host=None, extra=""):
    h = authority if host is None else host
    return (f"CONNECT {authority} HTTP/1.1\r\nHost: {h}\r\n{extra}Connection: close\r\n\r\n").encode("ascii")


def build_https_inner_packet(path="/", method="GET", host="127.0.0.1:48171", extra=""):
    return (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n").encode("ascii")


# B-2I offline only. Nothing here selects a live fixture or conveys authority.
def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def _equal(observed, expected):
    if type(observed) is not type(expected):
        return False
    if type(expected) is list:
        return len(observed) == len(expected) and all(
            _equal(a, b) for a, b in zip(observed, expected))
    if type(expected) is dict:
        return observed.keys() == expected.keys() and all(
            _equal(observed[k], v) for k, v in expected.items())
    return observed == expected


def _matches(observed, expected, label):
    # Fixed schemas and exact types, including the bool/int distinction. Never
    # interpolate untrusted evidence, exception messages or identifiers in errors.
    _check(type(observed) is dict and observed.keys() == expected.keys(), label + " fields")
    for key, value in expected.items():
        _check(_equal(observed[key], value), label + " " + key)


def _cases(profile):
    # ID, route, expected leaf, client input, expected result. Zero represents
    # no HTTP response (copy or failed direct Send), never HTTP status zero.
    catalog = build_https_inner_packet("/catalog")
    yield "root", "proxy", "G", build_https_inner_packet(), 200
    yield "head", "proxy", "G", build_https_inner_packet("/status", "HEAD"), 200
    yield "catalog", "proxy", "G", catalog, 200
    yield "copy", "copy", None, catalog, 0
    yield "send", "repeater", "G", catalog, 200
    if profile == "T":
        yield "T1", "proxy", "U", catalog, 502
        yield "T2", "repeater", "U", catalog, 0
        yield "T3", "proxy", "G", catalog, 200
        yield "T4", "proxy", "S", catalog, 502
        yield "T5", "repeater", "S", catalog, 0
        yield "T6", "repeater", "G", catalog, 200
        return

    host = "Host: 127.0.0.1:48171\r\n"
    connect = build_connect_packet()
    yield "H1", "outer", None, connect.replace(host.encode(), b""), 403
    yield "H2", "outer", None, build_connect_packet(extra=host), 403
    yield "H3", "outer", None, connect.replace(b"HTTP/1.1", b"HTTP/1.0"), 400
    yield "H4", "outer", None, b"A" * 4096, 431
    yield "H5", "proxy", None, build_https_inner_packet(host="127.0.0.1:48173"), 403
    yield "H6", "proxy", None, build_https_inner_packet(extra=host), 403
    yield "H7", "proxy", None, build_https_inner_packet(extra="Content-Length: 0\r\n"), 413
    yield "H8", "proxy", None, build_https_inner_packet(extra="Transfer-Encoding: chunked\r\n"), 413
    for i in range(1, 15):
        yield f"H9.{i}", "proxy", "G", build_https_inner_packet(), 200
    for i in range(10, 14):
        yield f"H{i}", "proxy", "G", build_https_inner_packet("/large"), 200


def _canonical(value):
    import json
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _decode_evidence(raw):
    import json

    def unique(pairs):
        obj = dict(pairs)
        _check(len(obj) == len(pairs), "duplicate field")
        return obj

    def invalid_number(_):
        raise AssertionError("invalid number")

    def integer(token):
        _check(len(token) <= 10, "invalid number")
        return int(token)

    _check(type(raw) is bytes and 0 < len(raw) <= 65536, "evidence size")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=unique, parse_int=integer,
                           parse_float=invalid_number, parse_constant=invalid_number)
        # Reject aliases including escaped keys, -0, padding and alternate ordering.
        _check(_canonical(value) == raw, "noncanonical evidence")
    except (ValueError, RecursionError):
        raise AssertionError("invalid evidence") from None
    return value


def _schedule(profile):
    for number, (name, route, identity, request, status) in enumerate(_cases(profile), 1):
        response = b""
        if status == 200:
            method, path, _ = request.decode("ascii").split("\r\n", 1)[0].split()
            response = build_synthetic_response(method, path)
        # The baseline handoff is catalog -> copy -> explicit Send in this session.
        # Equal input digests alone cannot identify the source operation.
        source = number - 1 if name in ("copy", "send") else None
        yield dict(id=name, operation=number, source_operation=source,
                   route=route, identity=identity, status=status,
                   cause={"U": "untrusted_chain", "S": "ip_san_mismatch"}.get(identity),
                   input_sha256=_sha(request), input_bytes=len(request),
                   response_sha256=_sha(response) if response else None, response_bytes=len(response))


def _specification(profile):
    """Fixed fabricated inputs. Only the caller selects the expected profile.

    Future integration needs independently authenticated mission, origin and
    session, reviewed runtime and ordered artifact digests, public CA and leaf
    bindings, and an independently approved schedule, schema and limits. Neither
    the trace nor its echoed commitments can supply those expectations.
    """
    _check(type(profile) is str and profile in ("T", "H"), "profile")
    return dict(
        spec_version="B2I-1", evidence_version="B2I-trace-1", profile=profile,
        mission=MISSION_ID, origin=APPROVED_ORIGIN, session="synthetic-session-" + profile,
        runtime_manifest=dict(name="synthetic-v1", sha256=_sha(b"fabricated-runtime")),
        qualification_inputs=[dict(name=name, sha256=_sha(("fabricated-" + name).encode("ascii")))
                              for name in ("controller", "observer")],
        ca_sha256=_sha(b"fabricated-ca"),
        leaves={key: _sha(key.encode("ascii")) for key in ("GUS" if profile == "T" else "G")},
        schedule=list(_schedule(profile)),
        limits=dict(records=12, stored=24576, peakBuffers=32768, trace_ms=105000))


def offline_specification(profile):
    """Immutable canonical ASCII JSON. No caller-supplied overrides."""
    return _canonical(_specification(profile))


class _ExpectedHistory:
    """Independent FIFO oracle for V1StageB2Controls.historyEvidence."""
    def __init__(self, limits):
        self.limits = limits
        self.published = 0
        self.rows = []
        self.size = 0

    def add(self, direct, case):
        size = case["input_bytes"] + case["response_bytes"]
        while (len(self.rows) >= self.limits["records"]
               or self.size + size > self.limits["stored"]):
            self.size -= self.rows.pop(0)[0]
        self.published += 1
        self.size += size
        source = "V1_REPEATER" if direct else "V1_PROXY"
        disposition = "COMPLETE" if case["response_bytes"] else "TRANSPORT_ERROR"
        port = 0 if direct else 48172
        row = (f"{self.published} {source} {disposition} {port} {size} "
               f"{case['input_sha256']} {case['response_sha256'] or _sha(b'')}\n")
        self.rows.append((size, row))
        return disposition

    def summary(self):
        count = len(self.rows)
        ordered = "".join(row for _, row in self.rows).encode("ascii")
        return f"{self.published}:{self.published-count}:{count}:{self.size}:{_sha(ordered)}"


# One AES-128-GCM example per version keeps synthetic observations independent
# of platform cipher support. Membership checks consistency only, not negotiation.
_SYNTHETIC_TLS_PAIRS = frozenset({
    ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    ("TLSv1.3", "TLS_AES_128_GCM_SHA256"),
})


def _verify_tls(leg, label):
    _check(type(leg) is list and len(leg) == 2
           and type(leg[0]) is str and type(leg[1]) is str
           and tuple(leg) in _SYNTHETIC_TLS_PAIRS, label)


def _steps(session, case, pin, history):
    """Operation numbers are session-local, attempt numbers operation-local.

    One group per scheduled case, closed by its drain before the next group.
    Completion denotes a Repeater callback. Publication numbers span the FIFO
    lifetime, including evictions. Copy and outer refusals have no origin attempt.
    """
    owner = dict(session=session, case=case["id"], operation=case["operation"])
    direct = case["route"] == "repeater"
    steps = [dict(owner, kind="send" if direct else case["route"])]
    if case["source_operation"] is not None:
        steps[0]["source_operation"] = case["source_operation"]
    if pin is not None:
        steps.append(dict(owner, kind="attempt", attempt=1, leaf=pin, cause=case["cause"]))
    if direct:
        steps.append(dict(owner, kind="completion", attempt=1, success=case["status"] == 200))
    if direct or case["status"] == 200:
        disposition = history.add(direct, case)
        steps.append(dict(owner, kind="publication", attempt=1,
                          publication=history.published, disposition=disposition))
    steps.append(dict(owner, kind="drain", success=True))
    return steps


def verify_offline_trace(profile, specification, evidence):
    """Verify two canonical byte strings against the selected offline profile.

    These fabricated correlations cannot establish independently measured TLS
    behavior. Future evidence needs trusted measurements of both legs and the
    actual validation failure, independent of HTTP status or a peer alert.
    """
    spec = _specification(profile)
    # Compare bytes before interpreting any observation. Only the single exact
    # encoding is valid, so even duplicate keys in a submitted spec fail closed.
    _check(type(specification) is bytes and specification == _canonical(spec), "specification")
    trace = _decode_evidence(evidence)
    _check(type(trace) is dict and "events" in trace and "terminal" in trace, "trace fields")
    events, terminal = trace.pop("events"), trace.pop("terminal")
    pins = spec["leaves"]
    _check(_equal(trace.get("leaves"), pins), "leaf manifest")
    expected = {k: spec[k] for k in ("evidence_version", "session", "runtime_manifest",
                                     "qualification_inputs", "ca_sha256", "leaves")}
    _matches(trace, dict(expected, spec_sha256=_sha(specification)), "trace")
    cases = spec["schedule"]
    _check(type(events) is list and len(events) <= len(cases), "extra event")
    seen = set()
    history = _ExpectedHistory(spec["limits"])
    last_end = 0
    for event, case in zip(events, cases):
        name, route, leaf = case["id"], case["route"], case["identity"]
        _check(type(event) is dict and type(event.get("id")) is str, "event ID")
        _check(event["id"] not in seen, "duplicate event")
        _check(event["id"] == name, "event order" if len(events) == len(cases) else "missing event")
        seen.add(name)
        start, end = event.get("start_ms"), event.get("end_ms")
        _check(type(start) is int and type(end) is int
               and last_end <= start <= end <= spec["limits"]["trace_ms"],
               name + " timing")
        last_end = end
        outer_tls = event.get("proxy_tls")
        origin_tls = event.get("origin_tls")
        if route == "proxy":
            _verify_tls(outer_tls, name + " proxy TLS")
        if leaf == "G":
            _verify_tls(origin_tls, name + " origin TLS")
        direct = route == "repeater"
        if case["cause"] is not None:
            _check(event.get("cause") == case["cause"], name + " certificate evidence")
        ok = case["status"] == 200
        steps = _steps(spec["session"], case, pins.get(leaf), history)
        _matches(event, {
            "id": name, "start_ms": start, "end_ms": end, "route": route,
            "input_sha256": case["input_sha256"], "connect": 200 if route == "proxy" else 0,
            "proxy_tls": outer_tls if route == "proxy" else None,
            "attempts": int(leaf is not None), "leaf": pins.get(leaf), "resumed": False,
            "origin_tls": origin_tls if leaf == "G" else None,
            "cause": case["cause"], "origin_bytes": case["input_bytes"] if ok else 0,
            "hits": int(ok), "status": case["status"],
            "response_sha256": case["response_sha256"],
            "completions": int(direct), "display_success": direct and ok,
            "drained": True, "history": history.summary(), "steps": steps,
        }, name)
    _check(len(events) == len(cases), "missing event")
    _verify_trace_end(terminal, history, spec)


def _verify_trace_end(end, history, spec):
    _check(type(end) is dict, "terminal")
    peak = end.get("peakBuffers")
    _check(type(peak) is int and 0 < peak <= spec["limits"]["peakBuffers"], "terminal peakBuffers")
    views = end.get("dashboard")
    _check(type(views) is list and len(views) == 2, "dashboard captures")
    for view, size in zip(views, ([1366, 768], [1920, 1080])):
        _matches(view, dict(size=size, banner="Synthetic fixture", task="Synthetic fixture",
                            authorized=True, accepting=True, listener="127.0.0.1:48172",
                            disposable_ca=True, https=True, clipped=False), "dashboard")
    expected = dict.fromkeys(TERMINAL_ZERO_KEYS, 0)
    last = spec["schedule"][-1]
    expected.update(session=spec["session"], last_case=last["id"], last_operation=last["operation"],
                    dashboard=views, records=len(history.rows), stored=history.size,
                    evicted=history.published-len(history.rows), history=history.summary(),
                    caDisposed=1, zeroLeaks=1, discarded=0, peakBuffers=peak,
                    controller_alive=False, fixture_alive=False, listeners=0, exit_code=0,
                    markers=["CLOSED", "JOINED 0", "JAVA_OK", "RUNTIME_PASS",
                             "DISPOSABLE_CA_EMPTY", "DISPOSABLE_HOME_EMPTY", "CONTAINER_EXIT_OK"])
    _matches(end, expected, "terminal")
    verify_terminal_metrics(end)


def create_fixture_server_ssl_context(
    cert_path: str = "/gate/fixture-server.pem",
    key_path: str = "/gate/fixture-server.key",
):
    ctx_s = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_s.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_s.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx_s.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx_s


def _pem_sha256(pem_text: str) -> str:
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    i0 = pem_text.index(begin) + len(begin)
    i1 = pem_text.index(end, i0)
    der = base64.b64decode("".join(pem_text[i0:i1].split()), validate=True)
    return hashlib.sha256(der).hexdigest()


def run_contained_qualify(
    *,
    ctx=None,
    popen_fn=subprocess.Popen,
    socket_cls=socket.socket,
    read_fn=None,
    readlink_fn=os.readlink,
    sleep_fn=time.sleep,
    server_ssl_ctx_fn=None,
    client_ssl_ctx_fn=None,
    tmp_dir=P("/tmp"),
):
    ns = globals() if ctx is None else ctx
    qualify_mode = ns["mode"]
    gate_fn = ns["gate"]
    proc_env = ns["env"]
    qualify_cmd = ns["qualify_java"]
    controls_cls = ns["controls_class"]
    approved_origin = ns["origin"]
    expected_fixture_pin = ns["expected_fixture_ca_sha256"]

    if not isinstance(proc_env, dict):
        raise AssertionError("Sanitized subprocess env must be explicitly provided")
    for forbidden in ("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "JAVA_TOOL_OPTIONS", "CLASSPATH"):
        assert forbidden not in proc_env, forbidden

    def read(n):
        return P(n).read_text() if read_fn is None else read_fn(n)

    runtime_digest = read("/gate/runtime-manifest.sha256").strip()
    fixture_ca_pem = read("/gate/fixture-ca.pem")
    assert _pem_sha256(fixture_ca_pem) == expected_fixture_pin
    verify_b2_approval_contract(read("/gate/approval"), runtime_digest, expected_fixture_pin, approved_origin)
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

    def wrap_server_tls(conn):
        if server_ssl_ctx_fn is not None:
            return server_ssl_ctx_fn().wrap_socket(conn, server_side=True)
        return create_fixture_server_ssl_context().wrap_socket(conn, server_side=True)

    def wrap_client_proxy_tls(conn):
        if client_ssl_ctx_fn is not None:
            return client_ssl_ctx_fn("/tmp/v1-ca/proxy-ca.pem").wrap_socket(conn, server_hostname="127.0.0.1")
        ctx_c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_c.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx_c.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx_c.verify_mode = ssl.CERT_REQUIRED
        ctx_c.check_hostname = True
        ctx_c.load_verify_locations(cafile="/tmp/v1-ca/proxy-ca.pem")
        return ctx_c.wrap_socket(conn, server_hostname="127.0.0.1")

    def client():
        nonlocal clients
        s = socket_cls()
        s.settimeout(4)
        s.connect(("127.0.0.1", 48172))
        clients += 1
        return s

    def read_http_head(sock):
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
        return buf

    def request_raw(data, expected_code):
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

    def request_connect_tls(inner_data, expected_code):
        with client() as raw:
            raw.sendall(build_connect_packet())
            head = read_http_head(raw)
            assert head.startswith(b"HTTP/1.1 200 Connection Established\r\n"), head[:120]
            with wrap_client_proxy_tls(raw) as tls_s:
                tls_s.sendall(inner_data)
                reply = b""
                while len(reply) < 13000:
                    try:
                        chunk = tls_s.recv(4096)
                    except (ssl.SSLError, ConnectionResetError):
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
                    with wrap_server_tls(conn) as tls_conn:
                        data = b""
                        while b"\r\n\r\n" not in data and len(data) < 4096:
                            chunk = tls_conn.recv(1024)
                            if not chunk:
                                break
                            data += chunk
                        req_method, req_path, _ = data.split(b"\r\n")[0].decode("ascii").split()
                        assert req_method in ("GET", "HEAD") and req_path in ALLOWED_PATHS
                        assert data == f"{req_method} {req_path} HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".encode("ascii")
                        hits.append((req_method, req_path))
                        if req_path == "/hold":
                            release.wait(3)
                        tls_conn.sendall(build_synthetic_response(req_method, req_path))
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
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
        line = _read_controller_frame(j.stdout, prefix)
        if prefix in ("READY 0", "JOINED 0", "JAVA_OK"):
            print(line, flush=True)
        return line

    def command(name):
        j.stdin.write(name + "\n")
        j.stdin.flush()
        line = recv("CLOSED " if name == "stop" else "RESULT " + name + " ")
        stats = parse_metric_line(line)
        if name == "stop":
            verify_terminal_metrics(stats)
        _check(stats.keys() <= {"records", "stored", "evicted", "in", "out", "queued",
                                "tlsHs", "peakBuffers", "discarded", "activeOps", "physicalOps",
                                "caDisposed", "zeroLeaks"}, "unknown metric")
        print(line, flush=True)
        return stats

    def emit_captured_screenshots():
        for file in sorted(P(tmp_dir).glob("0*-*.png")):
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
        assert b"Synthetic" in request_connect_tls(build_https_inner_packet(), 200)
        assert request_connect_tls(build_https_inner_packet("/status", "HEAD"), 200).endswith(b"\r\n\r\n")
        assert b"Synthetic" in request_connect_tls(build_https_inner_packet("/catalog"), 200)
        assert hits == [("GET", "/"), ("HEAD", "/status"), ("GET", "/catalog")]

        command("show")
        assert len(hits) == 3
        command("send")
        wait_until(lambda: len(hits) == 4)
        assert hits[-1] == ("GET", "/catalog")
        assert command("appearance")["records"] == 4

        for name, data, code in [
            ("connect other port", build_connect_packet("127.0.0.1:48173"), 403),
            ("connect localhost", build_connect_packet("localhost:48171"), 403),
            ("connect foreign", build_connect_packet("outside.invalid:443"), 403),
            ("connect body", build_connect_packet(extra="Content-Length: 5\r\n"), 413),
            ("connect chunked", build_connect_packet(extra="Transfer-Encoding: chunked\r\n"), 413),
            ("non-CONNECT GET", b"GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n", 405),
        ]:
            request_raw(data, code)
            print("REJECT", name, code, flush=True)

        for name, data, code in [
            ("inner POST", build_https_inner_packet("/catalog", method="POST"), 405),
            ("inner invalid path", build_https_inner_packet("/admin"), 403),
        ]:
            request_connect_tls(data, code)
            print("REJECT", name, code, flush=True)

        for path in ("/redirect", "/upgrade", "/short", "/oversize", "/broken", "/trailing"):
            request_connect_tls(build_https_inner_packet(path), 502)
            print("REJECT fixture", path, 502, flush=True)
        assert command("stats")["records"] == 4

        with contextlib.ExitStack() as stack:
            initial = len(hits)
            active_tls_clients = []
            for _ in range(2):
                raw = stack.enter_context(client())
                raw.sendall(build_connect_packet())
                assert read_http_head(raw).startswith(b"HTTP/1.1 200 Connection Established\r\n")
                tls_s = stack.enter_context(wrap_client_proxy_tls(raw))
                tls_s.sendall(build_https_inner_packet("/hold"))
                active_tls_clients.append(tls_s)
            wait_until(lambda: len(hits) == initial + 2)

            # Queue 2 additional inbound clients WITHOUT waiting prematurely for CONNECT/TLS completion
            # because both proxy workers (maxWorkers=2) and both outbound slots (maxActiveOutbound=2) are held.
            queued_raw_clients = []
            for _ in range(2):
                raw = stack.enter_context(client())
                raw.sendall(build_connect_packet())
                queued_raw_clients.append(raw)

            sat = None
            def saturation_reached():
                nonlocal sat
                sat = command("stats")
                return sat["queued"] == 2 and sat["in"] == 4 and sat["out"] == 2
            wait_until(saturation_reached)
            assert sat["peakBuffers"] <= 32768
            request_raw(build_connect_packet(), 503)
            command("refuse")
            release.set()

            for tls_s in active_tls_clients:
                resp = b""
                while len(resp) < 4096:
                    try:
                        chunk = tls_s.recv(4096)
                    except (ssl.SSLError, ConnectionResetError):
                        break
                    if not chunk:
                        break
                    resp += chunk
                assert resp.startswith(b"HTTP/1.1 200 "), resp[:120]

            for raw in queued_raw_clients:
                assert read_http_head(raw).startswith(b"HTTP/1.1 200 Connection Established\r\n")
                tls_s = stack.enter_context(wrap_client_proxy_tls(raw))
                tls_s.sendall(build_https_inner_packet("/hold"))
                resp = b""
                while len(resp) < 4096:
                    try:
                        chunk = tls_s.recv(4096)
                    except (ssl.SSLError, ConnectionResetError):
                        break
                    if not chunk:
                        break
                    resp += chunk
                assert resp.startswith(b"HTTP/1.1 200 "), resp[:120]
            wait_until(lambda: len(hits) == initial + 4)

        peers[0].close()
        for t in threads:
            t.join(1)
        assert all(not t.is_alive() for t in threads)
        listeners(48172)
        request_connect_tls(build_https_inner_packet(), 502)

        command("stop")
        recv("JOINED 0")
        recv("JAVA_OK")
        assert j.wait(timeout=3) == 0
        _check(not j.stdout.readline(4096), "trailing controller output")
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
    QUALIFY_COMPLETED = run_contained_qualify(tmp_dir=globals().get("tmp_dir", P("/tmp")))

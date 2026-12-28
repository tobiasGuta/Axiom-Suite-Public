"""Fabricated B-2I vectors only. No launch, certificate, grant, or socket."""
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_fixture as fixture


def sha(value):
    return hashlib.sha256(value).hexdigest()


def wire(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


# Literal lengths and bodies independent of the fixture response builder.
PREFIX = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
SUFFIX = b"\r\nConnection: close\r\n\r\n"
RESPONSES = {
    b"/": PREFIX + b"88" + SUFFIX + (
        b"Synthetic laboratory\n\nLocal fixture is ready.\nOnly disposable sample data is available.\n"),
    b"/status": PREFIX + b"23" + SUFFIX,
    b"/catalog": PREFIX + b"109" + SUFFIX + (
        b"Synthetic catalog\n\nA-01    Notebook     12 units\nB-02    Pencil       24 units\n"
        b"C-03    Folder       18 units\n"),
    b"/large": PREFIX + b"8192" + SUFFIX + b"x" * 8192,
}


def sample(profile):
    """Construct the reference plan and observations without verifier helpers."""
    pins = {name: sha(name.encode()) for name in ("GUS" if profile == "T" else "G")}
    session = "synthetic-session-" + profile
    schedule = []
    spec = dict(spec_version="B2I-1", evidence_version="B2I-trace-1", profile=profile,
                mission="AX-V1-TRANSPORT-STAGE-B2", origin="https://127.0.0.1:48171",
                session=session, ca_sha256=sha(b"fabricated-ca"), leaves=pins.copy(),
                runtime_manifest=dict(name="synthetic-v1", sha256=sha(b"fabricated-runtime")),
                qualification_inputs=[dict(name="controller", sha256=sha(b"fabricated-controller")),
                                      dict(name="observer", sha256=sha(b"fabricated-observer"))],
                limits=dict(trace_ms=105000, peakBuffers=32768, records=12, stored=24576),
                schedule=schedule)
    tls = ("TLSv1.3", "TLS_AES_128_GCM_SHA256")
    events = []
    rows = []
    host = b"Host: 127.0.0.1:48171\r\n"
    close = b"Connection: close\r\n\r\n"
    root = b"GET / HTTP/1.1\r\n" + host + close
    catalog = root.replace(b"GET / ", b"GET /catalog ")
    connect = b"CONNECT 127.0.0.1:48171 HTTP/1.1\r\n"

    def emit(name, route, request, status, identity="G"):
        direct = route == "repeater"
        ok = status == 200
        response = RESPONSES[request.split()[1]] if ok else b""
        cause = {"U": "untrusted_chain", "S": "ip_san_mismatch"}.get(identity)
        number = len(events) + 1
        source = {"copy": 3, "send": 4}.get(name)
        schedule.append(dict(operation=number, source_operation=source, id=name, route=route, identity=identity,
                             input_sha256=sha(request), input_bytes=len(request), status=status,
                             response_sha256=sha(response) if ok else None,
                             response_bytes=len(response), cause=cause))
        steps = [dict(kind={"repeater": "send"}.get(route, route))]
        if source is not None:
            steps[0]["source_operation"] = source
        if identity:
            steps.append(dict(kind="attempt", attempt=1, leaf=pins[identity], cause=cause))
        if direct:
            steps.append(dict(kind="completion", attempt=1, success=ok))
        if ok or direct:
            steps.append(dict(kind="publication", publication=len(rows)+1, attempt=1,
                              disposition="COMPLETE" if ok else "TRANSPORT_ERROR"))
            size = len(request) + len(response)
            row = "{} {} {} {} {} {} {}\n".format(
                len(rows)+1, "V1_REPEATER" if direct else "V1_PROXY",
                "COMPLETE" if ok else "TRANSPORT_ERROR", 0 if direct else 48172,
                size, sha(request), sha(response))
            rows.append((size, row))
        steps.append(dict(kind="drain", success=True))
        for step in steps:
            step.update(session=session, operation=number, case=name)
        # Longest admissible suffix, independently of incremental eviction.
        keep = rows[-12:]
        while sum(size for size, _ in keep) > 24576:
            keep = keep[1:]
        stored = sum(size for size, _ in keep)
        digest = sha("".join(row for _, row in keep).encode())
        summary = f"{len(rows)}:{len(rows)-len(keep)}:{len(keep)}:{stored}:{digest}"
        start = 10 * len(events)
        events.append(dict(
            id=name, route=route, input_sha256=sha(request), start_ms=start, end_ms=start+5,
            connect=200 if route == "proxy" else 0, proxy_tls=list(tls) if route == "proxy" else None,
            attempts=int(bool(identity)), leaf=pins.get(identity), resumed=False,
            origin_tls=list(tls) if ok else None, cause=cause, steps=steps,
            origin_bytes=len(request) if ok else 0, hits=int(ok), status=status,
            response_sha256=sha(response) if ok else None, completions=int(direct),
            display_success=direct and ok, drained=True, history=summary))

    emit("root", "proxy", root, 200)
    emit("head", "proxy", b"HEAD /status HTTP/1.1\r\n"+host+close, 200)
    emit("catalog", "proxy", catalog, 200)
    emit("copy", "copy", catalog, 0, None)
    emit("send", "repeater", catalog, 200)
    if profile == "T":
        emit("T1", "proxy", catalog, 502, "U")
        emit("T2", "repeater", catalog, 0, "U")
        emit("T3", "proxy", catalog, 200)
        emit("T4", "proxy", catalog, 502, "S")
        emit("T5", "repeater", catalog, 0, "S")
        emit("T6", "repeater", catalog, 200)
    else:
        emit("H1", "outer", connect+close, 403, None)
        emit("H2", "outer", connect+host+host+close, 403, None)
        emit("H3", "outer", connect.replace(b"1.1", b"1.0")+host+close, 400, None)
        emit("H4", "outer", b"A"*4096, 431, None)
        emit("H5", "proxy", root.replace(b"48171", b"48173"), 403, None)
        emit("H6", "proxy", root.replace(host, host+host), 403, None)
        emit("H7", "proxy", root.replace(close, b"Content-Length: 0\r\n"+close), 413, None)
        emit("H8", "proxy", root.replace(close, b"Transfer-Encoding: chunked\r\n"+close), 413, None)
        for i in range(14):
            emit(f"H9.{i+1}", "proxy", root, 200)
        for name in ("H10", "H11", "H12", "H13"):
            emit(name, "proxy", root.replace(b"/ ", b"/large "), 200)
    views = tuple(dict(size=size, banner="Synthetic fixture", task="Synthetic fixture",
                       authorized=True, accepting=True, listener="127.0.0.1:48172",
                       disposable_ca=True, https=True, clipped=False)
                  for size in ((1366, 768), (1920, 1080)))
    end = {"in": 0, "out": 0, "queued": 0, "activeOps": 0, "physicalOps": 0, "tlsHs": 0,
           "records": 8 if profile == "T" else 2, "stored": 1561 if profile == "T" else 16686,
           "evicted": 0 if profile == "T" else 20, "history": events[-1]["history"],
           "caDisposed": 1, "zeroLeaks": 1, "peakBuffers": 12000, "discarded": 0,
           "controller_alive": False, "fixture_alive": False, "listeners": 0, "exit_code": 0,
           "dashboard": views, "markers": ("CLOSED", "JOINED 0", "JAVA_OK", "RUNTIME_PASS",
                                          "DISPOSABLE_CA_EMPTY", "DISPOSABLE_HOME_EMPTY", "CONTAINER_EXIT_OK")}
    end.update(session=session, last_case="T6" if profile == "T" else "H13",
               last_operation=11 if profile == "T" else 31)
    trace = dict(evidence_version="B2I-trace-1", session=session, spec_sha256=sha(wire(spec)),
                 leaves=pins, ca_sha256=sha(b"fabricated-ca"), events=events, terminal=end,
                 runtime_manifest=spec["runtime_manifest"].copy(),
                 qualification_inputs=[item.copy() for item in spec["qualification_inputs"]])
    return spec, trace


class OfflineEvidenceTest(unittest.TestCase):
    def reference(self, profile, checkpoints):
        spec, trace = sample(profile)
        self.assertEqual(fixture.offline_specification(profile), wire(spec))
        for index, summary in checkpoints:
            self.assertEqual(trace["events"][index]["history"].rsplit(":", 1)[0], summary)
        fixture.verify_offline_trace(profile, wire(spec), wire(trace))

    def test_valid_trust(self):
        self.reference("T", [(4, "4:0:4:905"), (5, "4:0:4:905"), (6, "5:0:5:972"),
                             (8, "6:0:6:1233"), (-1, "8:0:8:1561")])

    def test_valid_history(self):
        self.reference("H", [(12, "4:0:4:905"), (-5, "18:6:12:2784"),
                             (-2, "21:19:2:16686"), (-1, "22:20:2:16686")])

    def test_tls_compatible_legs(self):
        pairs = (("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
                 ("TLSv1.3", "TLS_AES_128_GCM_SHA256"))
        for profile, index in (("T", 7), ("H", 0)):
            for proxy in pairs:
                for origin in pairs:
                    with self.subTest(profile=profile, proxy=proxy, origin=origin):
                        spec, trace = sample(profile)
                        trace["events"][index].update(proxy_tls=list(proxy), origin_tls=list(origin))
                        fixture.verify_offline_trace(profile, wire(spec), wire(trace))

    def test_tls_reject_each_leg(self):
        cipher12 = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        cipher13 = "TLS_AES_128_GCM_SHA256"
        for field, reason in (("proxy_tls", "T3 proxy TLS"), ("origin_tls", "T3 origin TLS")):
            for bad in (
                ["TLSv1.2", cipher13], ["TLSv1.3", cipher12],
                ["TLSv1.2", "TLS_UNKNOWN_SHA256"], ["TLSv1.3", "TLS_UNKNOWN_SHA256"],
                ["TLSv1.3", "TLS_AES_256_GCM_SHA384"], ["TLSv1.1", cipher12],
                ["tlsv1.3", cipher13], ["TLSv1.3", cipher13 + " "],
                [], ["TLSv1.3"], ["TLSv1.3", cipher13, None],
                None, False, 1, "TLSv1.3", {"protocol": "TLSv1.3", "cipher": cipher13},
                [True, cipher13], [1, cipher13], [None, cipher13], [[], cipher13], [{}, cipher13],
                ["TLSv1.3", False], ["TLSv1.3", 1], ["TLSv1.3", None], ["TLSv1.3", []], ["TLSv1.3", {}],
            ):
                with self.subTest(field=field, bad=bad):
                    spec, trace = sample("T")
                    trace["events"][7][field] = bad
                    with self.assertRaises(AssertionError) as error:
                        fixture.verify_offline_trace("T", wire(spec), wire(trace))
                    self.assertEqual(str(error.exception), reason)

    def test_tls_single_leg_cases(self):
        # T1 has only proxy TLS and T6 has only origin TLS.
        for index, field, value, reason in (
            (5, "proxy_tls", ["TLSv1.2", "TLS_AES_128_GCM_SHA256"], "T1 proxy TLS"),
            (5, "origin_tls", ["TLSv1.3", "TLS_AES_128_GCM_SHA256"], "T1 origin_tls"),
            (10, "origin_tls", ["TLSv1.2", "TLS_AES_128_GCM_SHA256"], "T6 origin TLS"),
            (10, "proxy_tls", ["TLSv1.3", "TLS_AES_128_GCM_SHA256"], "T6 proxy_tls"),
        ):
            with self.subTest(reason=reason):
                spec, trace = sample("T")
                trace["events"][index][field] = value
                with self.assertRaises(AssertionError) as error:
                    fixture.verify_offline_trace("T", wire(spec), wire(trace))
                self.assertEqual(str(error.exception), reason)

    def test_tls_mutation_isolation(self):
        _, first = sample("T")
        _, second = sample("T")
        legs = [event[field] for trace in (first, second) for event in trace["events"]
                for field in ("proxy_tls", "origin_tls") if event[field] is not None]
        self.assertEqual(len({id(leg) for leg in legs}), len(legs))
        first["events"][0]["proxy_tls"][0] = "TLSv1.2"
        for leg in legs[1:]:
            self.assertEqual(leg, ["TLSv1.3", "TLS_AES_128_GCM_SHA256"])

    def test_reject_certificate_alert(self):
        # Former test_valid_certificate_alert accepted a nonspecific peer alert.
        # Even matching reports at both levels cannot distinguish U from S.
        for index in (5, 6, 8, 9):
            for cause in ("peer_certificate_alert", "transport_error", None):
                spec, trace = sample("T")
                event = trace["events"][index]
                event["cause"] = event["steps"][1]["cause"] = cause
                with self.subTest(case=event["id"], cause=cause), self.assertRaisesRegex(
                        AssertionError, "^" + event["id"] + " certificate evidence$"):
                    fixture.verify_offline_trace("T", wire(spec), wire(trace))

    def test_fixed_specification(self):
        for mutate in (
            lambda s: s.update(spec_version="B2I-2"),
            lambda s: s.update(evidence_version="B2I-trace-2"),
            lambda s: s.pop("mission"),
            lambda s: s.update(origin=s["origin"] + "/"),
            lambda s: s.update(session="other"),
            lambda s: s.update(extra=False),
            lambda s: s["limits"].update(records=13),
            lambda s: s["limits"].update(peakBuffers=True),
            lambda s: s["runtime_manifest"].update(sha256=sha(b"replacement")),
            lambda s: s["qualification_inputs"].reverse(),
            lambda s: s["qualification_inputs"][1].update(sha256=sha(b"replacement")),
            lambda s: s.update(ca_sha256=sha(b"other-ca")),
            lambda s: s["leaves"].update(S=sha(b"other-leaf")),
            lambda s: s["schedule"].reverse(),
            lambda s: s["schedule"][0].update(operation=True),
            lambda s: s["schedule"][5].update(identity="S"),
            lambda s: s["schedule"][6].update(cause="peer_certificate_alert"),
            lambda s: s["schedule"][7].update(input_sha256=sha(b"replacement")),
        ):
            spec, trace = sample("T")
            mutate(spec)
            # A changed plan still fails if the submitter refreshes its digest.
            trace["spec_sha256"] = sha(wire(spec))
            with self.subTest(change=mutate), self.assertRaisesRegex(AssertionError, "^specification$"):
                fixture.verify_offline_trace("T", wire(spec), wire(trace))
        with self.assertRaisesRegex(AssertionError, "^profile$"):
            fixture.offline_specification("t")

    def test_trace_commitments(self):
        for mutate, reason in (
            (lambda t: t.update(evidence_version="unknown"), "trace evidence_version"),
            (lambda t: t.update(session="synthetic-session-H"), "trace session"),
            (lambda t: t.update(spec_sha256=sha(b"other")), "trace spec_sha256"),
            (lambda t: t.pop("runtime_manifest"), "trace fields"),
            (lambda t: t.update(extra=None), "trace fields"),
            (lambda t: t["runtime_manifest"].update(extra=0), "trace runtime_manifest"),
            (lambda t: t["runtime_manifest"].update(sha256=sha(b"other")), "trace runtime_manifest"),
            (lambda t: t["qualification_inputs"].reverse(), "trace qualification_inputs"),
            (lambda t: t["qualification_inputs"][0].pop("name"), "trace qualification_inputs"),
            (lambda t: t.update(ca_sha256=sha(b"other")), "trace ca_sha256"),
            (lambda t: t["leaves"].update(G=sha(b"other")), "leaf manifest"),
            (lambda t: t["leaves"].update(U=t["leaves"]["S"], S=t["leaves"]["U"]), "leaf manifest"),
        ):
            spec, trace = sample("T")
            mutate(trace)
            with self.subTest(reason=reason), self.assertRaisesRegex(AssertionError, "^" + reason + "$"):
                fixture.verify_offline_trace("T", wire(spec), wire(trace))

    def test_consistent_leaf_substitution(self):
        # Even a completely self-consistent replacement cannot set the expected pin.
        spec, trace = sample("T")
        replacement = sha(b"replacement-U")
        trace["leaves"]["U"] = replacement
        for index in (5, 6):
            event = trace["events"][index]
            event["leaf"] = event["steps"][1]["leaf"] = replacement
        with self.assertRaisesRegex(AssertionError, "^leaf manifest$"):
            fixture.verify_offline_trace("T", wire(spec), wire(trace))
        spec["leaves"]["U"] = replacement
        trace["spec_sha256"] = sha(wire(spec))
        with self.assertRaisesRegex(AssertionError, "^specification$"):
            fixture.verify_offline_trace("T", wire(spec), wire(trace))

    def test_wire_ambiguities(self):
        spec, trace = map(wire, sample("T"))
        for bad in (spec + b" ", b'{"profile":"T",' + spec[1:],
                    spec.replace(b'"mission"', br'"m\u0069ssion"')):
            with self.assertRaisesRegex(AssertionError, "^specification$"):
                fixture.verify_offline_trace("T", bad, trace)
        for bad, reason in (
            (trace.replace(b'"attempt":1', b'"attempt":1,"attempt":1', 1), "duplicate field"),
            (trace.replace(b'"attempt":1', br'"attempt":2,"\u0061ttempt":1', 1), "duplicate field"),
            (trace.replace(b'"session"', br'"\u0073ession"', 1), "noncanonical evidence"),
            (trace.replace(b'"hits":0', b'"hits":-0', 1), "noncanonical evidence"),
            (trace.replace(b'"hits":1', b'"hits":1.0', 1), "invalid number"),
            (trace.replace(b'"hits":1', b'"hits":NaN', 1), "invalid number"),
            (trace.replace(b'"hits":1', b'"hits":12345678901', 1), "invalid number"),
            (trace + trace, "invalid evidence"),
            (b" " * 65537, "evidence size"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(AssertionError, "^" + reason + "$"):
                fixture.verify_offline_trace("T", spec, bad)

    def test_ordered_steps_with_unchanged_counters(self):
        # T2 has one explicit Send, attempt, completion, publication and drain.
        for mutate in (
            lambda steps: steps.pop(0),
            lambda steps: steps[0].update(kind="copy"),
            lambda steps: steps[1].update(session="other"),
            lambda steps: steps[1].update(attempt=True),
            lambda steps: steps[1].update(cause="ip_san_mismatch"),
            lambda steps: steps[1].pop("leaf"),
            lambda steps: steps.insert(2, dict(steps[1], attempt=2)),
            lambda steps: steps.pop(2),
            lambda steps: steps.insert(2, steps[2]),
            lambda steps: steps[2].update(operation=6),
            lambda steps: steps[2].update(attempt=2),
            lambda steps: steps[2].update(success=0),
            lambda steps: steps[2].update(success=True),
            lambda steps: steps[3].update(case="T1"),
            lambda steps: steps[3].update(publication=4),
            lambda steps: steps[3].update(disposition="COMPLETE"),
            lambda steps: steps.insert(3, steps[3]),
            lambda steps: steps.insert(2, steps.pop(3)),
            lambda steps: steps.pop(),
            lambda steps: steps[-1].update(success=False),
            lambda steps: steps[-1].update(unexpected=True),
        ):
            spec, trace = sample("T")
            mutate(trace["events"][6]["steps"])
            with self.subTest(change=mutate), self.assertRaisesRegex(AssertionError, "^T2 steps$"):
                fixture.verify_offline_trace("T", wire(spec), wire(trace))

    def test_inclusive_limits(self):
        spec, trace = sample("H")
        trace["terminal"]["peakBuffers"] = 32768
        trace["events"][-1]["end_ms"] = 105000
        fixture.verify_offline_trace("H", wire(spec), wire(trace))

    def test_controller_frames(self):
        for text, want in (("JOINED 00\n", "JOINED 0"), ("JAVA_OK extra\n", "JAVA_OK"),
                           ("CLOSED fake\n", "JAVA_OK"), ("JAVA_OK", "JAVA_OK"),
                           ("X"*4096+"\n", "JAVA_OK"), ("", "JOINED 0")):
            with self.subTest(frame=text[:20]), self.assertRaises(AssertionError):
                fixture._read_controller_frame(io.StringIO(text), want)

    def test_metric_grammar(self):
        for fields in ("in=1 in=0", "in=-1", "in=1x", "in=01", "in=0 invalid", "tlsHs=0.5"):
            with self.subTest(fields=fields), self.assertRaises(AssertionError):
                fixture.parse_metric_line("CLOSED " + fields)


# Each mutation is an independent test with a fresh trace and exact expected reason.
def rejection(profile, mutate, reason):
    def check(self):
        spec, trace = sample(profile)
        mutate(trace["leaves"], trace["events"], trace["terminal"])
        with self.assertRaises(AssertionError) as error:
            fixture.verify_offline_trace(profile, wire(spec), wire(trace))
        self.assertEqual(str(error.exception), reason)
    return check


def swap(pins, events, end):
    events[5], events[6] = events[6], events[5]


def replace_row(pins, events, end):
    # Keep H13 counters, replace only the ordered rows with H12's equal-sized pair.
    events[-1]["history"] = events[-1]["history"][:-64] + events[-2]["history"][-64:]


class Mutations(unittest.TestCase):
    test_01_missing = rejection("T", lambda p, e, t: e.pop(5), "missing event")
    test_02_duplicate = rejection("T", lambda p, e, t: e[6].update(id="T1"), "duplicate event")
    test_03_order = rejection("T", swap, "event order")
    test_04_leaf = rejection("T", lambda p, e, t: e[5].update(leaf=p["S"]), "T1 leaf")
    test_05_resumed = rejection("T", lambda p, e, t: e[5].update(resumed=True), "T1 resumed")
    test_06_generic = rejection("T", lambda p, e, t: e[5].update(cause=None), "T1 certificate evidence")
    test_07_origin_byte = rejection("T", lambda p, e, t: e[8].update(origin_bytes=1), "T4 origin_bytes")
    test_08_retry = rejection("T", lambda p, e, t: e[9].update(attempts=2), "T5 attempts")
    test_09_stale = rejection("T", lambda p, e, t: e[6].update(display_success=True), "T2 display_success")
    test_10_equal_size = rejection("H", replace_row, "H13 history")
    test_11_controller = rejection("T", lambda p, e, t: t.update(controller_alive=True), "terminal controller_alive")
    test_12_terminal_work = rejection("H", lambda p, e, t: t.update(physicalOps=1), "terminal physicalOps")
    test_13_missing_marker = rejection("H", lambda p, e, t: t.update(markers=t["markers"][:-1]), "terminal markers")
    test_14_contradiction = rejection("T", lambda p, e, t: t.update(markers=t["markers"]+("FAILED",)), "terminal markers")
    test_15_inactive = rejection("T", lambda p, e, t: t["dashboard"][0].update(accepting=False), "dashboard accepting")
    test_16_badge = rejection("T", lambda p, e, t: t["dashboard"][1].update(task="Synthetic fixture · Offline"), "dashboard task")
    test_17_cause = rejection("T", lambda p, e, t: e[8].update(cause="untrusted_chain"), "T4 certificate evidence")
    test_18_copy = rejection("T", lambda p, e, t: e[3].update(attempts=1), "copy attempts")
    test_19_variant = rejection("H", lambda p, e, t: e[6].update(input_sha256=e[5]["input_sha256"]), "H2 input_sha256")
    test_20_unknown = rejection("H", lambda p, e, t: e[2].update(unexpected=True), "catalog fields")
    test_21_time = rejection("H", lambda p, e, t: e[1].update(start_ms=1), "head timing")
    test_22_budget = rejection("H", lambda p, e, t: t.update(peakBuffers=32769), "terminal peakBuffers")
    test_23_wrong_type = rejection("T", lambda p, e, t: t.update(exit_code=False), "terminal exit_code")
    test_24_pins = rejection("T", lambda p, e, t: p.update(U=p["G"]), "leaf manifest")
    test_25_extra = rejection("H", lambda p, e, t: e.append(e[-1]), "extra event")
    test_26_missing_counter = rejection("H", lambda p, e, t: t.pop("tlsHs"), "terminal fields")
    test_27_missed_drain = rejection("T", lambda p, e, t: e[7].update(drained=False), "T3 drained")
    test_28_no_tls = rejection("T", lambda p, e, t: e[5].update(proxy_tls=None), "T1 proxy TLS")
    test_29_copy_send = rejection("T", lambda p, e, t: e[3].update(steps=e[4]["steps"]), "copy steps")
    test_30_proxy_publish = rejection("T", lambda p, e, t: e[5]["steps"].insert(
        2, dict(e[6]["steps"][3], operation=6, case="T1")), "T1 steps")
    test_31_completion = rejection("T", lambda p, e, t: e[4].update(completions=2), "send completions")
    test_32_session = rejection("H", lambda p, e, t: t.update(session="other"), "terminal session")
    test_33_final_case = rejection("H", lambda p, e, t: t.update(last_case="H12"), "terminal last_case")
    test_34_operation = rejection("T", lambda p, e, t: t.update(last_operation=10), "terminal last_operation")
    test_35_history = rejection("H", lambda p, e, t: t.update(history=e[-2]["history"]), "terminal history")
    test_36_eviction = rejection("H", lambda p, e, t: t.update(evicted=19), "terminal evicted")
    test_37_timeout = rejection("T", lambda p, e, t: e[-1].update(end_ms=105001), "T6 timing")
    test_38_cleanup = rejection("T", lambda p, e, t: t.update(caDisposed=0), "terminal caDisposed")
    test_39_response = rejection("T", lambda p, e, t: e[1].update(
        response_sha256=e[0]["response_sha256"]), "head response_sha256")
    test_40_copy_source = rejection("H", lambda p, e, t: e[3]["steps"][0].update(
        source_operation=2), "copy steps")
    test_41_bypass_copy = rejection("T", lambda p, e, t: e[4]["steps"][0].update(
        source_operation=3), "send steps")


if __name__ == "__main__":
    unittest.main(verbosity=2)
